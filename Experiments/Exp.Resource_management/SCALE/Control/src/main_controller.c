// main_controller.c
//
// Manager: the only privileged component (Init Manager + BPF Map Manager).
//  1. Loads and attaches the dispatcher.
//  2. For each pod, loads a Container-Specific Probe set (container_probe.bpf.c)
//     with its own ring buffer, hands only the ring buffer fd to the pod's base
//     Monitoring Container over a Unix socket (SCM_RIGHTS), and registers the
//     probes in the Invocation Map.
//  3. Scales a pod's monitoring up or down on request from the Resource Manager
//     (scheduler/collector.py). Each pod carries two Monitoring Containers:
//       proxy              base CPU allocation, receives events by default
//       proxy-prioritized  larger CPU limit, standby until the pod is prioritized
//     Switching prepares a new probe set and ring buffer for the target container,
//     replaces the pod's probes in the Probe Program Map (each element update is
//     atomic, so every event goes to exactly one probe), and lets the previous
//     container drain its ring buffer and return to standby.
//     The Syscall Dispatch Map is left untouched: the pod's PIDs, including
//     children added by the sched_process_fork program, keep their indices.
//  4. Nothing is pinned: the Invocation Map is reachable only through the
//     Manager's own fds.
//
// Control socket (root only): /run/scale/manager.sock, one line per connection
//   scaleup <pod>    switch the pod to proxy-prioritized
//   scaledown <pod>  switch the pod back to proxy
//   rescan           register pods started after the Manager
//   status           one line per pod
//
// Environment:
//  RINGBUF_POW2  ring buffer size of each pod as a power of two (default: the
//                template's RINGBUF_SIZE, 1 MiB).
#define _GNU_SOURCE     // accept4
#include "dispatcher.skel.h"
#include "container_probe.skel.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <jansson.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>

#define MAX_PODS 100

#define SYSCALL_JSON "./x86-64_ABI.json"

// Ring buffer size must be a power of two and a multiple of the page size.
#define RINGBUF_POW2_MIN 12
#define RINGBUF_POW2_MAX 30

// Socket path inside each monitor container. The Manager reaches it through
// /proc/<monitor pid>/root, so the monitor needs no hostPath mount. Both
// monitors of a pod use the same path, each on its own volume.
#define MONITOR_SOCK     "/run/monitor/ringbuf.sock"
#define ATTACH_RETRY_SEC 30     // at startup the monitor may not be listening yet
#define REPLY_TIMEOUT_SEC 10    // RELEASE waits for the monitor to drain

// Must match Sidecar
#define RB_HANDOFF_MAGIC 0x52494e47  // "RING"
enum { RB_OP_ATTACH = 1, RB_OP_RELEASE = 2 };

struct rb_handoff {
    uint32_t magic;
    uint32_t op;
    uint32_t size;      // ring buffer max_entries; the monitor cannot query it without bpf()
};

// Probes that started before a swap may still be writing to the old ring
// buffer; give them this long before asking the old monitor to drain.
#define SWAP_GRACE_US 20000

#define CONTROL_DIR  "/run/scale"
#define CONTROL_SOCK CONTROL_DIR "/manager.sock"

enum { ROLE_BASE = 0, ROLE_PRIORITIZED = 1, NR_ROLES = 2 };
static const char *role_container[NR_ROLES] = { "proxy", "proxy-prioritized" };
static const char *role_name[NR_ROLES] = { "base", "prioritized" };

struct probe_slot {
    uint32_t index;         // Probe Program Map index, fixed for the pod's lifetime
    char prog_name[64];     // handle_<syscall>
};

struct pod {
    char name[128];
    char sandbox_id[128];
    int target_pid;                 // application PID traced by the dispatcher
    int monitor_pid[NR_ROLES];      // init PID of each monitor container, -1 if absent
    int active;                     // role currently receiving events
    struct probe_slot *slots;
    int nslots;
};

static struct pod pods[MAX_PODS];
static int pod_count;
static uint32_t next_index;
static uint32_t rb_size_req;        // 0 keeps the template's size
static volatile sig_atomic_t stop;

static void on_signal(int sig) {
    (void)sig;
    stop = 1;
}

// The attached dispatcher holds ~2 fds per syscall (prog + perf event), and a
// pod's probe set needs ~344 more while it is loaded: over the default 1024.
static void bump_nofile_limit(void) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max) {
        rl.rlim_cur = rl.rlim_max;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
            perror("setrlimit(RLIMIT_NOFILE)");
    }
}

static json_t *run_json(const char *cmd) {
    FILE *fp = popen(cmd, "r");
    if (!fp) return NULL;
    json_error_t error;
    json_t *root = json_loadf(fp, 0, &error);
    pclose(fp);
    if (!root)
        fprintf(stderr, "  [!] Failed to parse output of '%s': %s\n", cmd, error.text);
    return root;
}

// First line of a command's output
static int run_line(const char *cmd, char *out, size_t len) {
    FILE *fp = popen(cmd, "r");
    if (!fp) return -1;
    int ok = fgets(out, len, fp) != NULL;
    pclose(fp);
    if (!ok) return -1;
    out[strcspn(out, "\n")] = '\0';
    return out[0] ? 0 : -1;
}

static int container_pid(const char *container_id) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "crictl inspect %s", container_id);
    json_t *root = run_json(cmd);
    json_int_t pid = json_integer_value(json_object_get(json_object_get(root, "info"), "pid"));
    json_decref(root);
    return pid > 0 ? (int)pid : -1;
}

static int find_monitor_pid(const char *sandbox_id, int role) {
    char cmd[256], cid[128];
    snprintf(cmd, sizeof(cmd), "crictl ps --pod %s --name '^%s$' -q", sandbox_id, role_container[role]);
    if (run_line(cmd, cid, sizeof(cid)) != 0) return -1;
    return container_pid(cid);
}

// Online Boutique: each microservice runs its server as the init process of
// its application container, so that process is the target. Processes it
// starts later are added by the dispatcher's sched_process_fork program.
// (The top-level SCALE/ matches the benchmark processes by name instead.)
static int find_target_pid(const char *sandbox_id) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "crictl ps --pod %s -o json", sandbox_id);
    json_t *root = run_json(cmd);
    json_t *containers = json_object_get(root, "containers");
    int pid = -1;
    size_t i;
    json_t *c;
    json_array_foreach(containers, i, c) {
        const char *name = json_string_value(json_object_get(json_object_get(c, "metadata"), "name"));
        const char *id = json_string_value(json_object_get(c, "id"));
        if (!name || !id) continue;
        int monitor = 0;
        for (int r = 0; r < NR_ROLES; r++)
            if (!strcmp(name, role_container[r])) monitor = 1;
        if (monitor) continue;
        pid = container_pid(id);
        if (pid > 0) break;
    }
    json_decref(root);
    return pid;
}

static struct pod *find_pod(const char *name) {
    for (int i = 0; i < pod_count; i++)
        if (!strcmp(pods[i].name, name)) return &pods[i];
    return NULL;
}

// Send ATTACH (with fd) or RELEASE to a monitor and wait for its status.
static int monitor_request(int monitor_pid, uint32_t op, int fd, uint32_t size, int retry_sec) {
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "/proc/%d/root%s", monitor_pid, MONITOR_SOCK);

    int sock = -1;
    for (int attempt = 0; ; attempt++) {
        sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (sock < 0) {
            perror("socket");
            return -1;
        }
        if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) break;
        close(sock);
        sock = -1;
        if (attempt >= retry_sec) {
            fprintf(stderr, "[-] Monitor socket not reachable: %s\n", addr.sun_path);
            return -1;
        }
        sleep(1);
    }

    struct timeval tv = { .tv_sec = REPLY_TIMEOUT_SEC };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct rb_handoff msg = { .magic = RB_HANDOFF_MAGIC, .op = op, .size = size };
    struct iovec iov = { .iov_base = &msg, .iov_len = sizeof(msg) };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1 };
    if (fd >= 0) {
        mh.msg_control = ctrl.buf;
        mh.msg_controllen = sizeof(ctrl.buf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &fd, sizeof(int));
    }

    int32_t status = -1;
    if (sendmsg(sock, &mh, 0) != sizeof(msg)) {
        perror("sendmsg");
    } else if (read(sock, &status, sizeof(status)) != sizeof(status)) {
        fprintf(stderr, "[-] No reply from %s\n", addr.sun_path);
        status = -1;
    }
    close(sock);
    return status;
}

static uint32_t ringbuf_size_from_env(void) {
    const char *env = getenv("RINGBUF_POW2");
    if (!env || !*env) return 0;
    int pow2 = atoi(env);
    if (pow2 < RINGBUF_POW2_MIN || pow2 > RINGBUF_POW2_MAX) {
        fprintf(stderr, "[-] Invalid RINGBUF_POW2=%s (allowed %d-%d), using default\n",
                env, RINGBUF_POW2_MIN, RINGBUF_POW2_MAX);
        return 0;
    }
    return 1u << pow2;
}

// Load a probe set with a fresh ring buffer and hand the ring buffer to a monitor.
static struct container_probe_bpf *prepare_probe(int monitor_pid, int retry_sec) {
    struct container_probe_bpf *probe = container_probe_bpf__open();
    if (!probe) return NULL;
    if (rb_size_req && bpf_map__set_max_entries(probe->maps.ringbuf_local, rb_size_req) != 0) {
        fprintf(stderr, "[-] Failed to set ring buffer size %u\n", rb_size_req);
        goto fail;
    }
    if (container_probe_bpf__load(probe) != 0) {
        fprintf(stderr, "[-] Failed to load container probe\n");
        goto fail;
    }

    int rb_fd = bpf_map__fd(probe->maps.ringbuf_local);
    uint32_t rb_size = bpf_map__max_entries(probe->maps.ringbuf_local);
    if (monitor_request(monitor_pid, RB_OP_ATTACH, rb_fd, rb_size, retry_sec) != 0) {
        fprintf(stderr, "[-] Monitor %d rejected the ring buffer\n", monitor_pid);
        goto fail;
    }
    return probe;

fail:
    container_probe_bpf__destroy(probe);
    return NULL;
}

static int prog_fd_of(struct container_probe_bpf *probe, const char *prog_name) {
    struct bpf_program *prog = bpf_object__find_program_by_name(probe->obj, prog_name);
    return prog ? bpf_program__fd(prog) : -1;
}

// Initialization: probes for the base monitor and Syscall Dispatch Map entries.
static int register_pod(struct dispatcher_bpf *disp, json_t *syscalls, struct pod *pod) {
    int hash_fd = bpf_map__fd(disp->maps.pid_syscall_to_index);
    int prog_array_fd = bpf_map__fd(disp->maps.prog_array_map);
    uint32_t max_index = bpf_map__max_entries(disp->maps.prog_array_map);

    // A previous Manager run may have left the prioritized monitor attached
    if (pod->monitor_pid[ROLE_PRIORITIZED] > 0)
        monitor_request(pod->monitor_pid[ROLE_PRIORITIZED], RB_OP_RELEASE, -1, 0, 0);

    struct container_probe_bpf *probe = prepare_probe(pod->monitor_pid[ROLE_BASE], ATTACH_RETRY_SEC);
    if (!probe) return -1;

    size_t n = json_array_size(syscalls);
    pod->slots = calloc(n, sizeof(*pod->slots));
    pod->nslots = 0;
    if (!pod->slots) {
        container_probe_bpf__destroy(probe);
        return -1;
    }

    size_t i;
    json_t *entry;
    json_array_foreach(syscalls, i, entry) {
        json_t *name = json_object_get(entry, "name");
        json_t *number = json_object_get(entry, "number");
        if (!json_is_string(name) || !json_is_integer(number)) continue;

        struct probe_slot *slot = &pod->slots[pod->nslots];
        snprintf(slot->prog_name, sizeof(slot->prog_name), "handle_%s", json_string_value(name));
        int prog_fd = prog_fd_of(probe, slot->prog_name);
        if (prog_fd < 0) {
            fprintf(stderr, "[-] No probe program: %s\n", slot->prog_name);
            continue;
        }
        if (next_index >= max_index) {
            fprintf(stderr, "[-] prog_array_map full (%u entries)\n", max_index);
            break;
        }

        slot->index = next_index++;
        uint64_t key = ((uint64_t)pod->target_pid << 32) | (uint32_t)json_integer_value(number);
        if (bpf_map_update_elem(prog_array_fd, &slot->index, &prog_fd, BPF_ANY) != 0) {
            fprintf(stderr, "[-] Failed to map prog_array[%u] = fd %d\n", slot->index, prog_fd);
            continue;
        }
        if (bpf_map_update_elem(hash_fd, &key, &slot->index, BPF_ANY) != 0)
            fprintf(stderr, "[-] Failed to map hash[%lu] = %u\n", key, slot->index);
        pod->nslots++;
    }

    // prog_array_map now holds the probes, and the probes plus the monitor's
    // fd hold the ring buffer, so the Manager can drop its own fds here.
    container_probe_bpf__destroy(probe);
    pod->active = ROLE_BASE;
    printf("[+] Pod %s: target PID %d, %d probes -> %s\n",
           pod->name, pod->target_pid, pod->nslots, role_container[ROLE_BASE]);
    return 0;
}

// Resource management: move a pod's events to the other monitor.
static int switch_monitor(struct dispatcher_bpf *disp, struct pod *pod, int to, char *err, size_t errlen) {
    if (pod->active == to) return 0;
    if (pod->monitor_pid[to] <= 0) {
        snprintf(err, errlen, "%s has no %s container", pod->name, role_container[to]);
        return -1;
    }
    int from = pod->active;
    int prog_array_fd = bpf_map__fd(disp->maps.prog_array_map);

    // 1. New probes and ring buffer for the target monitor
    struct container_probe_bpf *probe = prepare_probe(pod->monitor_pid[to], 0);
    if (!probe) {
        snprintf(err, errlen, "failed to attach %s of %s", role_container[to], pod->name);
        return -1;
    }

    // 2. Replace the pod's probes in the Probe Program Map
    int replaced = 0;
    for (int i = 0; i < pod->nslots; i++) {
        int prog_fd = prog_fd_of(probe, pod->slots[i].prog_name);
        if (prog_fd < 0) continue;
        if (bpf_map_update_elem(prog_array_fd, &pod->slots[i].index, &prog_fd, BPF_ANY) == 0)
            replaced++;
        else
            fprintf(stderr, "[-] Failed to replace prog_array[%u]\n", pod->slots[i].index);
    }
    container_probe_bpf__destroy(probe);
    pod->active = to;

    // 3. The previous monitor drains what is left and returns to standby
    usleep(SWAP_GRACE_US);
    if (monitor_request(pod->monitor_pid[from], RB_OP_RELEASE, -1, 0, 0) != 0)
        fprintf(stderr, "[-] %s of %s did not confirm the release\n", role_container[from], pod->name);

    printf("[+] Pod %s: %s -> %s (%d/%d probes replaced)\n",
           pod->name, role_container[from], role_container[to], replaced, pod->nslots);
    fflush(stdout);
    return 0;
}

// Register pods that are not known yet. Returns the number of new pods.
static int scan_pods(struct dispatcher_bpf *disp, json_t *syscalls) {
    FILE *ps = popen("crictl ps --name '^proxy$' -q", "r");
    if (!ps) {
        perror("popen(crictl ps)");
        return 0;
    }

    int added = 0;
    char container_id[128];
    while (pod_count < MAX_PODS && fgets(container_id, sizeof(container_id), ps)) {
        container_id[strcspn(container_id, "\n")] = '\0';

        char cmd[256];
        snprintf(cmd, sizeof(cmd), "crictl inspect %s", container_id);
        json_t *root = run_json(cmd);
        const char *sandbox = json_string_value(json_object_get(json_object_get(root, "info"), "sandboxID"));
        int known = 0;
        for (int i = 0; sandbox && i < pod_count; i++)
            if (!strcmp(pods[i].sandbox_id, sandbox)) known = 1;
        if (!sandbox || known) {
            json_decref(root);
            continue;
        }

        struct pod *pod = &pods[pod_count];
        memset(pod, 0, sizeof(*pod));
        snprintf(pod->sandbox_id, sizeof(pod->sandbox_id), "%s", sandbox);
        json_decref(root);

        snprintf(cmd, sizeof(cmd), "crictl inspectp %s", pod->sandbox_id);
        root = run_json(cmd);
        const char *name = json_string_value(json_object_get(
            json_object_get(json_object_get(root, "status"), "metadata"), "name"));
        snprintf(pod->name, sizeof(pod->name), "%s", name ? name : pod->sandbox_id);
        json_decref(root);

        for (int r = 0; r < NR_ROLES; r++)
            pod->monitor_pid[r] = find_monitor_pid(pod->sandbox_id, r);
        pod->target_pid = find_target_pid(pod->sandbox_id);

        if (pod->monitor_pid[ROLE_BASE] <= 0 || pod->target_pid <= 0) {
            fprintf(stderr, "[-] Pod %s: monitor or target PID not found, skipped\n", pod->name);
            continue;
        }
        if (pod->monitor_pid[ROLE_PRIORITIZED] <= 0)
            fprintf(stderr, "[!] Pod %s: no %s container, scale-up disabled\n",
                    pod->name, role_container[ROLE_PRIORITIZED]);

        if (register_pod(disp, syscalls, pod) == 0) {
            pod_count++;
            added++;
        } else {
            free(pod->slots);
        }
    }
    pclose(ps);
    return added;
}

static int open_control_socket(void) {
    if (mkdir(CONTROL_DIR, 0700) != 0 && errno != EEXIST) {
        perror("mkdir " CONTROL_DIR);
        return -1;
    }
    chmod(CONTROL_DIR, 0700);

    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", CONTROL_SOCK);
    int sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        perror("socket");
        return -1;
    }
    unlink(CONTROL_SOCK);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(sock, 8) != 0) {
        perror("bind/listen " CONTROL_SOCK);
        close(sock);
        return -1;
    }
    chmod(CONTROL_SOCK, 0600);
    return sock;
}

static void handle_control(int lsock, struct dispatcher_bpf *disp, json_t *syscalls) {
    int conn = accept4(lsock, NULL, NULL, SOCK_CLOEXEC);
    if (conn < 0) return;
    struct timeval tv = { .tv_sec = 2 };
    setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char line[256] = "";
    ssize_t n = read(conn, line, sizeof(line) - 1);
    if (n <= 0) {
        close(conn);
        return;
    }
    line[n] = '\0';
    line[strcspn(line, "\r\n")] = '\0';

    char cmd[32] = "", arg[128] = "", reply[8192] = "", err[256] = "";
    sscanf(line, "%31s %127s", cmd, arg);

    if (!strcmp(cmd, "scaleup") || !strcmp(cmd, "scaledown")) {
        struct pod *pod = find_pod(arg);
        int to = !strcmp(cmd, "scaleup") ? ROLE_PRIORITIZED : ROLE_BASE;
        if (!pod)
            snprintf(reply, sizeof(reply), "ERR unknown pod %s\n", arg);
        else if (switch_monitor(disp, pod, to, err, sizeof(err)) != 0)
            snprintf(reply, sizeof(reply), "ERR %s\n", err);
        else
            snprintf(reply, sizeof(reply), "OK %s %s\n", pod->name, role_name[pod->active]);
    } else if (!strcmp(cmd, "rescan")) {
        snprintf(reply, sizeof(reply), "OK %d new pods\n", scan_pods(disp, syscalls));
    } else if (!strcmp(cmd, "status")) {
        size_t off = 0;
        for (int i = 0; i < pod_count && off < sizeof(reply) - 256; i++)
            off += snprintf(reply + off, sizeof(reply) - off, "%s %s target=%d base=%d prioritized=%d\n",
                            pods[i].name, role_name[pods[i].active], pods[i].target_pid,
                            pods[i].monitor_pid[ROLE_BASE], pods[i].monitor_pid[ROLE_PRIORITIZED]);
        if (off == 0) snprintf(reply, sizeof(reply), "(no pods)\n");
    } else {
        snprintf(reply, sizeof(reply), "ERR usage: scaleup <pod> | scaledown <pod> | rescan | status\n");
    }

    if (write(conn, reply, strlen(reply)) < 0) perror("write(control)");
    close(conn);
}

int main(void) {
    struct sigaction sa = { .sa_handler = on_signal };   // no SA_RESTART: poll() returns on signal
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);

    bump_nofile_limit();
    rb_size_req = ringbuf_size_from_env();

    struct dispatcher_bpf *skel = dispatcher_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "[-] Failed to load dispatcher BPF\n");
        return 1;
    }
    if (dispatcher_bpf__attach(skel)) {
        fprintf(stderr, "[-] Failed to attach dispatcher BPF\n");
        dispatcher_bpf__destroy(skel);
        return 1;
    }
    printf("[+] dispatcher BPF attached.\n");

    json_error_t error;
    json_t *root = json_load_file(SYSCALL_JSON, 0, &error);
    json_t *syscalls = root ? json_object_get(root, "syscalls") : NULL;
    if (!json_is_array(syscalls)) {
        fprintf(stderr, "[-] Failed to read syscalls from %s: %s\n", SYSCALL_JSON, root ? "format error" : error.text);
        json_decref(root);
        dispatcher_bpf__destroy(skel);
        return 1;
    }

    int added = scan_pods(skel, syscalls);
    printf("[+] %d pods monitored.\n", added);

    int csock = open_control_socket();
    if (csock < 0) {
        json_decref(root);
        dispatcher_bpf__destroy(skel);
        return 1;
    }
    printf("[*] Control socket %s. Press q + ENTER (or Ctrl-C) to quit.\n", CONTROL_SOCK);

    struct pollfd pfd[2] = {
        { .fd = csock, .events = POLLIN },
        { .fd = STDIN_FILENO, .events = POLLIN },
    };
    while (!stop) {
        if (poll(pfd, 2, -1) < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        if (pfd[0].revents & POLLIN)
            handle_control(csock, skel, syscalls);
        if (pfd[1].revents) {
            char buf[64];
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n <= 0)
                pfd[1].fd = -1;     // stdin closed (e.g. run in background): ignore it
            else if (buf[0] == 'q' || buf[0] == 'Q')
                break;
        }
    }

    // Let every active monitor drain before the probes go away
    for (int i = 0; i < pod_count; i++)
        monitor_request(pods[i].monitor_pid[pods[i].active], RB_OP_RELEASE, -1, 0, 0);

    close(csock);
    unlink(CONTROL_SOCK);
    for (int i = 0; i < pod_count; i++) free(pods[i].slots);
    json_decref(root);
    dispatcher_bpf__destroy(skel);
    return 0;
}
