// main_controller.c
#include "dispatcher.skel.h"
#include "container_probe.skel.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <jansson.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/sysinfo.h>  // get_nprocs()
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <sys/time.h>

#define RINGBUF_POLL_MS 100 // ms

static FILE *log_fp = NULL;
static struct timespec g_rt_minus_mono;

struct syscall_event_t {
    __u32 pid;
    __u32 syscall_nr;
    __u64 ts_ns;  // timestamp in nanoseconds
};

#define SYSCALL_JSON "./x86-64_ABI.json"

// ---------------------------------------------------------------------------
// Initialization (privilege-separated design)
// The Manager loads one Container-Specific Probe set (container_probe.bpf.c)
// per pod, each with its own ring buffer, and hands only the ring buffer fd to
// the pod's unprivileged monitor (proxy) over a Unix socket (SCM_RIGHTS).
// The Invocation Map is not pinned: only this process holds its fds.
//
// Environment:
//  RINGBUF_POW2  ring buffer size of each pod as a power of two
//                (default: the template's RINGBUF_SIZE, 1 MiB)
// ---------------------------------------------------------------------------
#define MAX_PODS 100

// Ring buffer size must be a power of two and a multiple of the page size.
#define RINGBUF_POW2_MIN 12
#define RINGBUF_POW2_MAX 30

// Socket path inside the monitor container. The Manager reaches it through
// /proc/<monitor pid>/root, so the monitor needs no hostPath mount.
#define MONITOR_SOCK      "/run/monitor/ringbuf.sock"
#define ATTACH_RETRY_SEC  30    // the monitor may not be listening yet
#define REPLY_TIMEOUT_SEC 10

// Must match Sidecar
#define RB_HANDOFF_MAGIC 0x52494e47  // "RING"
enum { RB_OP_ATTACH = 1, RB_OP_RELEASE = 2 };

struct rb_handoff {
    uint32_t magic;
    uint32_t op;
    uint32_t size;      // ring buffer max_entries; the monitor cannot query it without bpf()
};

struct pod_target {
    uint32_t monitor_pid;   // init PID of the proxy container
    uint32_t pid;           // application PID traced by the dispatcher
};

static uint32_t rb_size_req;        // 0 keeps the template's size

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

static int find_target_pid(const char *sandbox_id) {
    char cmd[256], line[64];
    snprintf(cmd, sizeof(cmd),
             "ps -ef | grep containerd-shim | grep %s | grep -v grep | awk '{print $2}'", sandbox_id);
    if (run_line(cmd, line, sizeof(line)) != 0) return -1;
    int shim_pid = atoi(line);
    if (shim_pid <= 0) return -1;
    printf("[INFO] containerd-shim PID: %d\n", shim_pid);

    snprintf(cmd, sizeof(cmd),
             "pstree -ap %d | grep -E 'sys_generator|postmark' | grep -o ',[0-9]*' | tr -d ','", shim_pid);
    if (run_line(cmd, line, sizeof(line)) != 0) return -1;
    int pid = atoi(line);
    return pid > 0 ? pid : -1;
}

// One entry per running proxy container: its PID and the application PID of its pod.
int find_pod_targets(struct pod_target *out, int *out_count) {
    FILE *ps = popen("crictl ps --name '^proxy$' -q", "r");
    if (!ps) {
        perror("popen(crictl ps)");
        return 1;
    }

    int n = 0;
    char container_id[128];
    while (n < MAX_PODS && fgets(container_id, sizeof(container_id), ps)) {
        container_id[strcspn(container_id, "\n")] = '\0';
        printf("[INFO] Found proxy container ID: %s\n", container_id);

        char cmd[256], sandbox_id[128];
        snprintf(cmd, sizeof(cmd), "crictl inspect %s", container_id);
        json_t *root = run_json(cmd);
        json_t *info = json_object_get(root, "info");
        const char *sandbox = json_string_value(json_object_get(info, "sandboxID"));
        json_int_t monitor_pid = json_integer_value(json_object_get(info, "pid"));
        if (!sandbox || monitor_pid <= 0) {
            fprintf(stderr, "  [!] Failed to read sandboxID/pid of %s\n", container_id);
            json_decref(root);
            continue;
        }
        snprintf(sandbox_id, sizeof(sandbox_id), "%s", sandbox);
        json_decref(root);

        int pid = find_target_pid(sandbox_id);
        if (pid <= 0) {
            fprintf(stderr, "  [!] No application process found in sandbox %s\n", sandbox_id);
            continue;
        }
        printf("[INFO] Mapped proxy PID %lld -> application PID %d\n", (long long)monitor_pid, pid);
        out[n].monitor_pid = (uint32_t)monitor_pid;
        out[n].pid = (uint32_t)pid;
        n++;
    }

    pclose(ps);
    *out_count = n;
    printf("[+] %d pod(s) found.\n", n);
    return 0;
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
// Load a probe set with a fresh ring buffer and hand the ring buffer to the monitor.
static struct container_probe_bpf *prepare_probe(int monitor_pid) {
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
    if (monitor_request(monitor_pid, RB_OP_ATTACH, rb_fd, rb_size, ATTACH_RETRY_SEC) != 0) {
        fprintf(stderr, "[-] Monitor %d rejected the ring buffer\n", monitor_pid);
        goto fail;
    }
    printf("[+] Ring buffer (%u bytes) handed to monitor PID %d\n", rb_size, monitor_pid);
    return probe;

fail:
    container_probe_bpf__destroy(probe);
    return NULL;
}

void register_pods(int hash_fd, int prog_array_fd, json_t *syscalls, struct pod_target *pods, int count) {
    size_t index;
    json_t *entry;

    static uint32_t next_index = 0;
    for (int i = 0; i < count; i++) {
        uint32_t pid = pods[i].pid;
        struct container_probe_bpf *probe = prepare_probe(pods[i].monitor_pid);
        if (!probe) continue;

        json_array_foreach(syscalls, index, entry) {
            json_t *name = json_object_get(entry, "name");
            json_t *number = json_object_get(entry, "number");
            if (!json_is_string(name) || !json_is_integer(number)) continue;

            const char *syscall = json_string_value(name);
            int syscall_nr = json_integer_value(number);

            char prog_name[64];
            snprintf(prog_name, sizeof(prog_name), "handle_%s", syscall);
            struct bpf_program *prog = bpf_object__find_program_by_name(probe->obj, prog_name);
            int prog_fd = prog ? bpf_program__fd(prog) : -1;
            if (prog_fd < 0) {
                fprintf(stderr, "[-] No probe program: %s\n", prog_name);
                continue;
            }

            uint64_t key = ((uint64_t)pid << 32) | syscall_nr;
            uint32_t index_in_array = next_index++;

            if (bpf_map_update_elem(hash_fd, &key, &index_in_array, BPF_ANY) != 0)
                fprintf(stderr, "[-] Failed to map hash[%lu] = %u\n", key, index_in_array);

            if (bpf_map_update_elem(prog_array_fd, &index_in_array, &prog_fd, BPF_ANY) != 0)
                fprintf(stderr, "[-] Failed to map prog_array[%u] = fd %d\n", index_in_array, prog_fd);
            else
                printf("[+] Registered (%d, %d) -> index %u -> %s\n", pid, syscall_nr, index_in_array, prog_name);
        }

        // prog_array_map now holds the probes, and the probes plus the monitor's
        // fd hold the ring buffer, so the Manager can drop its own fds here.
        container_probe_bpf__destroy(probe);
    }
}

int pin_map(struct bpf_map *map, const char *path) {
    if (bpf_map__pin(map, path) != 0) {
        fprintf(stderr, "[-] Failed to pin map to %s\n", path);
        return -1;
    }
    printf("[+] Map pinned to %s\n", path);
    return 0;
}

static inline struct timespec ns_to_ts(uint64_t ns)
{
    struct timespec t = {
        .tv_sec  = ns / 1000000000ULL,
        .tv_nsec = ns % 1000000000ULL
    };
    return t;
}

static int handle_event(void *ctx, void *data, size_t size) {
    const struct syscall_event_t *evt = data;

    // Evoked: MONOTONIC ns → timespec
    struct timespec ev_ts = ns_to_ts(evt->ts_ns);

    // keep the human-readable format
    fprintf(log_fp,
        "Evoked Time=%ld.%06ld, PID=%u syscall=%u\n",
        (long)ev_ts.tv_sec,  (long)(ev_ts.tv_nsec  / 1000),
        evt->pid, evt->syscall_nr);

    return 0;
}

static void compute_offset(void)
{
    struct timespec rt, mono;
    clock_gettime(CLOCK_REALTIME, &rt);
    clock_gettime(CLOCK_MONOTONIC, &mono);

    // g_rt_minus_mono = rt - mono
    g_rt_minus_mono.tv_sec  = rt.tv_sec  - mono.tv_sec;
    long nsec = rt.tv_nsec - mono.tv_nsec;
    g_rt_minus_mono.tv_nsec = nsec;
    if (g_rt_minus_mono.tv_nsec < 0) {
        g_rt_minus_mono.tv_sec -= 1;
        g_rt_minus_mono.tv_nsec += 1000000000L;
    }
}

int main() {
    bump_nofile_limit();
    rb_size_req = ringbuf_size_from_env();

    compute_offset();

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

    if (pin_map(skel->maps.counter, "/sys/fs/bpf/counter") !=0 ) {
        dispatcher_bpf__destroy(skel);
        return 1;
    }

    json_error_t error;
    json_t *root = json_load_file(SYSCALL_JSON, 0, &error);
    if (!root) {
        fprintf(stderr, "[-] Failed to parse syscall JSON: %s\n", error.text);
        return 1;
    }

    json_t *syscalls = json_object_get(root, "syscalls");
    if (!json_is_array(syscalls)) {
        fprintf(stderr, "[-] JSON format error\n");
        json_decref(root);
        return 1;
    }

    
    int hash_fd = bpf_map__fd(skel->maps.pid_syscall_to_index);
    int prog_fd = bpf_map__fd(skel->maps.prog_array_map);
    if (hash_fd < 0 || prog_fd < 0) {
        fprintf(stderr, "[-] Failed to get map fds\n");
        return 1;
    }
    
    struct pod_target pods[MAX_PODS];
    int count = 0;
    find_pod_targets(pods, &count);

    register_pods(hash_fd, prog_fd, syscalls, pods, count);


    // log file
    char file[64] = "syscalls_all.log";
    log_fp = fopen(file, "w");
    if (!log_fp) {
        perror("fopen");
        goto cleanup;
    }
    setvbuf(log_fp, NULL, _IOFBF, 1<<20);

    // ring buffer
    int rb_fd = bpf_map__fd(skel->maps.ringbuf_local);
    struct ring_buffer *rb = ring_buffer__new(rb_fd, handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        goto cleanup;
    }
    
    while (1) {
        int err = ring_buffer__poll(rb, RINGBUF_POLL_MS);
        if (err < 0 && err != -EINTR) {
            fprintf(stderr, "ring_buffer__poll error: %d\n", err);
            break;
        }
    }

cleanup:
    dispatcher_bpf__destroy(skel);
    return 0;
}