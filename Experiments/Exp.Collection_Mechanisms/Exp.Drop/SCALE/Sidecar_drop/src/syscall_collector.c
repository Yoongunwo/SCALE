// syscall_collector.c
//
// Unprivileged monitor. It receives a ring buffer fd from the host Manager over
// a Unix socket (SCM_RIGHTS) and consumes it via mmap + epoll.
// It never calls bpf() or perf_event_open(), so it runs with all capabilities
// dropped. libbpf's ring_buffer__new() is not used because it issues
// bpf(BPF_OBJ_GET_INFO_BY_FD), which an unprivileged process cannot call on
// 5.15 kernels with kernel.unprivileged_bpf_disabled set.
//
// Requests from the Manager on the socket:
//  ATTACH  (+ ring buffer fd)  start consuming the ring buffer
//  RELEASE                     drain the ring buffer, then wait for the next ATTACH
//
// Log: /var/log/monitor/syscall_log.txt, one line per event
//  "<sec>.<usec> PID=<pid> syscall=<nr>"
// Drop experiment: polls every 1 ms by default. The probe-side counter of
// written events is pinned by the Manager (Control_drop/build/read_test_counter);
// stop with SIGINT/SIGTERM to flush the log before counting its lines.
//
// Environment:
//  RINGBUF_POLL_MS  epoll timeout in ms (default 1)
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SOCK_PATH "/run/monitor/ringbuf.sock"
// Writable volume (emptyDir) of this pod; the root filesystem is read-only.
#define LOG_PATH  "/var/log/monitor/syscall_log.txt"
#define DEFAULT_POLL_MS 1

// Must match Control
#define RB_HANDOFF_MAGIC 0x52494e47  // "RING"
enum { RB_OP_ATTACH = 1, RB_OP_RELEASE = 2 };

struct rb_handoff {
    uint32_t magic;
    uint32_t op;
    uint32_t size;      // ATTACH: ring buffer max_entries (data area size)
};

// Drain on RELEASE: records still being written by a probe are waited for,
// up to this long.
#define DRAIN_TIMEOUT_MS 200

struct syscall_event_t {
    uint32_t pid;
    uint32_t syscall_nr;
};

struct ringbuf {
    int fd;                         // -1 while no ring buffer is attached
    uint32_t size;
    long page_size;
    unsigned long mask;
    unsigned long *consumer_pos;    // only writable page
    unsigned long *producer_pos;    // read-only
    void *data;                     // read-only, mapped twice back-to-back by the kernel
    unsigned long long events;      // consumed since ATTACH
};

static volatile sig_atomic_t stop;
static FILE *log_fp = NULL;

static void on_signal(int sig) {
    (void)sig;
    stop = 1;
}

static void handle_event(const void *data, uint32_t len) {
    const struct syscall_event_t *evt = data;
    struct timespec ts;
    if (len < sizeof(*evt)) return;
    clock_gettime(CLOCK_REALTIME_COARSE, &ts);
    fprintf(log_fp, "%ld.%06ld PID=%u syscall=%u\n",
            ts.tv_sec, ts.tv_nsec / 1000, evt->pid, evt->syscall_nr);
}

// Log evidence that this process holds no BPF privilege.
// bpf()/perf_event_open() are called with NULL args: if allowed they would
// fail with EINVAL/EFAULT, so EPERM means they are blocked.
static void report_privilege_state(void) {
    FILE *fp = fopen("/proc/self/status", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (!strncmp(line, "CapEff:", 7) || !strncmp(line, "NoNewPrivs:", 11) ||
                !strncmp(line, "Seccomp:", 8))
                printf("[self-check] %s", line);
        }
        fclose(fp);
    }

    long ret = syscall(SYS_bpf, BPF_MAP_CREATE, NULL, 0);
    printf("[self-check] bpf() -> %ld (%s)\n", ret, ret < 0 ? strerror(errno) : "allowed");
    ret = syscall(SYS_perf_event_open, NULL, 0, -1, -1, 0);
    printf("[self-check] perf_event_open() -> %ld (%s)\n", ret, ret < 0 ? strerror(errno) : "allowed");
}

static int listen_socket(void) {
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", SOCK_PATH);

    int lsock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lsock < 0) {
        perror("socket");
        return -1;
    }
    unlink(SOCK_PATH);
    if (bind(lsock, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(lsock, 4) < 0) {
        perror("bind/listen");
        close(lsock);
        return -1;
    }
    return lsock;
}

// Same layout libbpf uses: page 0 = consumer_pos (RW),
// from page 1 = producer_pos page + data area mapped twice (RO).
static int ringbuf_map(struct ringbuf *rb, int fd, uint32_t size) {
    long page_size = sysconf(_SC_PAGESIZE);
    if (size == 0 || (size & (size - 1)) || size % page_size) {
        fprintf(stderr, "[-] Invalid ring buffer size: %u\n", size);
        return -1;
    }

    void *cons = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (cons == MAP_FAILED) {
        perror("mmap(consumer)");
        return -1;
    }
    void *prod = mmap(NULL, page_size + 2 * (size_t)size, PROT_READ, MAP_SHARED, fd, page_size);
    if (prod == MAP_FAILED) {
        perror("mmap(producer)");
        munmap(cons, page_size);
        return -1;
    }

    rb->fd = fd;
    rb->size = size;
    rb->page_size = page_size;
    rb->mask = size - 1;
    rb->consumer_pos = cons;
    rb->producer_pos = prod;
    rb->data = (char *)prod + page_size;
    rb->events = 0;
    return 0;
}

static void ringbuf_unmap(struct ringbuf *rb) {
    if (rb->fd < 0) return;
    munmap(rb->consumer_pos, rb->page_size);
    munmap(rb->producer_pos, rb->page_size + 2 * (size_t)rb->size);
    close(rb->fd);
    rb->fd = -1;
}

static inline uint32_t roundup_len(uint32_t len) {
    len &= ~(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT);
    len += BPF_RINGBUF_HDR_SZ;
    return (len + 7) / 8 * 8;
}

// Port of libbpf's ringbuf_process_ring().
static void ringbuf_consume(struct ringbuf *rb) {
    unsigned long cons_pos, prod_pos;
    int got_new;

    if (rb->fd < 0) return;
    cons_pos = __atomic_load_n(rb->consumer_pos, __ATOMIC_ACQUIRE);
    do {
        got_new = 0;
        prod_pos = __atomic_load_n(rb->producer_pos, __ATOMIC_ACQUIRE);
        while (cons_pos < prod_pos) {
            uint32_t *len_ptr = (uint32_t *)((char *)rb->data + (cons_pos & rb->mask));
            uint32_t len = __atomic_load_n(len_ptr, __ATOMIC_ACQUIRE);

            // record not yet committed by the producer
            if (len & BPF_RINGBUF_BUSY_BIT)
                return;

            got_new = 1;
            cons_pos += roundup_len(len);
            if (!(len & BPF_RINGBUF_DISCARD_BIT)) {
                handle_event((char *)len_ptr + BPF_RINGBUF_HDR_SZ, len);
                rb->events++;
            }
            __atomic_store_n(rb->consumer_pos, cons_pos, __ATOMIC_RELEASE);
        }
    } while (got_new);
}

// Consume until every reserved record has been committed and read.
static void ringbuf_drain(struct ringbuf *rb) {
    for (int waited = 0; rb->fd >= 0; waited++) {
        ringbuf_consume(rb);
        unsigned long cons = __atomic_load_n(rb->consumer_pos, __ATOMIC_ACQUIRE);
        unsigned long prod = __atomic_load_n(rb->producer_pos, __ATOMIC_ACQUIRE);
        if (cons >= prod) return;
        if (waited >= DRAIN_TIMEOUT_MS) {
            fprintf(stderr, "[-] Drain timed out with %lu bytes pending\n", prod - cons);
            return;
        }
        usleep(1000);
    }
}

static void detach(struct ringbuf *rb, int ep) {
    if (rb->fd < 0) return;
    ringbuf_drain(rb);
    epoll_ctl(ep, EPOLL_CTL_DEL, rb->fd, NULL);
    printf("[+] Released ring buffer after %llu events\n", rb->events);
    ringbuf_unmap(rb);
    fflush(log_fp);
}

// Handle one ATTACH/RELEASE request and reply with a 4-byte status (0 = ok).
static void handle_request(int lsock, struct ringbuf *rb, int ep) {
    int conn = accept4(lsock, NULL, NULL, SOCK_CLOEXEC);
    if (conn < 0) {
        if (errno != EINTR) perror("accept");
        return;
    }
    struct timeval tv = { .tv_sec = 2 };
    setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct rb_handoff msg;
    struct iovec iov = { .iov_base = &msg, .iov_len = sizeof(msg) };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr mh = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = ctrl.buf, .msg_controllen = sizeof(ctrl.buf),
    };
    ssize_t n = recvmsg(conn, &mh, MSG_CMSG_CLOEXEC);

    int fd = -1;
    struct cmsghdr *cm = n > 0 ? CMSG_FIRSTHDR(&mh) : NULL;
    if (cm && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
        cm->cmsg_len == CMSG_LEN(sizeof(int)))
        memcpy(&fd, CMSG_DATA(cm), sizeof(int));

    int32_t status = -EINVAL;
    if (n != sizeof(msg) || msg.magic != RB_HANDOFF_MAGIC) {
        fprintf(stderr, "[-] Ignoring malformed request\n");
    } else if (msg.op == RB_OP_ATTACH && fd >= 0) {
        // A new ATTACH while attached (e.g. the Manager restarted) replaces the old ring
        detach(rb, ep);
        struct epoll_event ev = { .events = EPOLLIN };
        if (ringbuf_map(rb, fd, msg.size) == 0) {
            ev.data.fd = fd;
            if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0) {
                fd = -1;    // owned by rb now
                status = 0;
                printf("[+] Attached ring buffer (size %u)\n", msg.size);
            } else {
                perror("epoll_ctl");
                fd = -1;
                ringbuf_unmap(rb);
            }
        }
    } else if (msg.op == RB_OP_RELEASE) {
        detach(rb, ep);
        status = 0;
    } else {
        fprintf(stderr, "[-] Unknown request op %u\n", msg.op);
    }

    if (fd >= 0) close(fd);
    if (write(conn, &status, sizeof(status)) != sizeof(status))
        perror("write(status)");
    close(conn);
    fflush(stdout);
}

int main(void) {
    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    int poll_ms = DEFAULT_POLL_MS;
    const char *poll_env = getenv("RINGBUF_POLL_MS");
    if (poll_env) {
        int val = atoi(poll_env);
        if (val > 0)
            poll_ms = val;
        else
            fprintf(stderr, "[-] Invalid RINGBUF_POLL_MS value: %s, using default %dms\n",
                    poll_env, DEFAULT_POLL_MS);
    }

    report_privilege_state();

    log_fp = fopen(LOG_PATH, "w");
    if (!log_fp) {
        fprintf(stderr, "[-] fopen %s: %s\n", LOG_PATH, strerror(errno));
        return 1;
    }

    int lsock = listen_socket();
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event lev = { .events = EPOLLIN, .data.fd = lsock };
    if (lsock < 0 || ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, lsock, &lev) < 0) {
        perror("epoll");
        fclose(log_fp);
        return 1;
    }

    struct ringbuf rb = { .fd = -1 };
    printf("[+] Monitor waiting on %s -> %s (poll %d ms)\n", SOCK_PATH, LOG_PATH, poll_ms);
    fflush(stdout);

    struct epoll_event evs[2];
    while (!stop) {
        // No ring buffer yet: sleep until the Manager connects
        int n = epoll_wait(ep, evs, 2, rb.fd < 0 ? -1 : poll_ms);
        if (n < 0 && errno != EINTR) {
            perror("epoll_wait");
            break;
        }
        for (int i = 0; i < n; i++)
            if (evs[i].data.fd == lsock)
                handle_request(lsock, &rb, ep);
        ringbuf_consume(&rb);
    }

    // SIGINT/SIGTERM: consume what is left and flush the log
    detach(&rb, ep);
    close(lsock);
    unlink(SOCK_PATH);
    fflush(log_fp);
    fclose(log_fp);
    fflush(stdout);
    return 0;
}
