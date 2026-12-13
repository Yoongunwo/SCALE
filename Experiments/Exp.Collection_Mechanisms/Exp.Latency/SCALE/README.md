# SCALE: kernel-to-user latency

Kernel-to-user latency of SCALE: time from system call entry in the kernel to the moment the Monitoring Container reads the event.

## Layout

| Path | Runs on | Contents |
|---|---|---|
| `Control/` | worker node (root) | Manager: Syscall Dispatchers (`dispatcher.bpf.c`), Container-Specific Probe template (`container_probe.bpf.c`), `main_controller.c`, `read_counter.c` |
| `Sidecar/` | Pod (`proxy`, unprivileged) | Monitoring Container: receives its ring buffer from the Manager and writes `syscall_log.txt` |
| `pod.yaml` | master node | Pod with the application container (`sys-gen`) and one Monitoring Container (`proxy`) |

## Measurement code

- **Entry timestamp**: the dispatcher additionally attaches `raw_syscalls/sys_enter`. For each registered `(PID, system call)` it writes `bpf_ktime_get_ns()` (`CLOCK_MONOTONIC`) into the Manager's own ring buffer, and the Manager writes `syscalls_all.log` in the `Control` directory: `Evoked Time=<sec.usec>, PID=<pid> syscall=<nr>`.
- **Read timestamp**: the Monitoring Container writes `/var/log/monitor/syscall_log.txt` with `CLOCK_MONOTONIC`: `<sec.usec> PID=<pid> syscall=<nr>`. Both clocks are the host's monotonic clock, so the two logs can be subtracted directly.
- `result/latency_proposed.py` pairs the two logs in order and reports the mean, standard deviation, minimum and maximum latency (set `PATH_EVOKED` and `PATH_LATER`).
- The dispatcher also has a `counter` map pinned at `/sys/fs/bpf/counter`, but it is not incremented in this experiment.

## Run

1. Build the Monitoring Container image from `Sidecar/Dockerfile` and set it as the `proxy` image in `pod.yaml`. Build the application image from `Experiments/Benchmark/Custom/normal`.
2. Deploy `pod.yaml` on the master node and scale the Deployment to the number of Pods `N` of the experiment (`kubectl scale deployment exp2 --replicas=N`). Wait until all Pods are `Running`.
3. On the worker node, build and start the Manager from the `Control` directory:
   ```
   cd Control
   make
   sudo ./build/main_controller        # 1 MiB ring buffer per Pod; change with: sudo RINGBUF_POW2=<n> ./build/main_controller
   ```
   It registers every running Pod, hands each `proxy` its ring buffer, and waits. Keep it running until the measurement is read, then press `q` + Enter.
4. Start the benchmark in every Pod (it waits for `SIGUSR1`):
   ```
   kubectl get pods -l app=exp2 -o name | xargs -P 32 -I{} kubectl exec {} -c sys-gen -- sh -c 'kill -USR1 1'
   ```
5. Copy the two logs (paths relative to this folder) and compute the latency:
   ```
   cp Control/syscalls_all.log result/host.log
   kubectl exec <pod> -c proxy -- cat syscall_log.txt > result/pod.log
   python3 result/latency_proposed.py
   ```
   `Script/memo.sh` prints the duration and line count of every Pod's log.
6. The Manager has no quit prompt in this experiment (it keeps polling its ring buffer); stop it with Ctrl-C, then `sudo rm -f /sys/fs/bpf/counter`.

## Differences from `SCALE/` (top level)

This copy keeps the initialization and privilege separation of SCALE (the Manager loads the probes and hands each Pod's ring buffer to its unprivileged `proxy` over `/run/monitor/ringbuf.sock`) and adds only the measurement code above. For a controlled measurement it omits:

- `proxy-prioritized` and the Resource Manager (one Monitoring Container per Pod, fixed CPU)
- `sched_process_fork`/`sched_process_exit` tracking (the benchmark issues its system calls from the registered process)
- Invocation Map: `LRU_HASH`/`PROG_ARRAY` with 4480 entries (13 Pods x 343 system calls).
