# SCALE: collection rate

Collection rate (system calls collected per second) of SCALE under the custom benchmark.

## Layout

| Path | Runs on | Contents |
|---|---|---|
| `Control/` | worker node (root) | Manager: Syscall Dispatchers (`dispatcher.bpf.c`), Container-Specific Probe template (`container_probe.bpf.c`), `main_controller.c`, `read_counter.c` |
| `Sidecar/` | Pod (`proxy`, unprivileged) | Monitoring Container: receives its ring buffer from the Manager and writes `syscall_log.txt` |
| `pod.yaml` | master node | Pod with the application container (`sys-gen`) and one Monitoring Container (`proxy`) |

## Measurement code

- **Dispatcher `counter`** (per-CPU hash, key = PID): incremented by each dispatcher before the tail call, i.e. the number of system calls that should be collected. The Manager pins it at `/sys/fs/bpf/counter`; `sudo ./build/read_counter` prints it per Pod.
- **Monitor log**: `/var/log/monitor/syscall_log.txt` in `proxy`, one line `<CLOCK_REALTIME_COARSE sec.usec> PID=<pid> syscall=<nr>` per collected event. The ring buffer is polled every 50 ms (`RINGBUF_POLL_MS`).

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
4. Start the benchmark in every Pod. `sys_generator` waits for `SIGUSR1` so that it starts after registration:
   ```
   kubectl get pods -l app=exp2 -o name | xargs -P 32 -I{} kubectl exec {} -c sys-gen -- sh -c 'kill -USR1 1'
   ```
5. Collection rate per Pod = log lines / (last timestamp - first timestamp):
   ```
   kubectl exec <pod> -c proxy -- sh -c 'wc -l < syscall_log.txt; head -n 1 syscall_log.txt; tail -n 2 syscall_log.txt | head -n 1'
   ```
   `sudo ./build/read_counter` gives the number of system calls issued, for comparison.
6. Before the next run, remove the pin: `sudo rm -f /sys/fs/bpf/counter`.

## Differences from `SCALE/` (top level)

This copy keeps the initialization and privilege separation of SCALE (the Manager loads the probes and hands each Pod's ring buffer to its unprivileged `proxy` over `/run/monitor/ringbuf.sock`) and adds only the measurement code above. For a controlled measurement it omits:

- `proxy-prioritized` and the Resource Manager (one Monitoring Container per Pod, fixed CPU)
- `sched_process_fork`/`sched_process_exit` tracking (the benchmark issues its system calls from the registered process)
- Invocation Map: `LRU_HASH`/`PROG_ARRAY` with 4480 entries (13 Pods x 343 system calls). Raise `max_entries` in `dispatcher.bpf.c` for more Pods.
