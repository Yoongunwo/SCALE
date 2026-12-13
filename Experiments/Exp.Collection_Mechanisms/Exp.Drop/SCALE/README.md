# SCALE: data loss

Data loss of SCALE under the Postmark benchmark.

## Layout

| Path | Runs on | Contents |
|---|---|---|
| `Control_drop/` | worker node (root) | Manager: Syscall Dispatchers (`dispatcher.bpf.c`), Container-Specific Probe template (`container_probe.bpf.c`), `main_controller.c`, `read_counter.c`, `read_test_counter.c` |
| `Sidecar_drop/` | Pod (`proxy`, unprivileged) | Monitoring Container: receives its ring buffer from the Manager and writes `syscall_log.txt` |
| `pod_postmark.yaml` | master node | Pod with the application container (`sys-gen`) and one Monitoring Container (`proxy`) |

## Measurement code

The loss is split by where it happens:

| Point | Map / file | Read with | Meaning |
|---|---|---|---|
| dispatcher, before the tail call | `counter` at `/sys/fs/bpf/counter` | `sudo ./build/read_counter` | system calls that should be collected |
| dispatcher, tail call failed | `drop` at `/sys/fs/bpf/drop` | `sudo ./build/read_counter` | events that never reached a probe |
| probe, after a successful ring buffer reservation | probe `counter` at `/sys/fs/bpf/test_counter` | `sudo ./build/read_test_counter` | events written to the ring buffer |
| Monitoring Container | `/var/log/monitor/syscall_log.txt` | `wc -l` | events collected |

`counter - test_counter` is lost because the ring buffer was full, and `test_counter - log lines` was written but not yet consumed. The probe sets of all Pods share one `test_counter` map (key = PID), pinned by the Manager. The Monitoring Container polls every 1 ms (`RINGBUF_POLL_MS` in `pod_postmark.yaml`).

## Run

1. Build the Monitoring Container image from `Sidecar_drop/Dockerfile` and set it as the `proxy` image in `pod_postmark.yaml`. Build the application image from `Experiments/Benchmark/Postmark`.
2. Deploy `pod_postmark.yaml` on the master node and scale the Deployment to the number of Pods `N` of the experiment (`kubectl scale deployment scale-proxy --replicas=N`). Wait until all Pods are `Running`.
3. On the worker node, build and start the Manager from the `Control_drop` directory:
   ```
   cd Control_drop
   make
   sudo ./build/main_controller        # 1 MiB ring buffer per Pod; change with: sudo RINGBUF_POW2=<n> ./build/main_controller
   ```
   It registers every running Pod, hands each `proxy` its ring buffer, and waits. Keep it running until the measurement is read, then press `q` + Enter.
4. Postmark starts stopped (`PM_MODE=sleep`) so that it runs after registration. Resume it in every Pod:
   ```
   bash ../../../Benchmark/Postmark/postmark.sh "" scale-proxy sys-gen
   ```
5. After Postmark finishes, stop the collector so that it drains the ring buffer and flushes its log (the container stays up), then read the counters and the log:
   ```
   kubectl exec <pod> -c proxy -- sh -c 'kill -INT $(grep -l syscall_collect /proc/[0-9]*/comm | cut -d/ -f3)'
   kubectl exec <pod> -c proxy -- wc -l syscall_log.txt
   sudo ./build/read_counter          # counter and drop
   sudo ./build/read_test_counter     # test_counter
   ```
6. Before the next run, remove the pins: `sudo rm -f /sys/fs/bpf/counter /sys/fs/bpf/drop /sys/fs/bpf/test_counter`.

## Differences from `SCALE/` (top level)

This copy keeps the initialization and privilege separation of SCALE (the Manager loads the probes and hands each Pod's ring buffer to its unprivileged `proxy` over `/run/monitor/ringbuf.sock`) and adds only the measurement code above. For a controlled measurement it omits:

- `proxy-prioritized` and the Resource Manager (one Monitoring Container per Pod, fixed CPU)
- `sched_process_fork`/`sched_process_exit` tracking (the benchmark issues its system calls from the registered process)
- Invocation Map: `LRU_HASH`/`PROG_ARRAY` with 4480 entries (13 Pods x 343 system calls).
