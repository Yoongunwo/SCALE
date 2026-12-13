# SCALE: application-observed overhead

System call round-trip latency observed by the application when SCALE collects its events.

## Layout

| Path | Runs on | Contents |
|---|---|---|
| `Control/` | worker node (root) | Manager: Syscall Dispatchers (`dispatcher.bpf.c`), Container-Specific Probe template (`container_probe.bpf.c`), `main_controller.c` |
| `Sidecar/` | Pod (`proxy`, unprivileged) | Monitoring Container: receives its ring buffer from the Manager and writes `syscall_log.txt` |
| `pod.yaml` | master node | Pod with the application container (`sys-gen`) and one Monitoring Container (`proxy`) |

## Measurement code

- The latency is measured by the benchmark itself (`sys_generator` prints `CSV,` lines with per-system-call round-trip latency), not by SCALE. `GEN_LABEL=scale` in `pod.yaml` tags its output.
- The dispatcher has no counter, so the collection path is the same as in SCALE.
- Monitor log: `/var/log/monitor/syscall_log.txt` in `proxy` (`<CLOCK_REALTIME_COARSE sec.usec> PID=<pid> syscall=<nr>`), polled every 50 ms.

## Run

1. Build the Monitoring Container image from `Sidecar/Dockerfile` and set it as the `proxy` image in `pod.yaml`. Build the application image from `Experiments/Benchmark/Custom/For_Application-observed_overhead`.
2. Deploy `pod.yaml` on the master node and scale the Deployment to the number of Pods `N` of the experiment (`kubectl scale deployment exp2 --replicas=N`). Wait until all Pods are `Running`.
3. On the worker node, build and start the Manager from the `Control` directory:
   ```
   cd Control
   make
   sudo ./build/main_controller        # 1 MiB ring buffer per Pod; change with: sudo RINGBUF_POW2=<n> ./build/main_controller
   ```
   It registers every running Pod, hands each `proxy` its ring buffer, and waits. Keep it running until the measurement is read, then press `q` + Enter.
4. Start the benchmark in every Pod (it waits for `SIGUSR1`) and collect its CSV output after `GEN_DURATION_SEC` (30 s):
   ```
   kubectl get pods -l app=exp2 -o name | xargs -P 32 -I{} kubectl exec {} -c sys-gen -- sh -c 'kill -USR1 1'
   kubectl logs -l app=exp2 -c sys-gen --tail=-1 | grep '^CSV,' > result_scale_N<N>.csv
   ```
   See `Experiments/Benchmark/Custom/For_Application-observed_overhead/exe.sh` for the commands used for every design.

## Differences from `SCALE/` (top level)

This copy keeps the initialization and privilege separation of SCALE (the Manager loads the probes and hands each Pod's ring buffer to its unprivileged `proxy` over `/run/monitor/ringbuf.sock`) and adds only the measurement code above. For a controlled measurement it omits:

- `proxy-prioritized` and the Resource Manager (one Monitoring Container per Pod, fixed CPU)
- `sched_process_fork`/`sched_process_exit` tracking (the benchmark issues its system calls from the registered process)
- Invocation Map: `HASH`/`PROG_ARRAY` with 16384 entries (47 Pods x 343 system calls), so that an overflow fails with an error instead of evicting entries.
