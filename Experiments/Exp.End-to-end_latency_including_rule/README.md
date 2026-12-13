# End-to-end latency including rule filtering

Measures the time from a system call until a rule engine has evaluated the event: collection plus rule matching. Each collector writes its events to a log file, and a rule engine reads that file, matches every event against `rules.json`, and writes `ALERT` or `PASS` lines with a `CLOCK_MONOTONIC` timestamp to `/app/alert.log`. The end-to-end latency of an event is the alert timestamp minus the event timestamp in the log line.

The workload is the custom benchmark (`Experiments/Benchmark/Custom/normal`). `rules.json` matches events by system call number (for example `execve` and `openat`).

| Folder | Design | Collector + rule engine |
|---|---|---|
| `Centralized` | One privileged Pod (`central-ebpf`) collects for all application containers and runs one rule engine. CPU limit 30m per application container (300m for 10) | `collector.c` writes `/app/syscalls.log`, `syscall_rule_engine.c` reads it |
| `Distributed` | Every Pod has its own privileged `proxy` (30m) that runs a collector and a rule engine | `entrypoint.sh` builds both, starts `syscall_collector` in the background and `syscall_rule_engine` in the foreground. The rule engine reads `/app/syscall_log.txt` |

## Run

1. Build the images from `Centralized/Dockerfile` and `Distributed/Sidecar/Dockerfile` on the libbpf base image (see `Setting` in the top-level README), and the benchmark image from `Experiments/Benchmark/Custom/normal`. Set the images, your worker node, and the host log directory (`/var/log/scale-exp` by default) in each `pod.yaml`.
2. Deploy one design:
   - Centralized: `kubectl apply -f Centralized/pod.yaml`. The file holds the collector Pod and the benchmark Deployment `exp` (10 replicas). Wait until the benchmark Pods are Running. Then start the collector and the rule engine in the `proxy` container of `central-ebpf`:
     ```
     kubectl exec -it central-ebpf -c proxy -- bash
     make
     ./collector &
     ./syscall_rule_engine
     ```
     The collector registers the running `sys_generator` or `postmark` processes when it starts.
   - Distributed: `kubectl apply -f Distributed/pod.yaml`. The file holds two Deployments with the label `app: exp2`: `exp` (10 Pods, `proxy` limit 30m) and `exp2` (1 Pod, `proxy` limit 75m). Every `proxy` starts its collector and rule engine on its own.
3. Send `SIGUSR1` to every benchmark (see `Experiments/Benchmark/README.md`).
4. Compute the latency from `alert.log` and the collector log in each `proxy` container.
