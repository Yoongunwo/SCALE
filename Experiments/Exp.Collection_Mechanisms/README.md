# Comparison with existing collection mechanisms

Compares SCALE with centralized and distributed system call collectors as the number of application containers grows.

| Experiment | Folder | Metric | Workload |
|---|---|---|---|
| Collection rate | `Exp.Throughput` | System calls collected per second | Custom benchmark (`Experiments/Benchmark/Custom/normal`) |
| Data loss | `Exp.Drop` | Share of issued system calls that never reach user space | Postmark (`Experiments/Benchmark/Postmark`) |
| Kernel-to-user latency | `Exp.Latency` | Time from the system call entry in the kernel until the event is read in user space | Custom benchmark (`Experiments/Benchmark/Custom/normal`) |

Each experiment folder has the same structure:

| Subfolder | Design | Collectors |
|---|---|---|
| `Centralized/` | One privileged collector for all application containers | auditd, Perf, Sysdig (kernel module), eBPF |
| `Distributed/` | One collector per Pod, each attaching its own probe | Perf, ftrace, eBPF (`bpf`/`ebpf`); `Exp.Latency` also has auditd and fentry/fexit |
| `SCALE/` | SCALE | See the `README.md` in each `SCALE/` folder |

## Resource budget

Each Monitoring Container in SCALE and in the distributed collectors gets the same CPU limit, and eBPF-based collectors use a 1 MB ring buffer. A centralized collector gets the per-container budget multiplied by the number of application containers. Set the CPU limits in each `pod.yaml` for the run.

## Running a baseline

1. Build the collector image from the baseline's `Dockerfile`. eBPF-based collectors need the libbpf base image (see `Setting` in the top-level README). Set the image and your worker node in its `pod.yaml`.
2. Deploy the application containers and the collector, and wait until all Pods are Running.
   - Distributed: the `pod.yaml` holds both the benchmark (`sys-gen`) and the collector (`proxy`) in every Pod.
   - Centralized: deploy the benchmark from `Experiments/Benchmark` and the collector Pod from the baseline's `pod.yaml`.
3. Start the collectors.
   - Distributed: an `exp3_*.sh` script starts `syscall_collector` in the `proxy` container of every Pod, waits for the given duration, and stops it. Run it with `--help` for its options. Folders without such a script use the same steps by hand with `kubectl exec`.
   - Centralized: auditd and Sysdig are driven by `auditd.sh` and `sysdig.sh` (Sysdig: see `Readmd.md` and `Sysdig.txt`). The eBPF and Perf collectors are started in their collector Pod.
4. Start the workload (see `Experiments/Benchmark/README.md`): `Benchmark/Custom/normal/exe.sh` sends `SIGUSR1` to the custom benchmark, and `Benchmark/Postmark/postmark.sh` sends `SIGCONT` to Postmark.
5. Read the results.
   - Collection rate and data loss: compare the issued count from the eBPF counter (`read_counter`, `map_reader`) with the number of collected events (log lines; `result.sh` sums them over the Pods).
   - Kernel-to-user latency: each collector logs the kernel timestamp and the user-space receive time of every event. `Exp.Latency/Distributed/bpf/Script` (`get_time.sh`, `test.sh`, `result.py`) and `Exp.Latency/Centralized/Centralized_auditd/get_latency.sh` compute the latency from these logs.
