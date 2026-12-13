# Application-observed overhead

Measures the system call round-trip latency seen by the application: from the call in user space, through the kernel, until control returns to user space. Every compared design runs its collection logic on the system call entry path, so its cost is added to this latency.

The workload is the custom benchmark in `Experiments/Benchmark/Custom/For_Application-observed_overhead`. It issues ten system calls back to back in each application container and, when it finishes, prints one `CSV,...` line per system call with the call count, mean, p50, p99, minimum and maximum round-trip latency. Each application container is limited to 30m CPU.

## Compared designs

| Design | Folder | `GEN_LABEL` | Collector |
|---|---|---|---|
| No-Collect | `Experiments/Benchmark/Custom/For_Application-observed_overhead/config.yaml` | `baseline` | none |
| Cen-eBPF | `Centralized_eBPF` | `central` | One privileged collector Pod for all application containers (`pod.yaml`, 30m per application container) |
| Dis-eBPF | `Distributed_eBPF` | `distributed` | One privileged collector per Pod; every collector attaches its own probe to the tracepoint |
| SCALE | `SCALE` | `scale` | See [SCALE/README.md](SCALE/README.md) |

Build the eBPF collector images on the libbpf base image (see `Setting` in the top-level README) and set the images in each `pod.yaml`.

## Run

For each design and each number of application containers `N`:

1. Deploy the application containers and scale them to `N`.
   - No-Collect and Cen-eBPF: `kubectl apply -f Experiments/Benchmark/Custom/For_Application-observed_overhead/config.yaml`, then `kubectl scale deployment sys-gen --replicas=N`. Set `GEN_LABEL` accordingly.
   - Dis-eBPF and SCALE: the Pods in the design's `pod.yaml` contain both the application container and its collector. Scale `exp2` to `N`.
2. Start the collector.
   - Cen-eBPF: deploy `Centralized_eBPF/pod.yaml` after every `sys-gen` Pod is Running. The collector registers the running `sys_generator` processes when it starts, and exits with an error if it finds none. Set its CPU limit to `30m x N`.
   - Dis-eBPF: `Distributed_eBPF/Script/exp3_centralized_ebpf.sh` starts `syscall_collector` in the `proxy` container of every Pod.
   - SCALE: start the Manager as described in [SCALE/README.md](SCALE/README.md).
3. Send `SIGUSR1` to every benchmark and collect the CSV output after `GEN_DURATION_SEC` (30 s). `Experiments/Benchmark/Custom/For_Application-observed_overhead/exe.sh` lists the commands for each design, for example:
   ```
   kubectl get pods -l app=exp2 -o name | xargs -P 32 -I{} kubectl exec {} -c sys-gen -- sh -c 'kill -USR1 1'
   kubectl logs -l app=exp2 -c sys-gen --tail=-1 | grep '^CSV,' > result_scale_N<N>.csv
   ```
