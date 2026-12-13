# SCALE: Differentiated Resource Allocation for Timely System Call Auditing in Containerized Environments

This repository provides **SCALE**, a differential distributed system call event collection framework for containerized workloads. SCALE adopts the sidecar pattern, where a monitoring container is deployed alongside the application container. Only a per-node Manager holds kernel privileges: it loads the eBPF programs and passes each monitoring container a handle to its own event buffer, so monitoring containers run without capabilities, root, or host mounts.

# Overview

<div align="center">
    <img width="600" height="340" alt="Image" src="./figures/scale_overview.png" />
</div>

In the user space, the components include the Init Manager, BPF Map Manager, BPF File Descriptors, Resource Manager, and Monitoring Container. The Init Manager and BPF Map Manager identify required environmental information, set up the kernel-side components for system call collection, and grant each Monitoring Container access to the events collected for its application container. Each Monitoring Container runs alongside its corresponding application container within the same network namespace and drains the collected events for downstream analysis. The Resource Manager evaluates the allocation policy over runtime metrics of the application containers and reallocates CPU to Monitoring Containers accordingly.

In the kernel space, SCALE consists of Container-Specific Probes, Invocation Map, and Syscall Dispatchers. The Syscall Dispatchers hook into the system call path and, upon each system call, identify the application container that issued the call and trigger the corresponding probe of its Monitoring Container. Once activated, the probe extracts and preprocesses system call metadata before placing it into a ring buffer accessible to the Monitoring Container.

## Privilege separation

- The **Manager** (`SCALE/Control`, Init Manager + BPF Map Manager) runs on the host as root. It attaches the Syscall Dispatchers, loads one set of Container-Specific Probes with its own ring buffer per Pod, and writes the Invocation Map. The Invocation Map is not pinned to the BPF filesystem, so no other process can obtain it.
- The **Monitoring Container** (`SCALE/Sidecar`) runs as an unprivileged user with all capabilities dropped, the runtime default seccomp profile, a read-only root filesystem, and no host paths. It listens on a Unix socket in a volume mounted only into itself. The Manager reaches that socket through `/proc/<pid>/root` and passes the ring buffer file descriptor with `SCM_RIGHTS`. The monitor maps the ring buffer (data area read-only) and never calls `bpf()`.
- New processes in a monitored container are routed to the same probes by `sched_process_fork`/`sched_process_exit` programs in the dispatcher.

## Resource management (NG-CRS)

Each Pod declares two Monitoring Containers from the same image, both with CPU request `0`:

| Container | CPU limit | Role |
|---|---|---|
| `proxy` | base allocation | receives the Pod's events by default |
| `proxy-prioritized` | base allocation + increment | standby (blocked on its socket, no CPU used) until the Pod is prioritized |

The Resource Manager (`SCALE/Control/scheduler/collector.py`) computes the network-gated CPU risk score (NG-CRS) of each Pod. When a Pod crosses the activation threshold, it asks the Manager to `scaleup` the Pod: the Manager loads a new probe set and ring buffer for `proxy-prioritized`, replaces the Pod's entries in the Probe Program Map (each update is atomic), and `proxy` drains its remaining events and returns to standby. `scaledown` reverses this. Requests of `0` mean the standby container reserves nothing on the node; under node-wide CPU contention a monitor may receive less than its limit.

The defaults of `RiskScheduler` in `riskScheduler.py` are the parameters of the paper (γ<sub>c</sub> = 0.04, γ<sub>n</sub> = 0.01, b<sub>on</sub> = 0.10, b<sub>off</sub> = 0.30, m = 0.25, λ = 3.0, k<sub>on</sub> = 4, k<sub>off</sub> = 3). The default activation thresholds are those of the burst workloads (θ<sub>on</sub> = 3.0, θ<sub>off</sub> = 0.8); the MITRE ATT&CK scenarios use 0.12 / 0.10. `Experiments/Exp.Resource_management` selects the policy and thresholds per run.

# How to use

**Requirements on the worker node**: a kernel with BTF (`/sys/kernel/btf/vmlinux`), containerd with `crictl`, and `clang`, `bpftool`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, `libjansson-dev`, `psmisc` (`pstree`).

1. Build the monitoring container image from `SCALE/Sidecar/Dockerfile` and set it in `SCALE/Sidecar/pod.yaml` (both `proxy` and `proxy-prioritized`).
2. On the Kubernetes master node, deploy `SCALE/Sidecar/pod.yaml`. Each Pod contains the application container and its two Monitoring Containers.
3. On the worker node, build and start the Manager from the `SCALE/Control` directory (it reads `./x86-64_ABI.json`):
   ```
   cd SCALE/Control
   make
   sudo ./build/main_controller            # ring buffer size: sudo RINGBUF_POW2=20 ./build/main_controller
   ```
   The Manager registers the Pods that are already running. Press `q` + Enter (or Ctrl-C) to stop it.
4. (Optional) Start the Resource Manager on the same node:
   ```
   cd SCALE/Control/scheduler
   sudo python3 collector.py --interval 1 --max-prioritized 3
   ```
   It also asks the Manager to register Pods started later (`--rescan`, every 10 s by default).
5. Read the collected events from the shared log volume of the Pod:
   ```
   kubectl exec <pod> -c proxy -- cat /var/log/monitor/syscall_log_<pod>_base.txt
   kubectl exec <pod> -c proxy -- cat /var/log/monitor/syscall_log_<pod>_prioritized.txt
   ```

The Manager also accepts commands on `/run/scale/manager.sock` (root only), one line per connection: `scaleup <pod>`, `scaledown <pod>`, `rescan`, `status`. For example, `printf 'status\n' | sudo nc -U /run/scale/manager.sock`.

**Note**: The Manager currently identifies the application process of a Pod by name (`sys_generator` or `postmark`, the benchmarks used in the paper). For other applications, edit `find_target_pid()` in `SCALE/Control/src/main_controller.c`.

## Repository layout

| Path | Contents |
|---|---|
| `SCALE/Control/src/dispatcher.bpf.c` | Syscall Dispatchers, Invocation Map, fork/exit tracking |
| `SCALE/Control/src/container_probe.bpf.c` | Container-Specific Probe template (loaded once per Pod) |
| `SCALE/Control/src/main_controller.c` | Manager (Init Manager + BPF Map Manager) |
| `SCALE/Control/scheduler/` | Resource Manager (`collector.py`) and NG-CRS (`riskScheduler.py`) |
| `SCALE/Sidecar/` | Unprivileged Monitoring Container and the Pod manifest |
| `SCALE/Parser/host/` | Generator of `dispatcher.bpf.c` from the system call table |
| `Experiments/` | Experiments of the paper (see below) |

# Setting

- The container images we built ourselves are excluded from this repository to preserve anonymity, but the corresponding Dockerfiles are included for reproducibility. Public images can be used as-is; where an image is commented out, build it from the Dockerfile in the corresponding directory before use.

- SCALE's Monitoring Container no longer builds or loads eBPF programs, so its image is built from `ubuntu:22.04` without libbpf. The SCALE Manager runs on the host and needs libbpf installed there (see the requirements above).

- Several baseline collectors in `Experiments/` still build eBPF programs inside their containers. Since there is no publicly available container image that ships libbpf for every OS and version, the base image of those Dockerfiles has to be built manually:
  1. Identify your OS and version.
  2. On both the host and a container that matches the host environment, install BCC that matches your environment by following [BCC Github](https://github.com/iovisor/bcc/blob/master/INSTALL.md#source). (We recommend building and compiling BCC from source.)
  3. For the container, additionally perform the following steps:
     1. Commit the container as an image and use it as your base image.
     2. In each Dockerfile, replace the placeholder marked `"From libbpf image"` with the base image you built.
     3. Also update the Dockerfile so that it installs the `"linux-headers-{Kernel Version}"` package matching your kernel version.

- Our Docker images are not publicly released for anonymity during review; once the paper is accepted, we will also publish them.

# Evaluation Environment

All experiments were conducted in the following environment:

- **CPU**: AMD Ryzen 5 7600 (6 cores, 12 threads)
- **Hypervisor**: KVM/QEMU
- **VM**: Ubuntu 22.04.5 LTS, kernel 5.15.0-161-generic
- **Container orchestrator**: Kubernetes v1.28.15

# Evaluation

The evaluation results can be found in the paper (currently under review). The main evaluation is a performance comparison against existing system call collection tools, such as Tetragon and Tracee. The evaluation methodology is described below.

The `Experiments` directory is organized as follows. Each experiment folder contains a `README.md` that describes its designs, workload and run steps. Each `SCALE` folder inside an experiment has its own `README.md` that describes how to run SCALE for that experiment and which measurement code it adds.

1. Benchmarks used in our experiments (`Experiments/Benchmark`)
   - This project uses the following benchmarks. Since our environment is containerized, each benchmark must be built as a container image. The Dockerfiles for these benchmarks are located in the `Experiments/Benchmark` folder.
   - **Benchmarks**
     - Custom Benchmark
     - Postmark Benchmark
2. Performance comparison with existing system call collection mechanisms (`Experiments/Exp.Collection_mechanisms`)
   - Collection rate (`Exp.Throughput`), data loss (`Exp.Drop`), and kernel-to-user latency (`Exp.Latency`)
   - 2.1 Centralized Pattern
     - **Baselines**: Auditd, Perf, Sysdig, eBPF
   - 2.2 Distributed Pattern
     - **Baselines**: Perf, ftrace, eBPF

3. Performance comparison with existing systems (`Experiments/Exp.Comparison_with_existing_systems`)
   - Installation and experiment instructions for these baselines can be found in `Experiments/Exp.Comparison_with_existing_systems/README*.md`.
   - **Baselines**: Tetragon, Tracee, eAudit, NoDrop
     - [Tetragon](https://tetragon.io/docs/getting-started/install-k8s/). We recommend using v0.24.1 for reproducibility, with the Helm chart on k8s.
     - [Tracee](https://github.com/aquasecurity/tracee). We recommend using v0.24.1 for reproducibility, with the Helm chart on k8s.
     - [eAudit](https://github.com/seclab-stonybrook/eaudit). eAudit supports both Ubuntu 22.04 and 24.04, but we recommend Ubuntu 22.04 for reproducibility.
     - [Nodrop](https://github.com/PKU-ASAL/NoDrop). Due to NoDrop's characteristics, it must be run on Ubuntu 18.04 with Kernel 4.15.0.

4. Application-observed overhead (`Experiments/Exp.Application-oberserved_overhead`)
   - **Baselines**: Centralized/Distributed-eBPF

5. End-to-end latency including rule filtering (`Experiments/Exp.End-to-end_latency_including_rule`)
   - **Baselines**: Centralized/Distributed-eBPF

6. Evaluation using real world conditions (`Experiments/Exp.Resource_management`)
   - **Benchmark**: [Online-Boutique](https://github.com/googlecloudplatform/microservices-demo): a microservices demo application by Google.
   - **Baselines**: CPU-only, Network-only, Non-gated CPU-Network policy. The policy is selected by commenting/uncommenting a block in `SCALE/Control/scheduler/collector.py` (see its `README.md`).
