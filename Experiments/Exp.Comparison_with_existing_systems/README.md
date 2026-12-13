# Comparison with existing systems

Compares SCALE with four existing systems under the same collector budget: 3% of one CPU (30m) per application container. All comparisons use Postmark (`Experiments/Benchmark/Postmark`) as the workload.

| System | Type | Runbook |
|---|---|---|
| Tetragon | Production agent (DaemonSet) | [README_for_tetragon&tracee.md](README_for_tetragon&tracee.md), scripts in `tetragon/` |
| Tracee | Production agent (DaemonSet) | [README_for_tetragon&tracee.md](README_for_tetragon&tracee.md), scripts in `tracee/` |
| eAudit | Research artifact (privileged Pod) | [README_for_eaduit&nodrop.md](README_for_eaduit&nodrop.md), files in `eAudit/` |
| NoDrop | Research artifact (bare metal, kernel module) | [README_for_eaduit&nodrop.md](README_for_eaduit&nodrop.md) |

The runbooks give the budget table for each `N`, the installation steps, and the start/stop/measurement commands for each system.

The drop rate is `1 - delivered / issued`. For Tetragon and Tracee, `issued` is counted on the workload side by an eBPF counter (`read_counter`), not by the agent itself.

NoDrop runs on Ubuntu 18.04 (kernel 4.15) because its kernel module targets that release. Its source is not included here. The runbook gives the build and run commands.
