# Evaluation using real-world conditions

SCALE with differentiated CPU allocation on Online Boutique (11 microservices). The same setup runs NG-CRS and the three baseline allocation policies.

## Layout

| Path | Contents |
|---|---|
| `SCALE/Control/src` | Manager (`main_controller`): loads the Syscall Dispatchers and Container-Specific Probes, hands each Pod's ring buffer to its Monitoring Container, and switches a Pod between `proxy` and `proxy-prioritized` on request |
| `SCALE/Control/scheduler/collector.py` | Resource Manager: reads per-Pod CPU and network usage every interval, scores each Pod with the selected policy, and asks the Manager to scale up or down |
| `SCALE/Control/scheduler/riskScheduler.py` | NG-CRS |
| `SCALE/Control/scheduler/baseline.py` | Baseline policies: CPU-only EWMA, Network-only burst, Non-gated weighted sum |
| `SCALE/Sidecar` | Monitoring Container (`syscall_collector`, `Dockerfile`) and `monitor-patch.yaml` |

## Monitoring budget

33% vCPU in total for the 11 microservices.

| Run | `proxy` limit | `proxy-prioritized` limit | Resource Manager |
|---|---|---|---|
| Uniform (no policy) | 30m (3%) | not used | not started |
| Any policy | 25m (2.5%) | 80m (2.5% + 5.5% reserve) | `--max-prioritized 1` |

Both Monitoring Containers request 0 CPU, so the one that is not receiving events reserves nothing. The limits are upper bounds: if the node runs out of CPU, a Monitoring Container can receive less than its limit.

## Selecting a policy

Edit the `POLICY` block at the top of `SCALE/Control/scheduler/collector.py`. Leave exactly one block uncommented, and in that block one `TH_ON, TH_OFF` line:

```python
# --- NG-CRS (proposed) ---
POLICY = "ng-crs"
TH_ON, TH_OFF = 0.12, 0.10      # MITRE ATT&CK scenarios
# TH_ON, TH_OFF = 3.0, 0.8      # burst workloads

# --- CPU-only ---
# POLICY = "cpu-only"
# ...
```

| `POLICY` | Policy | MITRE ATT&CK scenarios | Burst workloads |
|---|---|---|---|
| `ng-crs` | NG-CRS | 0.12 / 0.10 | 3.0 / 0.8 |
| `cpu-only` | CPU-only EWMA | 0.2 / 0.1 | 3.0 / 0.8 |
| `net-only` | Network-only burst | 0.2 / 0.1 | 3.0 / 0.8 |
| `non-gated` | Non-gated weighted sum | 0.3 / 0.2 | 3.0 / 0.8 |

All policies share the parameters below the policy blocks (`GAMMA_C`, `GAMMA_N`, `B_ON`, `B_OFF`, `MARGIN`, `LAM`, `K_ON`, `K_OFF`). The policy and thresholds in use are printed when `collector.py` starts.

## Run

1. Deploy Online Boutique on the worker node.
2. Build the Monitoring Container image from `SCALE/Sidecar/Dockerfile` and set it as the `image` of both containers in `SCALE/Sidecar/monitor-patch.yaml`. Set the `proxy` limit for the run (25m for policy runs, 30m for the uniform run).
3. Add the two Monitoring Containers to every monitored microservice. List the 11 monitored Deployments in `SERVICES`. Containers and volumes are merged by name, so the application container is kept:
   ```
   SERVICES="frontend cartservice ..."   # the 11 monitored Deployments
   for d in $SERVICES; do
     kubectl patch deployment "$d" --type strategic --patch-file SCALE/Sidecar/monitor-patch.yaml
   done
   ```
   Wait until the patched Pods are `Running`.
4. On the worker node, build and start the Manager:
   ```
   cd SCALE/Control
   make
   sudo ./build/main_controller
   ```
   It registers every Pod that has a `proxy` container and hands that `proxy` its ring buffer.
5. Policy runs only: in another terminal on the worker node, start the Resource Manager:
   ```
   cd SCALE/Control/scheduler
   sudo python3 collector.py --interval 1 --max-prioritized 1
   ```
   Every interval it prints each Pod's CPU, network rate and score. It also logs every `scaleup`/`scaledown`.
6. Run the workload or attack scenario. Each Monitoring Container writes its events to `/var/log/monitor/syscall_log_<pod>_{base,prioritized}.txt`:
   ```
   kubectl exec <pod> -c proxy -- ls /var/log/monitor
   ```
7. To switch policies, stop `collector.py` (Ctrl-C), edit the `POLICY` block, and start it again. The Manager can keep running. `collector.py` returns every prioritized Pod to `proxy` when it starts and when it exits, so each run starts from the base allocation.

The attack scenarios and load generator settings are not included in this folder.

## Differences from `SCALE/` (top level)

- `find_target_pid` in `main_controller.c` registers the init process of the Pod's application container, whichever binary it runs. The top-level copy looks for `sys_generator` or `postmark`. Children of that process are added by fork tracking.
- `Sidecar/pod.yaml` is replaced by `Sidecar/monitor-patch.yaml`, which adds the Monitoring Containers to existing Deployments.
- `collector.py` selects the policy from the `POLICY` block instead of always using NG-CRS. Its default parameters are set to the values in the paper.
