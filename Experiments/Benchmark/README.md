# Benchmarks

The workloads used by the experiments. Each one runs as the application container, so build each as a container image from its `Dockerfile` and set that image in the experiment's `pod.yaml` (or in `config.yaml` here when the benchmark runs on its own).

Set `nodeSelector` in every `config.yaml` to your worker node.

## Custom benchmark (`Custom/`)

`sys_generator` issues a fixed set of ten system calls in a loop, for example `getpid`, `openat`, `read`, `mmap` and `sched_yield`. It waits for `SIGUSR1` before it starts, so every container can be registered with a collector first.

| Folder | Used by | Behavior |
|---|---|---|
| `Custom/normal` | Collection rate, kernel-to-user latency, end-to-end latency | Generates calls for `GEN_DURATION_SEC` seconds, at most `GEN_RATE_LIMIT` calls/s, then waits for the next `SIGUSR1` |
| `Custom/For_Application-observed_overhead` | Application-observed overhead | Issues calls back to back (`GEN_RATE_LIMIT=0`), measures the round-trip latency of every call, and when it finishes prints one `CSV,...` line per system call with the call count, mean, p50, p99, minimum and maximum latency. `GEN_LABEL` tags the rows with the design under test (`baseline`, `central`, `distributed`, `scale`) |

After the collectors are running, start the benchmark in every Pod with `Custom/normal/exe.sh`. It sends `SIGUSR1` to every Running Pod with the label `app=<label>`:

```
# benchmark Pods without a Monitoring Container (centralized collectors)
./Custom/normal/exe.sh sys-gen

# Pods that also contain a Monitoring Container (distributed collectors, SCALE)
./Custom/normal/exe.sh exp2 sys-gen
```

`sys_generator` is PID 1 of its container, so the script runs `kill -USR1 1` through `sh -c`. The image does not need `pkill`. The same script works for both benchmark images. `Custom/For_Application-observed_overhead/exe.sh` also lists the CSV collection commands used for each design.

## Postmark (`Postmark/`)

Used by the data loss experiment. `entrypoint.sh` writes the Postmark configuration from the `PM_*` environment variables (file count, transactions, file sizes, seed) and works on `/data`.

With `PM_MODE=gate`, the container starts `postmark` and immediately stops it with `SIGSTOP`, storing its PID in `/tmp/pm.pid`. This lets the collector register the process before it issues any system call. After registration, resume every Pod:

```
./Postmark/postmark.sh <namespace> <pod-prefix> <container>
# e.g. ./Postmark/postmark.sh default exp sys-gen
```

The script sends `SIGCONT` to the stored PID in each Running Pod whose name starts with `<pod-prefix>`.
