#!/usr/bin/env python3
"""Resource Manager: NG-CRS over every monitored pod on this node.

Each interval it reads the CPU usage of each pod's application containers
(cgroup cpu.stat) and the pod's network traffic (host-side veth counters),
scores them with RiskScheduler, and asks the Manager (main_controller) to move
the pod's events between its Monitoring Containers:

  active    -> scaleup <pod>    (proxy-prioritized, larger CPU limit)
  inactive  -> scaledown <pod>  (proxy, base allocation)

--max-prioritized caps how many pods hold the prioritized monitor at once.
When more pods are active than the cap allows, free slots go to the highest
scores first; a pod keeps its slot until its own score falls below theta_off.

Run as root on the node, after main_controller is up:
  sudo python3 collector.py --interval 1 --max-prioritized 3
"""
import argparse
import json
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import riskScheduler

MONITOR_CONTAINERS = {"proxy", "proxy-prioritized"}
CGROUP_ROOT = Path("/sys/fs/cgroup/kubepods.slice")


def sh(cmd):
    return subprocess.check_output(cmd, shell=True, text=True).strip()


def crictl_json(cmd):
    # crictl stops parsing flags at the first positional argument
    # ("inspectp <id> -o json" reads "-o" as an id), so put -o json first.
    sub, _, rest = cmd.partition(" ")
    return json.loads(sh(f"crictl {sub} -o json {rest}"))


def manager(cmd, sock_path):
    """Send one command line to the Manager and return its reply."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(15)
        s.connect(sock_path)
        s.sendall((cmd + "\n").encode())
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode().strip()


def reset_all(sock_path):
    """Return every pod on proxy-prioritized to its base Monitoring Container.

    The Manager keeps a pod prioritized after the Resource Manager exits, so a
    new run (for example with another policy) would start from the previous
    run's allocation. Called at start and at exit.
    """
    for line in manager("status", sock_path).splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "prioritized":
            print(f"[<] scaledown {parts[0]}: {manager(f'scaledown {parts[0]}', sock_path)}")


def get_veth(pod_ip):
    veth = sh(f"ip route get {pod_ip} | awk '{{for(i=1;i<=NF;i++) if($i==\"dev\") print $(i+1)}}'")
    if not veth:
        raise RuntimeError(f"veth for {pod_ip} not found")
    return veth


def get_cpu_stat_path(cid):
    for p in CGROUP_ROOT.rglob(f"cri-containerd-{cid}.scope"):
        return p / "cpu.stat"
    raise RuntimeError(f"cpu.stat of {cid[:12]} not found")


def read_cpu_usec(path):
    with open(path) as f:
        for line in f:
            if line.startswith("usage_usec"):
                return int(line.split()[1])
    raise RuntimeError("usage_usec not found")


def read_net_bytes(veth):
    rx = int(Path(f"/sys/class/net/{veth}/statistics/rx_bytes").read_text())
    tx = int(Path(f"/sys/class/net/{veth}/statistics/tx_bytes").read_text())
    return rx + tx


class PodMetrics:
    """Metric sources of one pod: its application containers and its veth."""

    def __init__(self, name, sandbox_id, app_cids, veth):
        self.name = name
        self.sandbox_id = sandbox_id
        self.cpu_paths = [get_cpu_stat_path(c) for c in app_cids]
        self.veth = veth
        self.prev = None    # (time, cpu_usec, net_bytes)

    def sample(self):
        """Return (cpu cores, network bytes/s) since the last call, or None on the first."""
        now = (time.time(),
               sum(read_cpu_usec(p) for p in self.cpu_paths),
               read_net_bytes(self.veth))
        prev, self.prev = self.prev, now
        if prev is None:
            return None
        dt = now[0] - prev[0]
        return (now[1] - prev[1]) / dt / 1_000_000, (now[2] - prev[2]) / dt


def discover(known):
    """Pods with a proxy container that are not in `known` (keyed by sandbox id)."""
    found = {}
    for c in crictl_json("ps --name '^proxy$'")["containers"]:
        sid = c["podSandboxId"]
        if sid in known or sid in found:
            continue
        try:
            name = c["labels"]["io.kubernetes.pod.name"]
            apps = [a["id"] for a in crictl_json(f"ps --pod {sid}")["containers"]
                    if a["metadata"]["name"] not in MONITOR_CONTAINERS]
            if not apps:
                continue
            pod_ip = crictl_json(f"inspectp {sid}")["status"]["network"]["ip"]
            found[sid] = PodMetrics(name, sid, apps, get_veth(pod_ip))
            print(f"[+] Watching {name}: {len(apps)} app container(s), veth {found[sid].veth}")
        except (KeyError, RuntimeError, subprocess.CalledProcessError) as e:
            print(f"[!] Skipping sandbox {sid[:12]}: {e}")
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--interval", type=float, default=1.0, help="sampling interval in seconds")
    ap.add_argument("--max-prioritized", type=int, default=0,
                    help="pods allowed on proxy-prioritized at once (0 = no cap)")
    ap.add_argument("--rescan", type=float, default=10.0, help="seconds between pod rescans")
    ap.add_argument("--manager-sock", default="/run/scale/manager.sock")
    args = ap.parse_args()

    scheduler = riskScheduler.RiskScheduler()
    pods = {}           # sandbox id -> PodMetrics
    prioritized = set() # pod names currently on proxy-prioritized
    last_scan = 0.0

    # SIGTERM (kill, timeout) exits through the finally block below like Ctrl-C
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    reset_all(args.manager_sock)
    try:
        run(args, scheduler, pods, prioritized, last_scan)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            reset_all(args.manager_sock)
        except OSError as e:
            print(f"[!] Could not reset the prioritized pods: {e}")


def run(args, scheduler, pods, prioritized, last_scan):
    while True:
        if time.time() - last_scan >= args.rescan:
            print(f"[*] Manager rescan: {manager('rescan', args.manager_sock)}")
            pods.update(discover(pods))
            last_scan = time.time()

        scores = {}     # pod name -> (R, active)
        for sid, pm in list(pods.items()):
            try:
                m = pm.sample()
            except (OSError, RuntimeError) as e:
                print(f"[-] {pm.name} gone ({e}), dropped")
                del pods[sid]
                prioritized.discard(pm.name)
                continue
            if m is None:
                continue
            cpu_core, net_bps = m
            R, changed, active = scheduler.update(pod=pm.name, cpu_core=cpu_core, net_bps=net_bps)
            scores[pm.name] = (R, active)
            print(f"{pm.name:<24} CPU {cpu_core:6.3f} core  NET {net_bps / 1024:9.2f} KB/s  "
                  f"R={R:5.2f} {'ACTIVE' if active else 'inactive'}{' (changed)' if changed else ''}")

        # Release pods whose score dropped below theta_off
        for name in [n for n in prioritized if n in scores and not scores[n][1]]:
            reply = manager(f"scaledown {name}", args.manager_sock)
            print(f"[<] scaledown {name}: {reply}")
            if reply.startswith("OK"):
                prioritized.discard(name)

        # Grant free slots to active pods, highest score first
        waiting = sorted((n for n, (R, a) in scores.items() if a and n not in prioritized),
                         key=lambda n: scores[n][0], reverse=True)
        for name in waiting:
            if args.max_prioritized and len(prioritized) >= args.max_prioritized:
                print(f"[!] {name} active but all {args.max_prioritized} prioritized slots are taken")
                break
            reply = manager(f"scaleup {name}", args.manager_sock)
            print(f"[>] scaleup {name}: {reply}")
            if reply.startswith("OK"):
                prioritized.add(name)

        time.sleep(args.interval)


if __name__ == "__main__":
    main()
