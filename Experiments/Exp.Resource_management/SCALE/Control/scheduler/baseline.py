"""Scoring baselines compared with NG-CRS (paper, Appendix "Policy Baselines").

Every policy exposes the same interface as riskScheduler.RiskScheduler:
    update(pod, cpu_core, net_bps) -> (R, changed, active)
so collector.py can switch between them without other changes.

  RiskCPUOnlyEWMA   CPU-only:   R = log(1 + max(0, c - c_ema(1+m)) / c_ema)
  RiskNetOnlyBurst  Network-only: R = lam * log(1 + b),  b = max(0, (n - n_ema) / n_ema)
  RiskWeightedSum   Non-gated CPU-Network: R = w_net * log(1 + b) + w_cpu * R_cpu
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass
from typing import DefaultDict, Optional, Tuple

EPS = 1e-6


@dataclass
class PodState:
    active: bool = False
    on_cnt: int = 0
    off_cnt: int = 0
    cpu_ema: Optional[float] = None
    net_ema: Optional[float] = None


def ema(old: Optional[float], x: float, g: float) -> float:
    return x if old is None else (1.0 - g) * old + g * x


def net_burst_ratio(net: float, net_ema: Optional[float], net_min: float) -> float:
    if net_ema is None or net_ema < net_min:
        return 0.0
    return max(0.0, (net - net_ema) / (net_ema + EPS))


class _BaseRisk:
    """Hysteresis shared by all baselines (same rule as NG-CRS)."""

    def __init__(self, th_on=3.0, th_off=0.8, k_on=2, k_off=3):
        self.th_on = float(th_on)
        self.th_off = float(th_off)
        self.k_on = int(k_on)
        self.k_off = int(k_off)
        self.state: DefaultDict[str, PodState] = defaultdict(PodState)

    def _hysteresis(self, s: PodState, R: float) -> Tuple[bool, bool]:
        if R > self.th_on:
            s.on_cnt += 1
            s.off_cnt = 0
        elif R < self.th_off:
            s.off_cnt += 1
            s.on_cnt = 0
        else:
            s.on_cnt = 0
            s.off_cnt = 0

        changed = False
        if (not s.active) and (s.on_cnt >= self.k_on):
            s.active = True
            changed = True
        if s.active and (s.off_cnt >= self.k_off):
            s.active = False
            changed = True
        return changed, s.active

    def update(self, pod: str, cpu_core: float, net_bps: float) -> Tuple[float, bool, bool]:
        raise NotImplementedError


class RiskCPUOnlyEWMA(_BaseRisk):
    """CPU-only: CPU excess over the EWMA baseline plus a margin."""

    def __init__(self, cpu_gamma=0.02, cpu_margin=0.25, th_on=3.0, th_off=0.8, k_on=2, k_off=3):
        super().__init__(th_on=th_on, th_off=th_off, k_on=k_on, k_off=k_off)
        self.cpu_gamma = float(cpu_gamma)
        self.cpu_margin = float(cpu_margin)

    def update(self, pod, cpu_core, net_bps):
        s = self.state[pod]
        cpu = float(cpu_core)

        s.cpu_ema = ema(s.cpu_ema, cpu, self.cpu_gamma)
        cpu_allow = s.cpu_ema * (1.0 + self.cpu_margin)
        cpu_excess = max(0.0, cpu - cpu_allow)
        R = math.log1p(cpu_excess / (s.cpu_ema + EPS))

        changed, active = self._hysteresis(s, R)
        return R, changed, active


class RiskNetOnlyBurst(_BaseRisk):
    """Network-only: network burstiness relative to the EWMA baseline."""

    def __init__(self, net_gamma=0.02, net_min=1024.0, lam=2.0, th_on=3.0, th_off=0.8, k_on=2, k_off=3):
        super().__init__(th_on=th_on, th_off=th_off, k_on=k_on, k_off=k_off)
        self.net_gamma = float(net_gamma)
        self.net_min = float(net_min)
        self.lam = float(lam)

    def update(self, pod, cpu_core, net_bps):
        s = self.state[pod]
        net = float(net_bps)

        s.net_ema = ema(s.net_ema, net, self.net_gamma)
        b = net_burst_ratio(net, s.net_ema, self.net_min)
        R = self.lam * math.log1p(b)

        changed, active = self._hysteresis(s, R)
        return R, changed, active


class RiskWeightedSum(_BaseRisk):
    """Non-gated CPU-Network: weighted sum of both terms, no gate."""

    def __init__(self, net_gamma=0.02, cpu_gamma=0.02, net_min=1024.0, cpu_margin=0.25,
                 w_net=2.0, w_cpu=1.0, th_on=3.0, th_off=0.8, k_on=2, k_off=3):
        super().__init__(th_on=th_on, th_off=th_off, k_on=k_on, k_off=k_off)
        self.net_gamma = float(net_gamma)
        self.cpu_gamma = float(cpu_gamma)
        self.net_min = float(net_min)
        self.cpu_margin = float(cpu_margin)
        self.w_net = float(w_net)
        self.w_cpu = float(w_cpu)

    def update(self, pod, cpu_core, net_bps):
        s = self.state[pod]
        cpu = float(cpu_core)
        net = float(net_bps)

        s.net_ema = ema(s.net_ema, net, self.net_gamma)
        s.cpu_ema = ema(s.cpu_ema, cpu, self.cpu_gamma)

        r_net = math.log1p(net_burst_ratio(net, s.net_ema, self.net_min))
        cpu_allow = s.cpu_ema * (1.0 + self.cpu_margin)
        cpu_excess = max(0.0, cpu - cpu_allow)
        r_cpu = math.log1p(cpu_excess / (s.cpu_ema + EPS))

        R = self.w_net * r_net + self.w_cpu * r_cpu
        changed, active = self._hysteresis(s, R)
        return R, changed, active
