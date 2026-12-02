"""The assessment procedure: per recipient, raise protection one rung at a time
until the measured risk fits the budget, then suppress the few records that
still break the maximum-risk rule, and write an evidence record."""
from __future__ import annotations

import math
import time

import numpy as np
import pandas as pd

from . import measure as M
from . import transforms as T
from .policy import DIRECT, Policy, Recipient, key_for


class Encoder:
    """Encodes columns once per (field, rung) and caches the result."""

    def __init__(self, df: pd.DataFrame, policy: Policy, key: bytes):
        self.df, self.p, self.key, self.cache = df, policy, key, {}

    def col(self, f, rung):
        k = (f, rung)
        if k not in self.cache:
            self.cache[k] = T.apply(self.df[f], rung, key=self.key, maps=self.p.maps)
        return self.cache[k]

    def frame(self, config: dict, extra=True) -> pd.DataFrame:
        out = pd.DataFrame({f: self.col(f, r) for f, r in config.items()}, index=self.df.index)
        if extra:
            for f in self.p.others + ([self.p.target] if self.p.target else []):
                out[f] = self.df[f]
        return out


def ladder_for(policy: Policy, f: str, rec: Recipient, current: str) -> list:
    lad = list(policy.fields[f]["ladder"])
    # key-aware ladder: a token hides nothing from a key holder, so skip it
    if rec.has_key:
        lad = [r for r in lad if r != "hmac" or (current == "hmac")]
    return lad


def _violation(m: dict, b, use_mia: bool) -> float:
    v = max(0.0, math.log(max(m["avg_risk"], 1e-12) / b.avg_risk))
    if m["over_share"] > b.max_suppression:
        v += math.log(m["over_share"] / max(b.max_suppression, 1e-6))
    if use_mia and m.get("mia_auc") is not None and b.mia_auc is not None:
        v += max(0.0, (m["mia_auc"] - b.mia_auc) * 20)
    return v


def assess_recipient(df: pd.DataFrame, p: Policy, rec: Recipient, max_steps: int = 60,
                     shortlist: int = 6, n_trees: int = 60, log=print) -> dict:
    t0 = time.time()
    key, key_from_env = key_for(rec)
    enc = Encoder(df, p, key)
    use_model = bool(p.target)
    b = rec.budget
    rng = np.random.default_rng(p.seed)
    idx = rng.permutation(len(df))
    cut = int(len(df) * 0.7)
    tr_idx, te_idx = df.index[idx[:cut]], df.index[idx[cut:]]

    def model(cfg, mask=None):
        if not use_model:
            return {}
        # identifiers (tokens or not) are not model features
        fr = enc.frame(cfg).drop(columns=[f for f in p.protected if p.fields[f]["role"] == DIRECT])
        tr = fr.loc[tr_idx]
        if mask is not None:
            tr = tr[~mask.loc[tr_idx]]
        return M.model_scores(tr, fr.loc[te_idx], p.target, p.seed, p.model.get("trees", n_trees),
                              p.model.get("min_samples_leaf", 20))

    def risk(cfg):
        return M.linkage_risk(enc.frame(cfg, extra=False), cfg, rec, b.max_risk)

    # start: direct identifiers at their first rung, quasi-identifiers raw/first rung
    cfg = {f: ladder_for(p, f, rec, None)[0] for f in p.protected}
    cur = risk(cfg) | model(cfg)
    trace = [dict(step=0, change="start", **_pub(cur))]
    for step in range(1, max_steps + 1):
        if _violation(cur, b, use_model) == 0:
            break
        cands = []
        for f in p.protected:
            lad = ladder_for(p, f, rec, cfg[f])
            i = lad.index(cfg[f]) if cfg[f] in lad else 0
            if i < len(lad) - 1:
                c = dict(cfg, **{f: lad[i + 1]})
                r = risk(c)
                cands.append((_violation(cur, b, False) - _violation(r | {"mia_auc": cur.get("mia_auc")}, b, False), f, c, r))
        if not cands:
            break
        cands.sort(key=lambda x: -x[0])
        if cands[0][0] > 1e-9:
            cands = cands[:shortlist]
        best = None
        for gain, f, c, r in cands:
            m = r | model(c)
            g = _violation(cur, b, use_model) - _violation(m, b, use_model)
            loss = (cur.get("utility_auc", 0) - m.get("utility_auc", 0)) if use_model else \
                (1 + p.fields[f]["ladder"].index(c[f])) / len(p.fields[f]["ladder"])
            score = (g + 1e-6) / max(loss, 1e-3)
            if best is None or score > best[0]:
                best = (score, f, c, m)
        _, f, cfg, cur = best
        trace.append(dict(step=step, change=f"{f} -> {cfg[f]}", **_pub(cur)))
        log(f"  [{rec.name}] step {step:2d}: {f} -> {cfg[f]:10s} avg risk {cur['avg_risk']:.4f}  "
            f"over max {cur['over_share']:.3%}" + (f"  MIA {cur['mia_auc']:.3f}  utility {cur['utility_auc']:.3f}" if use_model else ""))

    # record-level suppression for the maximum-risk rule
    over = cur["_over_mask"]
    final = dict(cur)
    if over.any():
        final = M.linkage_risk(enc.frame(cfg, extra=False).loc[~over], cfg, rec, b.max_risk) | model(cfg, over)
    final["suppressed_share"] = float(over.mean())
    passed = (final["avg_risk"] <= b.avg_risk + 1e-12 and final["max_risk"] <= b.max_risk + 1e-12
              and final["suppressed_share"] <= b.max_suppression + 1e-12
              and (not use_model or b.mia_auc is None or final["mia_auc"] <= b.mia_auc))
    return dict(recipient=rec.name, description=rec.description, has_key=rec.has_key, knows=rec.knows,
                budget=vars(b), encodings=cfg, before=_pub(trace[0]), after=_pub(final),
                passed=bool(passed), trace=trace, seconds=round(time.time() - t0, 1),
                key_source="environment" if key_from_env else "throwaway (assessment only)",
                _suppress_mask=over)


def _pub(m: dict) -> dict:
    return {k: (round(v, 6) if isinstance(v, float) else v) for k, v in m.items() if not k.startswith("_")}


def build_release(df: pd.DataFrame, p: Policy, result: dict, key: bytes) -> pd.DataFrame:
    """Produce the file you actually send: chosen encodings, suppressed rows removed."""
    enc = Encoder(df, p, key)
    out = enc.frame(result["encodings"])
    return out.loc[~result["_suppress_mask"]].reset_index(drop=True)
