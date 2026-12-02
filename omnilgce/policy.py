"""Load and check a YAML policy (fields, ladders, recipients, budgets)."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field

import yaml

DIRECT, QUASI, OTHER, TARGET = "direct", "quasi", "other", "target"


@dataclass
class Budget:
    avg_risk: float = 0.05          # mean prosecutor re-identification risk
    max_risk: float = 0.33          # no released record above this (IPC Ontario strict average)
    max_suppression: float = 0.05   # share of records we may drop to meet max_risk
    mia_auc: float | None = 0.60    # membership-inference AUC limit (needs a target)


@dataclass
class Recipient:
    name: str
    has_key: bool
    knows: list
    budget: Budget
    key_env: str | None = None
    description: str = ""


@dataclass
class Policy:
    data: str
    fields: dict                      # name -> {"role": ..., "ladder": [...]}
    recipients: dict                  # name -> Recipient
    target: str | None = None
    maps: dict = field(default_factory=dict)
    seed: int = 42
    owner: str = ""
    purpose: str = ""
    model: dict = field(default_factory=lambda: {"trees": 60, "min_samples_leaf": 20})

    @property
    def protected(self):
        return [f for f, s in self.fields.items() if s["role"] in (DIRECT, QUASI)]

    @property
    def others(self):
        return [f for f, s in self.fields.items() if s["role"] == OTHER]


DEFAULT_LADDER = {DIRECT: ["hmac", "suppress"], QUASI: ["raw", "suppress"]}


def load(path: str) -> Policy:
    with open(path) as fh:
        raw = yaml.safe_load(fh)
    base = os.path.dirname(os.path.abspath(path))
    data = raw["data"]
    if not os.path.isabs(data):
        data = os.path.join(base, data)
    fields = {}
    for name, spec in raw["fields"].items():
        spec = spec or {}
        role = spec.get("role", QUASI)
        ladder = spec.get("ladder", DEFAULT_LADDER.get(role, ["raw"]))
        fields[name] = {"role": role, "ladder": [str(r) for r in ladder]}
    target = raw.get("target")
    if target and target in fields:
        fields[target]["role"] = TARGET
    recips = {}
    for name, spec in raw["recipients"].items():
        b = Budget(**(spec.get("budget") or {}))
        knows = spec.get("knows", "all")
        if knows == "all":
            knows = [f for f, s in fields.items() if s["role"] in (DIRECT, QUASI)]
        recips[name] = Recipient(name=name, has_key=bool(spec.get("has_key", False)), knows=list(knows),
                                 budget=b, key_env=spec.get("key_env"),
                                 description=spec.get("description", ""))
    return Policy(data=data, fields=fields, recipients=recips, target=target,
                  maps=raw.get("maps", {}), seed=int(raw.get("seed", 42)),
                  owner=raw.get("owner", ""), purpose=raw.get("purpose", ""),
                  model={"trees": 60, "min_samples_leaf": 20, **(raw.get("model") or {})})


def key_for(rec: Recipient, required: bool = False) -> tuple[bytes, bool]:
    """Return (key, from_environment). Assessment can use a throwaway key:
    risk depends only on which values are equal, not on the key itself."""
    if rec.key_env and os.environ.get(rec.key_env):
        return os.environ[rec.key_env].encode(), True
    if required:
        raise SystemExit(f"Recipient '{rec.name}': set the HMAC key in ${rec.key_env or 'OMNILGCE_KEY_' + rec.name.upper()} "
                         "(store it in your vault/KMS, one key per recipient).")
    return secrets.token_bytes(32), False


def lint(p: Policy) -> list[tuple[str, str]]:
    """Return (level, message) findings that encode the paper's rules."""
    out = []
    for f, s in p.fields.items():
        lad = s["ladder"]
        if s["role"] == DIRECT:
            if "raw" in lad:
                out.append(("error", f"{f}: direct identifier may be released raw; start its ladder at hmac or suppress"))
            if any(r.startswith("hash") for r in lad):
                out.append(("error", f"{f}: plain hash on a direct identifier can be reversed by trying every value; use hmac"))
            if any(r.startswith("mask") for r in lad):
                out.append(("warn", f"{f}: masking leaves the visible part linkable; measured risk decides"))
        if s["role"] in (DIRECT, QUASI) and lad[-1] != "suppress":
            out.append(("warn", f"{f}: ladder does not end with suppress, the search may run out of options"))
        if any(r.startswith("hash") for r in lad) and s["role"] == QUASI:
            out.append(("warn", f"{f}: plain hash gives no protection against an attacker who knows the value"))
    keys = [r.key_env for r in p.recipients.values() if r.key_env]
    dup = {k for k in keys if keys.count(k) > 1}
    for k in dup:
        out.append(("error", f"key {k} is shared by several recipients; use one key per recipient"))
    for r in p.recipients.values():
        missing = [f for f in r.knows if f not in p.fields]
        if missing:
            out.append(("error", f"recipient {r.name}: knows unknown fields {missing}"))
        if not r.key_env and any("hmac" in p.fields[f]["ladder"] for f in p.protected):
            out.append(("warn", f"recipient {r.name}: no key_env set; 'apply' will refuse to tokenize"))
        if r.budget.mia_auc is not None and not p.target:
            out.append(("info", f"recipient {r.name}: no target column, membership inference and utility are skipped"))
    return out
