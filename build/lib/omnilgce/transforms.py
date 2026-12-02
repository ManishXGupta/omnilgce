"""Field transformations (the encoding ladder).

Each rung is a short string so policies stay readable in YAML:

    raw            keep the value
    hmac           keyed token (HMAC-SHA256); equal values stay equal, needs the key to link
    hash           plain SHA-256 (NOT protection for small value spaces; lint flags it)
    mask:N         keep only the last N characters, e.g. mask:4 -> ******0187
    bin:W          numeric bins of width W, e.g. bin:5 -> 35-39
    prefix:N       keep the first N characters, e.g. ZIP 98004 -> 980
    year / month   dates generalised to year or year-month
    top:K          keep the K most frequent categories, others -> "other"
    map:NAME       apply a named mapping from the policy's `maps:` section
    suppress       remove the value
"""
from __future__ import annotations

import hashlib
import hmac as _hmac

import numpy as np
import pandas as pd

PUBLIC = "public"      # attacker can apply the same transform to what they know
KEYED = "keyed"        # attacker can link only if they hold the key
REMOVED = "removed"    # nothing left to link on


def kind(rung: str) -> str:
    """How an attacker can use a column encoded with this rung."""
    if rung == "suppress":
        return REMOVED
    if rung == "hmac":
        return KEYED
    return PUBLIC


def _hmac_token(key: bytes):
    return lambda v: _hmac.new(key, str(v).encode(), hashlib.sha256).hexdigest()[:16]


def _sha(v):
    return hashlib.sha256(str(v).encode()).hexdigest()[:16]


def apply(series: pd.Series, rung: str, key: bytes = b"", maps: dict | None = None) -> pd.Series:
    """Apply one rung to a column and return strings."""
    s = series
    name, _, arg = rung.partition(":")
    if name == "raw":
        out = s.astype(str)
    elif name == "hmac":
        if not key:
            raise ValueError("hmac rung needs a key")
        out = s.map(_hmac_token(key))
    elif name == "hash":
        out = s.map(_sha)
    elif name == "mask":
        n = int(arg or 4)
        out = s.astype(str).map(lambda v: "*" * max(len(v) - n, 0) + v[-n:])
    elif name == "bin":
        w = float(arg)
        x = pd.to_numeric(s, errors="coerce")
        lo = (np.floor(x / w) * w)
        out = lo.map(lambda v: "nan" if pd.isna(v) else f"{v:g}-{v + w - 1:g}")
    elif name == "prefix":
        n = int(arg)
        out = s.astype(str).str[:n]
    elif name in ("year", "month"):
        d = pd.to_datetime(s, errors="coerce")
        out = d.dt.year.astype("Int64").astype(str) if name == "year" else d.dt.strftime("%Y-%m")
    elif name == "top":
        k = int(arg)
        keep = set(s.astype(str).value_counts().index[:k])
        out = s.astype(str).where(s.astype(str).isin(keep), "other")
    elif name == "map":
        m = (maps or {}).get(arg)
        if m is None:
            raise ValueError(f"unknown map '{arg}' (define it under maps:)")
        default = m.get("_default", "other")
        out = s.astype(str).map(lambda v: m.get(v, default))
    elif name == "suppress":
        out = pd.Series("*", index=s.index)
    else:
        raise ValueError(f"unknown rung '{rung}'")
    return pd.Series(out, index=s.index).astype(str)
