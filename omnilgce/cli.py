"""Command line: omnilgce lint | assess | apply | init"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys

import pandas as pd

from . import __version__
from . import assess as A
from . import evidence as E
from .policy import key_for, lint, load


def _read(p):
    return pd.read_csv(p.data, dtype=str, keep_default_na=False)


def cmd_lint(args):
    p = load(args.policy)
    f = lint(p)
    for level, msg in f:
        print(f"{level.upper():5s} {msg}")
    if not f:
        print("OK    no findings")
    return 1 if any(l == "error" for l, _ in f) else 0


def cmd_assess(args):
    p = load(args.policy)
    findings = lint(p)
    for level, msg in findings:
        print(f"{level.upper():5s} {msg}")
    if any(l == "error" for l, _ in findings) and not args.force:
        print("Policy has errors; fix them or pass --force.")
        return 1
    df = _read(p)
    for c in p.others:
        num = pd.to_numeric(df[c], errors="coerce")
        if num.notna().mean() > 0.95:
            df[c] = num
    names = args.recipient or list(p.recipients)
    results = []
    for n in names:
        print(f"\n== {n}")
        results.append(A.assess_recipient(df, p, p.recipients[n]))
    j, m = E.write(p, args.policy, results, len(df), args.out, findings)
    print("\nRecipient            result  avg risk   max risk  suppressed")
    for r in results:
        a = r["after"]
        print(f"{r['recipient']:20s} {'PASS' if r['passed'] else 'FAIL'}    {a['avg_risk']:.4f}     {a['max_risk']:.3f}     {a['suppressed_share']:.2%}")
    print(f"\nEvidence written: {j}\n                  {m}")
    if args.release:
        for r in results:
            rec = p.recipients[r["recipient"]]
            needs_key = "hmac" in r["encodings"].values()
            key, _ = key_for(rec, required=needs_key)
            out = os.path.join(args.out, f"release_{r['recipient']}.csv")
            A.build_release(df, p, r, key).to_csv(out, index=False)
            print(f"Release written:  {out}")
    return 0 if all(r["passed"] for r in results) else 2


def cmd_init(args):
    src = os.path.join(os.path.dirname(__file__), "templates", "policy.yaml")
    if os.path.exists(args.path) and not args.force:
        print(f"{args.path} exists (use --force)")
        return 1
    shutil.copy(src, args.path)
    print(f"Wrote {args.path}. Edit the data path, fields, ladders and recipients, then run: omnilgce assess {args.path}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="omnilgce", description="Recipient-aware pseudonymisation and anonymisation assessment")
    ap.add_argument("--version", action="version", version=f"omnilgce {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("lint", help="check a policy against the paper's rules")
    s.add_argument("policy"); s.set_defaults(fn=cmd_lint)
    s = sub.add_parser("assess", help="run the assessment and write the evidence record (exit 2 if a budget fails)")
    s.add_argument("policy"); s.add_argument("--out", default="omnilgce_out")
    s.add_argument("--recipient", action="append", help="only this recipient (repeatable)")
    s.add_argument("--release", action="store_true", help="also write the encoded file for each recipient (needs keys in env)")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_assess)
    s = sub.add_parser("init", help="write a starter policy.yaml")
    s.add_argument("path", nargs="?", default="policy.yaml"); s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_init)
    args = ap.parse_args(argv)
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
