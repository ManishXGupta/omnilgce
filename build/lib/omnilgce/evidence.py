"""Evidence record: JSON for machines, Markdown for the privacy team / DPIA annex."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os

from . import __version__

TRIGGERS = ["a field is added or its meaning changes", "a new recipient or a change in a recipient's key access",
            "a key is exposed or rotated", "the data is refreshed with a new population", "budgets are changed"]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write(policy, policy_path: str, results: list, rows: int, out_dir: str, findings: list) -> tuple[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    rec = dict(
        tool=f"omnilgce {__version__}",
        created_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        purpose=policy.purpose, owner=policy.owner,
        data=dict(path=os.path.basename(policy.data), sha256=sha256_file(policy.data), rows=rows),
        policy=dict(path=os.path.basename(policy_path), sha256=sha256_file(policy_path)),
        seed=policy.seed, lint=[dict(level=l, message=m) for l, m in findings],
        attacker_model=("prosecutor: the attacker knows the target is in the release and knows the fields "
                        "listed for the recipient; keyed tokens are linkable only by key holders"),
        recipients=[{k: v for k, v in r.items() if not k.startswith("_")} for r in results],
        approval=dict(risk_owner="", dpo="", date="", dpia_reference=""),
        review_triggers=TRIGGERS,
    )
    jpath = os.path.join(out_dir, "evidence.json")
    with open(jpath, "w") as fh:
        json.dump(rec, fh, indent=2)
    mpath = os.path.join(out_dir, "evidence.md")
    with open(mpath, "w") as fh:
        fh.write(markdown(rec))
    return jpath, mpath


def _pct(v):
    return "n/a" if v is None else f"{100 * v:.2f}%"


def markdown(rec: dict) -> str:
    L = [f"# OmniLGCE evidence record", "",
         f"- Purpose: {rec['purpose'] or '(not set)'}",
         f"- Owner: {rec['owner'] or '(not set)'}",
         f"- Data: `{rec['data']['path']}`, {rec['data']['rows']:,} rows, sha256 `{rec['data']['sha256'][:16]}…`",
         f"- Policy: `{rec['policy']['path']}`, sha256 `{rec['policy']['sha256'][:16]}…`",
         f"- Tool: {rec['tool']}, seed {rec['seed']}, created {rec['created_utc']}",
         f"- Attacker model: {rec['attacker_model']}", ""]
    L += ["## Summary", "", "| Recipient | Key | Avg risk (budget) | Max risk (limit) | Records suppressed | MIA AUC | Utility AUC | Result |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rec["recipients"]:
        a, b = r["after"], r["budget"]
        L.append(f"| {r['recipient']} | {'yes' if r['has_key'] else 'no'} | {_pct(a['avg_risk'])} ({_pct(b['avg_risk'])}) | "
                 f"{a['max_risk']:.2f} ({b['max_risk']:.2f}) | {_pct(a['suppressed_share'])} | "
                 f"{a.get('mia_auc', float('nan')):.3f} | {a.get('utility_auc', float('nan')):.3f} | "
                 f"{'PASS' if r['passed'] else 'FAIL'} |")
    if rec["lint"]:
        L += ["", "## Policy checks", ""] + [f"- **{x['level']}**: {x['message']}" for x in rec["lint"]]
    for r in rec["recipients"]:
        a, b0 = r["after"], r["before"]
        L += ["", f"## Recipient: {r['recipient']}", "", r["description"] or "", "",
              f"- Holds the key: {'yes' if r['has_key'] else 'no'} (key source during assessment: {r['key_source']})",
              f"- Fields assumed known to this recipient: {', '.join(r['knows'])}",
              f"- Before: average risk {_pct(b0['avg_risk'])}, unique records {_pct(b0['unique_share'])}",
              f"- After: average risk {_pct(a['avg_risk'])}, maximum risk {a['max_risk']:.2f}, "
              f"records suppressed {_pct(a['suppressed_share'])}",
              "", "| Field | Encoding |", "|---|---|"]
        L += [f"| {f} | `{e}` |" for f, e in r["encodings"].items()]
        L += ["", "Steps taken:", ""] + [f"{t['step']}. {t['change']} (avg risk {_pct(t['avg_risk'])})" for t in r["trace"]]
        L += ["", "**DPIA text (draft, review before use):** "
              f"For recipient *{r['recipient']}*, which {'holds' if r['has_key'] else 'does not hold'} the pseudonymisation key, "
              f"the release was tested against an attacker who knows {len(r['knows'])} fields. After the encodings above "
              f"and suppression of {_pct(a['suppressed_share'])} of records, the average re-identification risk is "
              f"{_pct(a['avg_risk'])} and no record exceeds {a['max_risk']:.2f}, against a budget of "
              f"{_pct(r['budget']['avg_risk'])} and {r['budget']['max_risk']:.2f}. "
              + ("The data remains personal data for this recipient because it holds the key; protection relies on contract, "
                 "access control and the generalisation shown." if r["has_key"] else
                 "Identifiability was assessed from this recipient's position (means reasonably likely to be used), "
                 "consistent with CJEU C-413/23 P EDPS v SRB; the key is held separately by the controller.")]
    L += ["", "## Approval", "", "| Role | Name | Date |", "|---|---|---|", "| Risk owner | | |", "| DPO | | |",
          "", "## Re-run this assessment when", ""] + [f"- {t}" for t in rec["review_triggers"]]
    return "\n".join(L) + "\n"
