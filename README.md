# OmniLGCE

**Recipient-aware pseudonymisation and anonymisation checks for AI data pipelines.**

The same keyed tokens can be safe for a cloud vendor without the key and useless against your own team that holds it. OmniLGCE measures re-identification risk **for each recipient**, picks the lightest encoding per field that fits that recipient's budget, removes the few records that are still unique, and writes an **evidence record** your privacy team can attach to a DPIA. It runs as a CLI or as a CI/CD gate before every data export.

This repository accompanies the paper *"OmniLGCE: Engineering Recipient-Aware Pseudonymization and Anonymization in AI Pipelines, with a Literature Review and Experiments"* (M. Gupta, IEEE ICCE 2027). OmniLGCE is an assessment and documentation procedure built on existing techniques (keyed tokens, generalisation, suppression). It is not a new anonymisation algorithm and gives no formal privacy guarantee.

---

## Quick start (5 minutes)

```bash
pip install git+https://github.com/ManishXGupta/omnilgce.git
cd examples/vendor_share
python make_data.py                 # 20,000 synthetic customers, no real people
omnilgce lint policy.yaml           # checks the policy against known mistakes
omnilgce assess policy.yaml --out out
```

Output (about 1 minute on a laptop):

```
Recipient            result  avg risk   max risk  suppressed
internal_analytics   PASS    0.0574     0.250     5.82%
cloud_ai_vendor      PASS    0.0344     0.250     2.67%
marketing_partner    PASS    0.0150     0.167     0.00%
public_release       PASS    0.0044     0.067     0.00%
```

`out/evidence.md` is the human-readable record (see [a sample](examples/vendor_share/sample_evidence.md)); `out/evidence.json` is the same for machines. The exit code is `0` when every recipient passes and `2` when any budget fails, so a pipeline can stop the export.

To write the files you actually send, put one HMAC key per recipient in your secret store and add `--release`:

```bash
export OMNILGCE_KEY_VENDOR=$(vault kv get -field=key secret/omnilgce/vendor)   # or AWS/Azure/GCP KMS
omnilgce assess policy.yaml --out out --recipient cloud_ai_vendor --release
# -> out/release_cloud_ai_vendor.csv
```

---

## The policy file (one per data product)

```yaml
data: customers.csv
target: churned                     # optional: measures model utility (AUC) and membership inference
fields:
  email: {role: direct, ladder: [hmac, suppress]}
  age:   {role: quasi,  ladder: [raw, "bin:5", "bin:10", suppress]}
  zip:   {role: quasi,  ladder: [raw, "prefix:3", suppress]}
  monthly_spend: {role: other}
recipients:
  cloud_ai_vendor:
    has_key: false                  # cannot reverse tokens
    key_env: OMNILGCE_KEY_VENDOR    # one key per recipient
    knows: [email, age, zip]        # what this recipient may already know about people
    budget: {avg_risk: 0.05, max_risk: 0.33, max_suppression: 0.05, mia_auc: 0.60}
```

| Rung | Meaning | Example |
|---|---|---|
| `raw` | keep | 37 |
| `hmac` | keyed token; equal values stay equal; only key holders can link | `9b91…77` |
| `hash` | plain SHA-256; **flagged by lint**, reversible for phones, IDs, emails | |
| `mask:N` | keep last N characters | `******0187` |
| `bin:W` | numeric range | `35-39` |
| `prefix:N` | keep first N characters | ZIP `980` |
| `year`, `month` | coarser dates | `2024-05` |
| `top:K` | keep K most common categories | `other` |
| `map:NAME` | your own grouping from `maps:` | `married` |
| `suppress` | remove | `*` |

**Roles.** `direct` = identifies alone (name, email, phone, customer ID): ladder must start at `hmac` or `suppress`. `quasi` = identifies in combination (age, ZIP, sex, dates). `other` = model features that do not identify.

**Budgets.** Defaults follow published thresholds: average risk at most 10% internal, 5% processor without key, 2% partner, 1% public; maximum risk 0.33 for non-public (IPC Ontario "strict average") and 0.09 for public release (EMA Policy 0070 guidance). The risk owner sets and signs the final values; they are not legal thresholds.

---

## What the tool does

1. **Lint** the policy: plain hashes, raw direct identifiers, keys shared across recipients, ladders that cannot reach `suppress`.
2. **Per recipient**, start every field at its lightest rung. For key holders the `hmac` rung is skipped, because a token hides nothing from them.
3. **Measure** linkage risk: the attacker knows a target is in the release and knows the recipient's `knows` fields (prosecutor model); keyed tokens are linkable only with the key. If `target` is set, also train a random forest as the recipient would and measure utility (AUC) and membership inference (confidence attack, AUC and TPR at 1% FPR).
4. **Raise protection one rung** on the field that removes the most risk for the least utility, until the average-risk, suppression and MIA budgets hold.
5. **Suppress** the few records still above the maximum-risk limit (averages can hide unique people).
6. **Write the evidence record**: data and policy hashes, recipient profile, encodings and every step taken, before/after metrics, a draft DPIA paragraph, approval block and re-run triggers.

---

## Use it in your pipeline

**GitHub Actions / any CI** (fails the job when a budget fails):

```yaml
- run: pip install git+https://github.com/ManishXGupta/omnilgce.git
- run: omnilgce assess privacy/policy.yaml --out privacy/evidence
- uses: actions/upload-artifact@v4
  with: {name: privacy-evidence, path: privacy/evidence}
```

**Airflow / Databricks / dbt post-hook:** run the same command before the export task; treat exit code `2` as a blocked export. Typical points: warehouse or feature-store exports, RAG ingestion, sharing logs with vendors. See [docs/ADOPTION.md](docs/ADOPTION.md) for owners, steps and a sign-off checklist.

---

## Decision card (from the paper)

| If the field is… | and the recipient… | then use |
|---|---|---|
| phone, email, ID | needs joins, has no key | keyed token, one key per recipient |
| phone, email, ID | holds the key, or the data is public | remove it |
| phone, email, ID | anyone | never a plain hash |
| age, ZIP, dates | anyone | generalise first (ranges, 3 digits, year) |
| age, ZIP, dates | public release | generalise, remove extras, then test |
| free text, prompts | anyone | detect and replace identifiers, then spot-check |
| embeddings | anyone | treat as personal data |

---

## Reproduce the paper

```bash
cd paper/scripts
bash download_adult.sh            # UCI Adult (public, CC BY 4.0)
bash run_all.sh                   # Measurement 1 and 2, 10 seeds, threshold and attacker-level checks
```

See [paper/README.md](paper/README.md) for each script and the numbers it produces.

## Limitations

Synthetic and census data only; one attack model family (prosecutor linkage, confidence-based membership inference); greedy search, not guaranteed optimal; no formal guarantee such as k-anonymity or differential privacy. **The result depends on the `knows` list:** in the paper, a release built for a partner assumed to know 6 attributes had 1.4% average risk against 3 known attributes but 40.5% against all 10. Profile recipients pessimistically. The tool supports a legal assessment; it does not replace one.

## Cite

```bibtex
@inproceedings{gupta2027omnilgce,
  author    = {Manish Gupta},
  title     = {{OmniLGCE}: Engineering Recipient-Aware Pseudonymization and Anonymization in {AI} Pipelines, with a Literature Review and Experiments},
  booktitle = {Proc. IEEE International Conference on Consumer Electronics (ICCE)},
  year      = {2027}
}
```

MIT licence. Issues and pull requests welcome.
