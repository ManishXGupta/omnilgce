# Adopting OmniLGCE in an organisation

This guide is for engineering leads, privacy engineers and DPOs. It turns the paper's playbook into steps with owners.

## 1. Playbook

| Step | Owner | How | Output |
|---|---|---|---|
| 1. Inventory fields and purpose | data engineer, DPO | tag each column `direct`, `quasi` or `other` in `policy.yaml`; drop columns the purpose does not need | field inventory |
| 2. Profile each recipient | privacy / governance lead | from contracts and architecture: key access, what the recipient already holds (`knows`) | recipient profile |
| 3. Set budgets | risk owner, DPO | start from the defaults below and adjust to risk appetite | approved budgets |
| 4. Run the assessment | data or ML engineer | `omnilgce assess` before each export or as a CI gate | encodings, evidence record |
| 5. Manage keys | security team | one HMAC key per recipient in a vault/KMS; rotate; separation of duties | key register |
| 6. Review and sign off | DPO, business owner | attach `evidence.md` to the DPIA; fill the approval block | signed record |
| 7. Re-run on change | data engineer | schema change, new recipient, key exposure, data refresh | updated record |

## 2. Starting budgets

| Recipient | Avg risk | Max risk | Max suppression | MIA AUC |
|---|---|---|---|---|
| internal team under contract (holds key) | 10% | 0.33 | 10% | 0.62 |
| processor without key | 5% | 0.33 | 5% | 0.60 |
| independent partner | 2% | 0.33 | 5% | 0.58 |
| public release (assume key leaks) | 1% | 0.09 | 5% | 0.56 |

Sources: IPC Ontario, *De-identification Guidelines for Structured Data* (2016): thresholds 0.05 to 0.1, maximum risk for public release, strict average (no record above 0.33) otherwise. EMA, *External guidance on the implementation of Policy 0070* (2017): 0.09 maximum risk for public clinical reports. These are starting points, not legal thresholds.

## 3. Profiling recipients: be pessimistic

The `knows` list drives every result. A recipient that might hold your customer list, a CRM export or public profiles should be assumed to know contact fields and demographics. If unsure, use `knows: all`. In the paper's data, a release that passed for an attacker knowing 6 attributes had 40.5% average risk for one knowing all 10.

## 4. Key management

- One key per recipient (`key_env`), never shared; lint fails on shared keys.
- Store keys in a vault or cloud KMS; the tool reads them only from environment variables at release time.
- Assessment does not need the real key: risk depends only on which values are equal.
- If a recipient's key is exposed, every token sent to it becomes linkable again: rotate the key, re-run with `has_key: true` for that recipient, and record the incident.
- Never use a plain hash for phones, emails or IDs: the value space is small enough to try every value (the paper recovered 2,000 of 2,000 phones).

## 5. Sign-off checklist (privacy team)

- [ ] Purpose and owner filled in the policy
- [ ] Every column has a role; unneeded columns removed
- [ ] Recipient `knows` lists reviewed against contracts and data flows
- [ ] Budgets approved by the risk owner
- [ ] `omnilgce lint` has no errors
- [ ] All recipients PASS; suppression share acceptable to the business
- [ ] Keys in the vault, one per recipient
- [ ] `evidence.md` attached to the DPIA; approval block signed
- [ ] Re-run triggers added to the pipeline (CI gate or scheduled job)

## 6. How this maps to guidance

| Recommendation | Where OmniLGCE covers it |
|---|---|
| keyed functions, not plain hashes; keys kept apart (ENISA 2019, EDPB Guidelines 01/2025) | lint rules, per-recipient keys (GDPR Art. 32) |
| identifiability judged by means reasonably likely, per recipient (ICO 2025, CJEU C-413/23 P) | recipient profiles (Recital 26) |
| measurable standard and re-identification testing (NIST SP 800-188) | `assess` metrics (Art. 35 DPIA) |
| singling out, linkage, inference (WP29 Opinion 05/2014, ISO/IEC 27559) | unique share, linkage risk, MIA (Art. 25) |
| maximum risk for public, strict average otherwise (IPC Ontario, EMA) | `max_risk` and record suppression |
| document and review regularly (ICO) | evidence record and re-run triggers (Art. 5(2)) |
