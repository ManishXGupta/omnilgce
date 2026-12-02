# OmniLGCE evidence record

- Purpose: Churn model training and analytics on customer data
- Owner: data-platform@shopco.example
- Data: `customers.csv`, 20,000 rows, sha256 `50c420e1b0ad8995…`
- Policy: `policy.yaml`, sha256 `c2fad322b4330077…`
- Tool: omnilgce 0.1.0, seed 42, created 2026-12-02T06:04:44+00:00
- Attacker model: prosecutor: the attacker knows the target is in the release and knows the fields listed for the recipient; keyed tokens are linkable only by key holders

## Summary

| Recipient | Key | Avg risk (budget) | Max risk (limit) | Records suppressed | MIA AUC | Utility AUC | Result |
|---|---|---|---|---|---|---|---|
| internal_analytics | yes | 5.74% (10.00%) | 0.25 (0.33) | 5.82% | 0.558 | 0.671 | PASS |
| cloud_ai_vendor | no | 3.44% (5.00%) | 0.25 (0.33) | 2.67% | 0.553 | 0.671 | PASS |
| marketing_partner | no | 1.50% (2.00%) | 0.17 (0.33) | 0.00% | 0.559 | 0.669 | PASS |
| public_release | yes | 0.44% (1.00%) | 0.07 (0.09) | 0.00% | 0.559 | 0.662 | PASS |

## Recipient: internal_analytics

In-house analytics team under employment contract; can reach the key vault.

- Holds the key: yes (key source during assessment: throwaway (assessment only))
- Fields assumed known to this recipient: customer_id, email, phone, age, zip, sex, plan
- Before: average risk 62.77%, unique records 47.83%
- After: average risk 5.74%, maximum risk 0.25, records suppressed 5.82%

| Field | Encoding |
|---|---|
| customer_id | `suppress` |
| email | `suppress` |
| phone | `suppress` |
| age | `suppress` |
| zip | `raw` |
| sex | `raw` |
| plan | `raw` |

Steps taken:

0. start (avg risk 62.77%)
1. age -> bin:5 (avg risk 38.41%)
2. age -> bin:10 (avg risk 28.52%)
3. age -> bin:20 (avg risk 20.18%)
4. age -> suppress (avg risk 8.44%)

**DPIA text (draft, review before use):** For recipient *internal_analytics*, which holds the pseudonymisation key, the release was tested against an attacker who knows 7 fields. After the encodings above and suppression of 5.82% of records, the average re-identification risk is 5.74% and no record exceeds 0.25, against a budget of 10.00% and 0.33. The data remains personal data for this recipient because it holds the key; protection relies on contract, access control and the generalisation shown.

## Recipient: cloud_ai_vendor

Processor training a churn model; no key; may hold contact data (email, phone) and demographics.

- Holds the key: no (key source during assessment: throwaway (assessment only))
- Fields assumed known to this recipient: customer_id, email, phone, age, sex, zip
- Before: average risk 47.89%, unique records 31.85%
- After: average risk 3.44%, maximum risk 0.25, records suppressed 2.67%

| Field | Encoding |
|---|---|
| customer_id | `hmac` |
| email | `hmac` |
| phone | `hmac` |
| age | `bin:20` |
| zip | `prefix:3` |
| sex | `suppress` |
| plan | `raw` |

Steps taken:

0. start (avg risk 47.89%)
1. age -> bin:5 (avg risk 23.58%)
2. age -> bin:10 (avg risk 15.42%)
3. age -> bin:20 (avg risk 9.84%)
4. sex -> suppress (avg risk 5.57%)
5. zip -> prefix:3 (avg risk 4.88%)

**DPIA text (draft, review before use):** For recipient *cloud_ai_vendor*, which does not hold the pseudonymisation key, the release was tested against an attacker who knows 6 fields. After the encodings above and suppression of 2.67% of records, the average re-identification risk is 3.44% and no record exceeds 0.25, against a budget of 5.00% and 0.33. Identifiability was assessed from this recipient's position (means reasonably likely to be used), consistent with CJEU C-413/23 P EDPS v SRB; the key is held separately by the controller.

## Recipient: marketing_partner

Independent controller receiving segments; no key; knows demographics.

- Holds the key: no (key source during assessment: throwaway (assessment only))
- Fields assumed known to this recipient: age, sex, zip
- Before: average risk 47.89%, unique records 31.85%
- After: average risk 1.50%, maximum risk 0.17, records suppressed 0.00%

| Field | Encoding |
|---|---|
| customer_id | `hmac` |
| email | `hmac` |
| phone | `hmac` |
| age | `suppress` |
| zip | `raw` |
| sex | `suppress` |
| plan | `raw` |

Steps taken:

0. start (avg risk 47.89%)
1. age -> bin:5 (avg risk 23.58%)
2. age -> bin:10 (avg risk 15.42%)
3. age -> bin:20 (avg risk 9.84%)
4. age -> suppress (avg risk 3.00%)
5. sex -> suppress (avg risk 1.50%)

**DPIA text (draft, review before use):** For recipient *marketing_partner*, which does not hold the pseudonymisation key, the release was tested against an attacker who knows 3 fields. After the encodings above and suppression of 0.00% of records, the average re-identification risk is 1.50% and no record exceeds 0.17, against a budget of 2.00% and 0.33. Identifiability was assessed from this recipient's position (means reasonably likely to be used), consistent with CJEU C-413/23 P EDPS v SRB; the key is held separately by the controller.

## Recipient: public_release

Open research release; assume the key may leak and the attacker knows everything.

- Holds the key: yes (key source during assessment: throwaway (assessment only))
- Fields assumed known to this recipient: customer_id, email, phone, age, zip, sex, plan
- Before: average risk 62.77%, unique records 47.83%
- After: average risk 0.44%, maximum risk 0.07, records suppressed 0.00%

| Field | Encoding |
|---|---|
| customer_id | `suppress` |
| email | `suppress` |
| phone | `suppress` |
| age | `suppress` |
| zip | `prefix:2` |
| sex | `suppress` |
| plan | `suppress` |

Steps taken:

0. start (avg risk 62.77%)
1. age -> bin:5 (avg risk 38.41%)
2. age -> bin:10 (avg risk 28.52%)
3. age -> bin:20 (avg risk 20.18%)
4. age -> suppress (avg risk 8.44%)
5. sex -> suppress (avg risk 4.44%)
6. plan -> suppress (avg risk 1.50%)
7. zip -> prefix:3 (avg risk 1.30%)
8. zip -> prefix:2 (avg risk 0.44%)

**DPIA text (draft, review before use):** For recipient *public_release*, which holds the pseudonymisation key, the release was tested against an attacker who knows 7 fields. After the encodings above and suppression of 0.00% of records, the average re-identification risk is 0.44% and no record exceeds 0.07, against a budget of 1.00% and 0.09. The data remains personal data for this recipient because it holds the key; protection relies on contract, access control and the generalisation shown.

## Approval

| Role | Name | Date |
|---|---|---|
| Risk owner | | |
| DPO | | |

## Re-run this assessment when

- a field is added or its meaning changes
- a new recipient or a change in a recipient's key access
- a key is exposed or rotated
- the data is refreshed with a new population
- budgets are changed
