"""Generate a synthetic customer table for the vendor-share case study.

No real people: every value is random. ZIP codes follow a skewed distribution
like real customer bases, and churn depends on tenure, spend and age so that a
model has something to learn.

    python make_data.py            # writes customers.csv (20,000 rows)
"""
import sys

import numpy as np
import pandas as pd

n = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
rng = np.random.default_rng(7)

zips = np.array([f"{z:05d}" for z in rng.choice(np.arange(10000, 99999), 300, replace=False)])
w = 1 / np.arange(1, 301) ** 0.9
zip_ = rng.choice(zips, n, p=w / w.sum())
age = np.clip(rng.normal(41, 13, n).round(), 18, 90).astype(int)
sex = rng.choice(["F", "M"], n)
plan = rng.choice(["basic", "plus", "pro"], n, p=[0.55, 0.3, 0.15])
tenure = np.clip(rng.exponential(24, n).round(), 1, 120).astype(int)
spend = np.round(rng.gamma(2.0, 20, n) + np.where(plan == "pro", 40, np.where(plan == "plus", 15, 0)), 2)
logit = -0.4 - 0.035 * tenure + 0.012 * spend - 0.01 * (age - 40) + np.where(plan == "basic", 0.5, 0)
churn = (rng.random(n) < 1 / (1 + np.exp(-logit))).astype(int)

df = pd.DataFrame(dict(
    customer_id=[f"C{100000 + i}" for i in range(n)],
    email=[f"user{rng.integers(1e9)}@example.com" for _ in range(n)],
    phone=[f"+1{rng.choice(['206', '425', '253'])}{rng.integers(0, 10**7):07d}" for _ in range(n)],
    age=age, sex=sex, zip=zip_, plan=plan, tenure_months=tenure, monthly_spend=spend, churned=churn))
df.to_csv("customers.csv", index=False)
print(f"customers.csv: {n} rows, churn rate {churn.mean():.2%}")
