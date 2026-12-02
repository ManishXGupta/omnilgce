# summarize.py: mean, std and 95% CI across seeds for both experiments
import glob, json, numpy as np, pandas as pd
from scipy import stats
def ci(x):
    x = np.asarray(x, float); n = len(x)
    h = stats.t.ppf(0.975, n - 1) * x.std(ddof=1) / np.sqrt(n) if n > 1 else 0.0
    return x.mean(), h
files = ["results/results.csv"] + sorted(glob.glob("results/seed_*/results.csv"))
df = pd.concat([pd.read_csv(f).assign(run=f) for f in files])
rows = []
for (r, p), g in df.groupby(["recipient", "policy"], sort=False):
    row = {"recipient": r, "policy": p, "n": len(g), "pass_rate": g.meets_budget.mean()}
    for m in ["utility", "mia", "mia_tpr1", "reid", "unique"]:
        row[m], row[m + "_ci"] = ci(g[m])
    rows.append(row)
S = pd.DataFrame(rows); S.to_csv("results/summary_ci.csv", index=False)
print(S.round(4).to_string(index=False))
# experiment 1 across seeds
E = []
import os
for d in sorted(glob.glob("exp1_seed_*")):
    if not (os.path.exists(f"{d}/age_zip_grid.csv") and os.path.exists(f"{d}/phone.csv") and os.path.exists(f"{d}/recipes.json")):
        continue
    ph = pd.read_csv(f"{d}/phone.csv").set_index("technique"); g = pd.read_csv(f"{d}/age_zip_grid.csv")
    G = lambda a, z, k: float(g[(g.age == a) & (g.zip == z)][k].iloc[0])
    E.append({"mask": ph.loc["Mask, show last 4 (P)", "Cloud AI vendor (no key)"], "maskjoin": ph.loc["Mask, show last 4 (P)", "join_rate"],
              "raw": G("Keep raw", "Keep raw", "risk"), "best": G("Bin 5 yrs (A)", "First 3 digits (A)", "risk"),
              "auc_raw": G("Keep raw", "Keep raw", "auc"), "auc_best": G("Bin 5 yrs (A)", "First 3 digits (A)", "auc"),
              "auc_none": G("Remove (A)", "Remove (A)", "auc"), "age": G("Keep raw", "Remove (A)", "risk"), "zip": G("Remove (A)", "Keep raw", "risk")})
if E:
    E = pd.DataFrame(E); out = {k: ci(E[k]) for k in E.columns}; out["n"] = len(E)
    json.dump({k: (list(v) if isinstance(v, tuple) else v) for k, v in out.items()}, open("exp1_summary.json", "w"), indent=1)
    print("Experiment 1:", {k: (round(v[0], 4), round(v[1], 4)) if isinstance(v, tuple) else v for k, v in out.items()})
