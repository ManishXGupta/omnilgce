# Professional-threshold check for the procedure's chosen encodings.
# Public release: maximum re-ID risk <= 0.09 (EMA Policy 0070 / Health Canada PRCI),
#   i.e. every row in a group of at least 12. IPC Ontario: use the MAXIMUM metric for public.
# Non-public: IPC Ontario "strict average": no row above the 0.33 cut-off (group >= 4).
# Fix: record-level suppression of rows that break the rule, then re-measure utility.
import os, sys, json, numpy as np, pandas as pd

SRC = open("lgce_lab.py").read().split("# %% STEP 8.")[0]
out = []
for seed in [42, 1, 2, 3, 4, 5, 6, 7, 8, 9]:
    os.environ["LGCE_SEED"] = str(seed)
    os.environ["LGCE_OUT"] = "/tmp/thr_scratch"
    g = {"__name__": "thr"}
    sys.argv = ["x", "data/adult.csv"]
    exec(SRC, g)
    ev_path = "results/lgce_evidence.json" if seed == 42 else f"results/seed_{seed}/lgce_evidence.json"
    ev = json.load(open(ev_path))
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import roc_auc_score
    for rname, rec in g["RECIPIENTS"].items():
        cfg = ev[rname]["encodings"]
        tr = g["encode"](g["members"], cfg)
        usable = [f for f in rec["aux"] if cfg[f] != "suppress" and (cfg[f] != "hmac" or rec["has_key"])]
        sizes = tr.groupby(usable, sort=False)[usable[0]].transform("size") if usable else pd.Series(len(tr), index=tr.index)
        risk = 1.0 / sizes
        public = rname.startswith("R3")
        cut = 0.09 if public else 0.33
        bad = risk > cut
        keep = ~bad
        te = g["encode"](g["nonmembers"], cfg)
        Xtr, Xte = g["to_codes"](tr[keep], te)
        clf = RandomForestClassifier(n_estimators=60, n_jobs=-1, random_state=seed).fit(Xtr, tr.y[keep])
        u_fix = roc_auc_score(te.y, clf.predict_proba(Xte)[:, 1])
        out.append(dict(seed=seed, recipient=rname, rule="max<=0.09" if public else "strict avg, cut 0.33",
                        avg_risk=float(risk.mean()), max_risk=float(risk.max()),
                        rows_over=float(bad.mean()), util_before=ev[rname]["final"]["utility"],
                        util_after=float(u_fix)))
        print(seed, rname, round(risk.mean(), 4), round(risk.max(), 3), round(bad.mean(), 4), round(u_fix, 4))

d = pd.DataFrame(out)
d.to_csv("results/threshold_check.csv", index=False)
s = d.groupby(["recipient", "rule"]).agg(["mean", "std", "count"])
print(s.round(4).to_string())
