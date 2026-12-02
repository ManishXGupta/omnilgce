# Attacker strength: average and maximum re-ID risk of the procedure's final encodings
# when the attacker knows only k of the 10 quasi-identifiers (random subsets).
import os, sys, json, itertools, numpy as np, pandas as pd
SRC = open("lgce_lab.py").read().split("# %% STEP 8.")[0]
out = []
for seed in [42, 1, 2, 3, 4, 5, 6, 7, 8, 9]:
    os.environ["LGCE_SEED"] = str(seed); os.environ["LGCE_OUT"] = "/tmp/thr_scratch"
    g = {"__name__": "lvl"}; sys.argv = ["x", "data/adult.csv"]; exec(SRC, g)
    ev = json.load(open("results/lgce_evidence.json" if seed == 42 else f"results/seed_{seed}/lgce_evidence.json"))
    rng = np.random.default_rng(seed)
    QI = g["QI"]
    for rname, rec in g["RECIPIENTS"].items():
        for policy, cfg in [("none", {f: "raw" for f in QI}), ("procedure", ev[rname]["encodings"])]:
            tr = g["encode"](g["members"], cfg)
            for k in [3, 6, 10]:
                vals = []
                for _ in range(20 if k < 10 else 1):
                    know = list(rng.choice(QI, k, replace=False)) if k < 10 else QI
                    usable = [f for f in know if cfg[f] != "suppress" and (cfg[f] != "hmac" or rec["has_key"])]
                    if not usable:
                        vals.append((1 / len(tr), 1 / len(tr))); continue
                    s = tr.groupby(usable, sort=False)[usable[0]].transform("size")
                    vals.append(((1 / s).mean(), (s == 1).mean()))
                a = np.mean(vals, axis=0)
                out.append(dict(seed=seed, recipient=rname, policy=policy, k=k, avg=a[0], unique=a[1]))
    print("seed", seed, "done", flush=True)
d = pd.DataFrame(out); d.to_csv("results/attacker_levels.csv", index=False)
print(d.groupby(["recipient", "policy", "k"])[["avg", "unique"]].mean().round(4).to_string())
