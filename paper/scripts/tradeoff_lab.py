# =============================================================================
# TRADE-OFF LAB: which privacy technique, when?   (3 everyday fields)
#   Phone number : direct identifier  -> synthetic, realistic US format
#   Age          : quasi-identifier   -> REAL, from public UCI Adult data
#   ZIP code     : quasi-identifier   -> synthetic WA ZIPs, realistically linked
#                                        to income (affluent areas, more earners)
# Three lessons, three steps:
#   STEP 5  Phone : hash vs token vs mask vs remove  (risk + can you still join?)
#   STEP 6  Age x ZIP : the COMBINATION identifies people (risk vs accuracy grid)
#   STEP 7  Best recipe per recipient (internal / cloud vendor / public)
# Run:  python tradeoff_lab.py data/adult.csv        (about 1 minute)
# =============================================================================

# %% STEP 0. Setup -------------------------------------------------------------
import hashlib, hmac, itertools, json, os, sys
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

SEED = int(os.environ.get("TR_SEED", 42))
rng = np.random.default_rng(SEED)
OUT = os.environ.get("TR_OUT", "results_tradeoff")
os.makedirs(OUT, exist_ok=True)
KEY = b"company-secret-key"          # the HMAC key: WHO HOLDS IT decides the risk

# %% STEP 1. Load public data, attach phone + ZIP ------------------------------
COLS = ["age", "workclass", "fnlwgt", "education", "education_num", "marital_status",
        "occupation", "relationship", "race", "sex", "capital_gain", "capital_loss",
        "hours_per_week", "native_country", "income"]
df = pd.read_csv(sys.argv[1] if len(sys.argv) > 1 else "data/adult.csv", header=None,
                 names=COLS, skipinitialspace=True, na_values="?").dropna().reset_index(drop=True)
df["y"] = df["income"].astype(str).str.startswith(">50K").astype(int)   # earns > $50K

# ZIP: 14 WA prefixes x 3 ZIPs. Each area has an "affluence" level; people with
# more education and higher income are more likely to live in affluent areas.
prefixes = ["980", "981", "982", "983", "984", "985", "986", "988", "989", "990", "991", "992", "993", "994"]
zips = np.array([p + s for p in prefixes for s in ["04", "12", "33"]])
pop = 1 / np.arange(1, len(zips) + 1)                                   # busy areas more common
afflu = np.repeat(rng.normal(0, 1, len(prefixes)), 3) + rng.normal(0, 0.6, len(zips))
z = ((df.education_num - df.education_num.mean()) / df.education_num.std() + 1.5 * df.y).values
logits = np.log(pop)[None, :] + 0.9 * z[:, None] * afflu[None, :]
p = np.exp(logits - logits.max(1, keepdims=True)); p /= p.sum(1, keepdims=True)
df["zip"] = zips[(p.cumsum(1) > rng.random(len(df))[:, None]).argmax(1)]

nums = rng.choice(10**7, size=len(df), replace=False)                  # unique phones
df["phone"] = [f"+1{a}{n:07d}" for a, n in zip(rng.choice(["425", "206", "253"], len(df)), nums)]
print("STEP 1 ok.", len(df), "people. Example:", df.loc[0, ["phone", "age", "zip"]].to_dict())

idx = rng.permutation(len(df)); half = len(df) // 2
rel = df.iloc[idx[:half]].reset_index(drop=True)     # the data we share
test = df.iloc[idx[half:]].reset_index(drop=True)    # held out to test the model
TARGETS = rng.choice(len(rel), 2000, replace=False)  # people the attacker hunts for

# %% STEP 2. Techniques (P = pseudonymization, A = anonymization) ---------------
def sha(v): return hashlib.sha256(v.encode()).hexdigest()[:16]
def tok(v): return hmac.new(KEY, v.encode(), hashlib.sha256).hexdigest()[:16]
NOISE = np.random.default_rng(SEED).integers(-2, 3, half + 1)          # fixed noise draw

PHONE = {"Keep raw": lambda s: s,
         "Plain hash (P)": lambda s: s.map(sha),
         "Keyed token HMAC (P)": lambda s: s.map(tok),
         "Mask, show last 4 (P)": lambda s: "***-***-" + s.str[-4:],
         "Remove (A)": lambda s: pd.Series("*", index=s.index)}
AGE = {"Keep raw": lambda s: s.astype(str),
       "Noise +/-2 yrs (A)": lambda s: (s + NOISE[:len(s)]).astype(str),
       "Bin 5 yrs (A)": lambda s: (s // 5 * 5).astype(str) + "s",
       "Bin 10 yrs (A)": lambda s: (s // 10 * 10).astype(str) + "s",
       "Remove (A)": lambda s: pd.Series("*", index=s.index)}
ZIP = {"Keep raw": lambda s: s,
       "First 3 digits (A)": lambda s: s.str[:3] + "**",
       "Remove (A)": lambda s: pd.Series("WA", index=s.index)}

# %% STEP 3. Recipients -------------------------------------------------------
# Every attacker knows the target's phone, age and ZIP (e.g., from a data broker).
RECIPIENTS = {"Internal team (has key)": dict(has_key=True, budget=0.10),
              "Cloud AI vendor (no key)": dict(has_key=False, budget=0.05),
              "Public release (key may leak)": dict(has_key=True, budget=0.01)}

# %% STEP 4. The attack and the utility tests ----------------------------------
def usable(tech, rec):
    """Can the attacker use this released field to match a person?"""
    if tech.startswith("Remove"):
        return False
    if tech.startswith("Keyed token") and not rec["has_key"]:
        return False          # cannot compute the token without the key
    return True               # raw, plain hash (attacker hashes too), mask, bins

def reid_risk(ph, ag, zp, rec):
    """Average chance the attacker picks the right person (1 / matching rows)."""
    enc = {"phone": PHONE[ph](rel.phone), "age": AGE[ag](rel.age), "zip": ZIP[zp](rel.zip)}
    exact = [f for f, t in [("phone", ph), ("zip", zp)] if usable(t, rec)]
    if usable(ag, rec) and not ag.startswith("Noise"):
        exact.append("age")
    key = (pd.concat([enc[f] for f in exact], axis=1).astype(str).agg("|".join, axis=1)
           if exact else pd.Series("", index=rel.index))
    if not ag.startswith("Noise"):
        return float((1 / key.map(key.value_counts()).iloc[TARGETS]).mean())
    # noisy age: attacker accepts rows whose released age is within +/-2 of the true age
    a = enc["age"].astype(int).values
    grp = {k: np.where(key.values == k)[0] for k in key.iloc[TARGETS].unique()}
    return float(np.mean([1 / max(1, np.sum(np.abs(a[grp[key.iloc[t]]] - rel.age.iloc[t]) <= 2))
                          for t in TARGETS]))

def join_rate(ph):
    """Can another team still link a CRM table to this data by phone?
    Share of people linked to exactly the right record."""
    if ph.startswith("Remove"):
        return 0.0
    enc = PHONE[ph](rel.phone)
    return float((enc.map(enc.value_counts()) == 1).mean())   # unique value = correct link

_auc = {}
def accuracy(ag, zp):
    """Model predicts earning > $50K from age, ZIP, education and work hours."""
    if (ag, zp) not in _auc:
        def X(d):
            return pd.DataFrame({"age": AGE[ag](d.age), "zip": ZIP[zp](d.zip),
                                 "edu": d.education_num.values, "hours": d.hours_per_week.values})
        Xtr, Xte = X(rel), X(test)
        for c in ["age", "zip"]:
            cats = pd.Index(sorted(pd.unique(Xtr[c])))     # keep natural order (ages, ZIPs)
            Xtr[c], Xte[c] = cats.get_indexer(Xtr[c]), cats.get_indexer(Xte[c])
        clf = RandomForestClassifier(n_estimators=150, min_samples_leaf=10, n_jobs=-1,
                                     random_state=SEED).fit(Xtr, rel.y)
        _auc[(ag, zp)] = roc_auc_score(test.y, clf.predict_proba(Xte)[:, 1])
    return _auc[(ag, zp)]

# %% STEP 5. Lesson 1: the phone number ----------------------------------------
# Age and ZIP removed so we see what the phone field alone does.
print("\nSTEP 5. PHONE (age and ZIP removed)")
phone_rows = []
for ph in PHONE:
    r = {"technique": ph, "join_rate": join_rate(ph)}
    for rn, rec in RECIPIENTS.items():
        r[rn] = reid_risk(ph, "Remove (A)", "Remove (A)", rec)
    phone_rows.append(r)
    print(f"  {ph:24s} risk with key {r['Internal team (has key)']*100:6.2f}%   "
          f"without key {r['Cloud AI vendor (no key)']*100:6.2f}%   can still join {r['join_rate']*100:5.1f}%")
pd.DataFrame(phone_rows).to_csv(f"{OUT}/phone.csv", index=False)

# %% STEP 6. Lesson 2: age x ZIP together --------------------------------------
# Phone removed. Every combination of an age technique and a ZIP technique.
print("\nSTEP 6. AGE x ZIP (phone removed): risk / accuracy")
grid = []
for ag, zp in itertools.product(AGE, ZIP):
    rec = RECIPIENTS["Cloud AI vendor (no key)"]         # no tokens here, key does not matter
    grid.append({"age": ag, "zip": zp, "risk": reid_risk("Remove (A)", ag, zp, rec), "auc": accuracy(ag, zp)})
grid = pd.DataFrame(grid)
grid.to_csv(f"{OUT}/age_zip_grid.csv", index=False)
print(grid.pivot(index="age", columns="zip", values="risk").loc[list(AGE), list(ZIP)].map(lambda v: f"{v*100:.1f}%").to_string())
print(grid.pivot(index="age", columns="zip", values="auc").loc[list(AGE), list(ZIP)].round(3).to_string())

# %% STEP 7. Lesson 3: best recipe per recipient (75 combinations) --------------
# Keep combinations within budget; choose the most accurate one. Ties go to the
# option that keeps joins working (token > mask > remove).
JOIN_PREF = {"Keyed token HMAC (P)": 3, "Keep raw": 2, "Plain hash (P)": 2, "Mask, show last 4 (P)": 1, "Remove (A)": 0}
recipes = {}
print("\nSTEP 7. BEST RECIPE PER RECIPIENT")
for rn, rec in RECIPIENTS.items():
    best = None
    for ph, ag, zp in itertools.product(PHONE, AGE, ZIP):
        risk = reid_risk(ph, ag, zp, rec)
        if risk <= rec["budget"]:
            score = (round(accuracy(ag, zp), 3), JOIN_PREF[ph])
            if best is None or score > best[0]:
                best = (score, dict(phone=ph, age=ag, zip=zp), risk)
    (_, cfg, risk) = best
    recipes[rn] = dict(recipe=cfg, risk=risk, auc=accuracy(cfg["age"], cfg["zip"]), join=join_rate(cfg["phone"]),
                       budget=rec["budget"], raw_risk=reid_risk("Keep raw", "Keep raw", "Keep raw", rec),
                       raw_auc=accuracy("Keep raw", "Keep raw"), removed_auc=accuracy("Remove (A)", "Remove (A)"))
    r = recipes[rn]
    print(f"  {rn}  (budget {rec['budget']*100:.0f}%)\n     phone: {cfg['phone']} | age: {cfg['age']} | ZIP: {cfg['zip']}"
          f"\n     risk {risk*100:.2f}% (raw {r['raw_risk']*100:.0f}%)  accuracy {r['auc']:.3f} "
          f"(raw {r['raw_auc']:.3f}, all removed {r['removed_auc']:.3f})  join {r['join']*100:.0f}%")
json.dump(recipes, open(f"{OUT}/recipes.json", "w"), indent=2)
print("\nDone. Results in results_tradeoff/. Next: python tradeoff_figures.py")
