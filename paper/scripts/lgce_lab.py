# =============================================================================
# LGCE LAB: Leakage-Guided Contextual Encoding, hands-on, step by step
# Paper: "A Taxonomy, Benchmark, and Gap Analysis of Privacy Engineering
#         Encoding Techniques for AI Pipelines with LGCE" (IEEE ICCE 2027)
#
# Dataset: UCI Adult (Census Income), public, 48,842 rows. See README.md.
# Runtime: about 5 to 15 minutes on a laptop CPU or free Google Colab.
#
# Read each STEP, run it, look at the printed output, then move on.
# In Colab or VS Code each "# %%" line starts a new runnable cell.
# =============================================================================

# %% STEP 0. Imports and settings ---------------------------------------------
# WHAT: load libraries and fix the random seed.
# WHY : a fixed seed makes every run give the same numbers (reproducibility,
#       which reviewers check).
import hmac, hashlib, json, time, os, sys
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score, roc_curve
_LAST = {}

SEED = int(os.environ.get("LGCE_SEED", 42))   # change to repeat with other seeds
rng = np.random.default_rng(SEED)
OUT = os.environ.get("LGCE_OUT", "results")
os.makedirs(OUT, exist_ok=True)
DATA_PATH = sys.argv[1] if len(sys.argv) > 1 else "data/adult.csv"
print("STEP 0 ok. Data file:", DATA_PATH)

# %% STEP 1. Load the public dataset ------------------------------------------
# WHAT: read UCI Adult and name its 15 columns.
# WHY : Adult is the standard anonymization benchmark. It has classic
#       quasi-identifiers (age, sex, race, country...) that, combined,
#       single people out.
COLS = ["age", "workclass", "fnlwgt", "education", "education_num",
        "marital_status", "occupation", "relationship", "race", "sex",
        "capital_gain", "capital_loss", "hours_per_week", "native_country",
        "income"]
df = pd.read_csv(DATA_PATH, header=None, names=COLS,
                 skipinitialspace=True, na_values="?")
df = df.dropna().reset_index(drop=True)
df["income"] = df["income"].astype(str).str.replace(".", "", regex=False)
df["y"] = (df["income"] == ">50K").astype(int)
# fnlwgt is a census sampling weight, not a person attribute: drop it.
df = df.drop(columns=["fnlwgt", "income", "education_num"])
print("STEP 1 ok. Rows:", len(df), " Positive rate:", round(df.y.mean(), 3))

# %% STEP 2. Tag every field (the privacy "data inventory") -------------------
# WHAT: label each column by its privacy role.
# WHY : LGCE only encodes fields that can identify someone (quasi-identifiers).
#       Utility-only fields are left alone. This mirrors a real DPIA inventory.
QI = ["age", "sex", "race", "native_country", "marital_status",
      "education", "occupation", "workclass", "relationship",
      "hours_per_week"]
OTHER = ["capital_gain", "capital_loss"]      # kept as-is, used by the model
print("STEP 2 ok. Quasi-identifiers:", QI)

# %% STEP 3. Split: members (released data) vs non-members ---------------------
# WHAT: the "release" is what we hand to a recipient and train a model on.
#       "Non-members" are people never released; we use them to test the model
#       and to run the membership-inference attack.
idx = rng.permutation(len(df))
half = len(df) // 2
members = df.iloc[idx[:half]].reset_index(drop=True)
nonmembers = df.iloc[idx[half:]].reset_index(drop=True)
print("STEP 3 ok. Members:", len(members), " Non-members:", len(nonmembers))

# %% STEP 4. The encoding techniques (the taxonomy, in code) -------------------
# WHAT: each field has a LADDER of encodings, weakest first.
#   raw      : no protection
#   hmac     : keyed hash token (pseudonymisation). Equal values stay equal,
#              so a model can still use it, but you need the KEY to link it
#              back to real values.
#   genN     : generalization (age 37 -> "35-39" -> "30-39" ...)
#   suppress : value removed ("*")
# WHY : these are the techniques industry actually uses. The ladder lets LGCE
#       climb only as high as the measured risk requires.
SECRET_KEY = b"demo-key-rotate-me"

def hmac_token(v):
    return hmac.new(SECRET_KEY, str(v).encode(), hashlib.sha256).hexdigest()[:12]

def age_bin(width):
    return lambda s: (s // width * width).astype(str) + f"+{width}"

def hours_bin(s):
    return pd.cut(s, [0, 20, 35, 45, 60, 100], labels=False).astype(str)

MARITAL = {"Married-civ-spouse": "married", "Married-AF-spouse": "married",
           "Married-spouse-absent": "married"}
EDU = {"Preschool": "low", "1st-4th": "low", "5th-6th": "low", "7th-8th": "low",
       "9th": "low", "10th": "low", "11th": "low", "12th": "low",
       "HS-grad": "hs", "Some-college": "college", "Assoc-voc": "college",
       "Assoc-acdm": "college", "Bachelors": "degree", "Masters": "grad",
       "Prof-school": "grad", "Doctorate": "grad"}

GEN = {   # generalization functions: (name -> function on a Series)
    "age":            [("gen5", age_bin(5)), ("gen10", age_bin(10)), ("gen20", age_bin(20))],
    "hours_per_week": [("gen", hours_bin)],
    "native_country": [("gen", lambda s: np.where(s == "United-States", "US", "non-US"))],
    "race":           [("gen", lambda s: np.where(s == "White", "White", "Other"))],
    "marital_status": [("gen", lambda s: s.map(MARITAL).fillna("not-married"))],
    "education":      [("gen", lambda s: s.map(EDU).fillna("other"))],
    "occupation":     [("gen", lambda s: s.str[:1])],      # coarse group by letter
    "workclass":      [("gen", lambda s: np.where(s.str.contains("gov"), "gov",
                                       np.where(s == "Private", "private", "self")))],
    "relationship":   [("gen", lambda s: np.where(s.isin(["Husband", "Wife"]), "spouse", "other"))],
    "sex":            [],
}

def ladder(field):
    """Return the ordered list of encoding names for one field."""
    steps = ["raw", "hmac"] if field != "age" else ["raw"]   # age: numeric, use bins
    steps += [name for name, _ in GEN[field]]
    return steps + ["suppress"]

def encode_col(s, field, enc):
    if enc == "raw":
        return s.astype(str)
    if enc == "hmac":
        return s.map(hmac_token)
    if enc == "suppress":
        return pd.Series("*", index=s.index)
    fn = dict(GEN[field])[enc]
    return pd.Series(fn(s), index=s.index).astype(str)

_CACHE = {}
def encode(data, config):
    """Apply a {field: encoding} config to a DataFrame (columns cached for speed)."""
    out = data[OTHER + ["y"]].copy()
    for f in QI:
        key = (id(data), f, config[f])
        if key not in _CACHE:
            _CACHE[key] = encode_col(data[f], f, config[f])
        out[f] = _CACHE[key]
    return out

for f in QI:
    print(f"  {f:15s} ladder: {ladder(f)}")
print("STEP 4 ok.")

# %% STEP 5. Recipient profiles (the "relative" identifiability test) ---------
# WHAT: who receives the data and what they plausibly know.
# WHY : after CJEU EDPS v SRB (C-413/23, Sep 2025), the SAME pseudonymised data
#       can be personal for one recipient and not for another. So leakage must
#       be measured PER RECIPIENT. has_key = can reverse HMAC tokens.
#       aux = the quasi-identifiers the attacker already knows about targets.
RECIPIENTS = {
    "R0_internal_with_key": dict(has_key=True,  aux=QI,                     tau_reid=0.10, tau_mia=0.62),
    "R1_cloud_no_key":      dict(has_key=False, aux=QI,                     tau_reid=0.05, tau_mia=0.60),
    "R2_third_party":       dict(has_key=False, aux=["age", "sex", "race", "native_country",
                                                     "marital_status", "education"], tau_reid=0.02, tau_mia=0.58),
    "R3_public_release":    dict(has_key=True,  aux=QI,                     tau_reid=0.01, tau_mia=0.56),
}
# R3 assumes the key may eventually leak (worst case for a public release).
# tau_* are the leakage BUDGETS: policy inputs set before running LGCE.
print("STEP 5 ok. Recipients:", list(RECIPIENTS))

# %% STEP 6. Attack 1: linkage re-identification ------------------------------
# WHAT: the attacker knows the aux QIs of 2,000 people who are in the release
#       and tries to find their row. Success for a target = 1 / (number of rows
#       sharing the target's encoded QI values). A unique match = 1.0.
# HOW the attacker uses each encoding:
#   raw / genN / suppress: public transforms, attacker applies them too.
#   hmac: usable ONLY if the attacker has the key; otherwise the column is
#         useless for linking to outside data.
TARGETS = rng.choice(len(members), 2000, replace=False)

def reid_risk(enc_release, config, rec):
    usable = [f for f in rec["aux"]
              if config[f] != "suppress" and (config[f] != "hmac" or rec["has_key"])]
    if not usable:
        return 1.0 / len(enc_release)
    # size of each row's "crowd": rows sharing all its usable QI values
    sizes = enc_release.groupby(usable, sort=False)[usable[0]].transform("size")
    return float((1.0 / sizes.iloc[TARGETS]).mean())

def reid_unique(enc_release, config, rec):
    """Worst-case view: share of targets who are UNIQUE (attacker certain)."""
    usable = [f for f in rec["aux"]
              if config[f] != "suppress" and (config[f] != "hmac" or rec["has_key"])]
    if not usable:
        return 0.0
    sizes = enc_release.groupby(usable, sort=False)[usable[0]].transform("size")
    return float((sizes.iloc[TARGETS] == 1).mean())

# %% STEP 7. Attack 2: membership inference + utility --------------------------
# WHAT: train a model on the released data (as a recipient would), then
#   utility = AUC predicting income on non-members (higher is better)
#   MIA AUC = can the model's confidence tell members from non-members?
#             0.5 = no leakage, 1.0 = total leakage.
# WHY : EDPB Opinion 28/2024 says models can memorise personal data, so leakage
#       must be tested at the MODEL level, not only the dataset level.
EVAL_M = rng.choice(len(members), 3000, replace=False)
EVAL_N = rng.choice(len(nonmembers), 3000, replace=False)

def to_codes(train_df, test_df):
    """Turn text categories into integer codes the model can read."""
    Xtr, Xte = train_df.drop(columns="y").copy(), test_df.drop(columns="y").copy()
    for c in QI:
        cats = pd.Index(pd.unique(Xtr[c]))
        Xtr[c] = cats.get_indexer(Xtr[c])
        Xte[c] = cats.get_indexer(Xte[c])      # unseen value -> -1
    return Xtr, Xte

def model_eval(config, n_trees=60):
    tr, te = encode(members, config), encode(nonmembers, config)
    Xtr, Xte = to_codes(tr, te)
    clf = RandomForestClassifier(n_estimators=n_trees, min_samples_leaf=1,
                                 n_jobs=-1, random_state=SEED).fit(Xtr, tr.y)
    p_te = clf.predict_proba(Xte)[:, 1]
    utility = roc_auc_score(te.y, p_te)
    # confidence on the TRUE label, for members vs non-members
    p_m = clf.predict_proba(Xtr.iloc[EVAL_M])[:, 1]
    conf_m = np.where(tr.y.iloc[EVAL_M] == 1, p_m, 1 - p_m)
    conf_n = np.where(te.y.iloc[EVAL_N] == 1, p_te[EVAL_N], 1 - p_te[EVAL_N])
    labels, scores = np.r_[np.ones(len(conf_m)), np.zeros(len(conf_n))], np.r_[conf_m, conf_n]
    mia = roc_auc_score(labels, scores)
    # true-positive rate at 1% false-positive rate (standard low-FPR MIA metric)
    fpr, tpr, _ = roc_curve(labels, scores)
    _LAST["mia_tpr1"] = float(np.interp(0.01, fpr, tpr))
    return utility, mia, tr

def evaluate(config, rec, n_trees=60):
    utility, mia, tr = model_eval(config, n_trees)
    return dict(utility=utility, mia=mia, reid=reid_risk(tr, config, rec),
                unique=reid_unique(tr, config, rec), mia_tpr1=_LAST["mia_tpr1"])

raw_cfg = {f: "raw" for f in QI}
t0 = time.time()
base = evaluate(raw_cfg, RECIPIENTS["R1_cloud_no_key"])
print(f"STEP 6-7 ok. No encoding -> utility {base['utility']:.3f}, "
      f"MIA AUC {base['mia']:.3f}, re-ID {base['reid']:.3f}  ({time.time()-t0:.1f}s)")

# %% STEP 8. Baselines: one technique applied to every field -------------------
# WHAT: what most teams do today, a single uniform policy.
def uniform(enc):
    cfg = {}
    for f in QI:
        lad = ladder(f)
        cfg[f] = enc if enc in lad else ("gen10" if f == "age" and enc.startswith("gen") else
                                         next((e for e in lad if e.startswith("gen")), "suppress")
                                         if enc.startswith("gen") else
                                         ("gen5" if f == "age" else enc) if enc == "hmac" else enc)
    return cfg

BASELINES = {
    "B0 no encoding":         raw_cfg,
    "B1 tokenize all (HMAC)": uniform("hmac"),
    "B2 generalize all":      uniform("gen"),
    "B3 suppress all QIs":    {f: "suppress" for f in QI},
}

# %% STEP 9. LGCE: the leakage-guided greedy search ----------------------------
# WHAT: start every field at "raw". While a budget is broken, try moving each
#       field one rung up its ladder; keep the move that removes the most
#       re-ID risk per unit of utility lost. Stop when budgets hold.
# WHY : this is the paper's method. It spends utility only where the
#       MEASURED leakage, for THIS recipient, says it is needed.
def violation(m, rec):
    """How far a result is from the budget (0 = inside budget)."""
    v_reid = max(0.0, np.log(max(m["reid"], 1e-9) / rec["tau_reid"]))
    v_mia = max(0.0, (m["mia"] - rec["tau_mia"]) * 20)
    return v_reid + v_mia

def lgce(rec, max_steps=40, shortlist=10, verbose=True):
    cfg = dict(raw_cfg)
    cur = evaluate(cfg, rec)
    trace = [dict(step=0, **cur)]
    for step in range(1, max_steps + 1):
        if violation(cur, rec) == 0:
            break                                   # all budgets met: stop
        # 1) every field that can still move up one rung is a candidate
        cands = []
        for f in QI:
            lad = ladder(f)
            # KEY-AWARE LADDER: a token gives no protection against a
            # recipient who holds the key, so skip that rung for them.
            if rec["has_key"]:
                lad = [e for e in lad if e != "hmac" or cfg[f] == "hmac"]
            i = lad.index(cfg[f])
            if i < len(lad) - 1:
                cand = dict(cfg, **{f: lad[i + 1]})
                r = reid_risk(encode(members, cand), cand, rec)   # cheap: no model
                cands.append((cur["reid"] - r, f, cand, r))
        if not cands:
            break                                   # everything already suppressed
        # 2) re-ID still too high: keep the few moves that cut re-ID most.
        #    Only MIA too high: re-ID cannot guide us, so try every move.
        cands.sort(key=lambda c: -c[0])
        if cur["reid"] > rec["tau_reid"]:
            cands = cands[:shortlist]
        # 3) train a model only for the shortlist (this is the slow part)
        best = None
        for _, f, cand, r in cands:
            u, m, _ = model_eval(cand)   # same model as the final check
            new = dict(utility=u, mia=m, reid=r)
            gain = violation(cur, rec) - violation(new, rec)
            score = (gain + 1e-6) / max(cur["utility"] - u, 1e-3)  # risk cut per utility lost
            if best is None or score > best[0]:
                best = (score, f, cand, new)
        _, f, cfg, cur = best
        trace.append(dict(step=step, field=f, enc=cfg[f], **cur))
        if verbose:
            print(f"   step {step:2d}: {f:15s} -> {cfg[f]:8s} "
                  f"re-ID {cur['reid']:.4f}  MIA {cur['mia']:.3f}  utility {cur['utility']:.3f}")
    return cfg, trace

# %% STEP 10. Run everything for every recipient -------------------------------
rows, evidence = [], {}
for rname, rec in RECIPIENTS.items():
    print(f"\n=== {rname}  budget: re-ID <= {rec['tau_reid']}, MIA <= {rec['tau_mia']}")
    for bname, bcfg in BASELINES.items():
        r = evaluate(bcfg, rec)
        r.update(recipient=rname, policy=bname,
                 meets_budget=r["reid"] <= rec["tau_reid"] and r["mia"] <= rec["tau_mia"])
        rows.append(r)
        print(f"  {bname:24s} utility {r['utility']:.3f}  MIA {r['mia']:.3f}  "
              f"re-ID {r['reid']:.4f}  meets budget: {r['meets_budget']}")
    t0 = time.time()
    cfg, trace = lgce(rec)
    r = evaluate(cfg, rec)          # final check with the full-size model
    r.update(recipient=rname, policy="LGCE (ours)",
             meets_budget=r["reid"] <= rec["tau_reid"] and r["mia"] <= rec["tau_mia"])
    rows.append(r)
    print(f"  {'LGCE (ours)':24s} utility {r['utility']:.3f}  MIA {r['mia']:.3f}  "
          f"re-ID {r['reid']:.4f}  meets budget: {r['meets_budget']}  ({time.time()-t0:.0f}s)")
    # STEP 11 inside the loop: the evidence record for the DPIA annex
    evidence[rname] = dict(recipient_profile={k: v for k, v in rec.items()},
                           encodings=cfg, final=r, trace=trace,
                           dataset="UCI Adult", seed=SEED,
                           note="Budgets set before search; attacks: linkage re-ID, loss-free MIA")

# %% STEP 11. Save results and the evidence record ----------------------------
res = pd.DataFrame(rows)[["recipient", "policy", "utility", "mia", "mia_tpr1", "reid", "unique", "meets_budget"]]
res.to_csv(f"{OUT}/results.csv", index=False)
with open(f"{OUT}/lgce_evidence.json", "w") as fh:
    json.dump(evidence, fh, indent=2, default=str)
print("\nSTEP 11 ok. Saved results/results.csv and results/lgce_evidence.json")

print(res.round(4).to_string(index=False))

# %% STEP 12. Mini-experiment: why plain hashing of phone numbers fails -------
# WHAT: hash 2,000 synthetic phone numbers with plain SHA-256 (what many teams
#       do), then play attacker: hash EVERY possible number in the area codes
#       and look for matches. Repeat with HMAC (secret key) as the defence.
# WHY : a phone number has only ~10 million options per area code, so a
#       one-way hash is reversible by brute force. This is the abstract's
#       motivating example, measured on your own machine.
SKIP_PHONE = os.environ.get("SKIP_PHONE") == "1"   # used for extra seeds
AREA_CODES = ["201", "202", "203"] if not SKIP_PHONE else []                 # 3 area codes = 30 million numbers
phones = [] if SKIP_PHONE else [f"+1{rng.choice(AREA_CODES)}{rng.integers(0, 10**7):07d}" for _ in range(2000)]
sha_set = {hashlib.sha256(p.encode()).hexdigest() for p in phones}
hmac_set = {hmac.new(SECRET_KEY, p.encode(), hashlib.sha256).hexdigest() for p in phones}

t0 = time.time()
cracked_sha = cracked_hmac = 0
for ac in AREA_CODES:
    for n in range(10**7):
        h = hashlib.sha256(f"+1{ac}{n:07d}".encode()).hexdigest()
        if h in sha_set:
            cracked_sha += 1
        if h in hmac_set:                          # attacker has no key
            cracked_hmac += 1
secs = time.time() - t0
rate = len(AREA_CODES) * 10**7 / max(secs, 1e-9)
phone = dict(n_targets=len(set(phones)), space_tested=3 * 10**7, seconds=round(secs, 1),
             hashes_per_sec=round(rate), cracked_sha256=cracked_sha, cracked_hmac=cracked_hmac,
             hours_full_us_space_1core=round(8e9 / rate / 3600, 1) if rate else None)
if not SKIP_PHONE:
    json.dump(phone, open(f"{OUT}/phone_hash.json", "w"), indent=2)
print(f"STEP 12 ok. Plain SHA-256: {cracked_sha}/{len(set(phones))} cracked in {secs:.0f}s. "
      f"HMAC without key: {cracked_hmac} cracked.")

# %% STEP 13. Figures ----------------------------------------------------------
# Run:  python make_figures.py   (reads results/ and writes results/fig_*.png)
print("Done. Now run: python make_figures.py")
