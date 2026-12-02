"""Measurements: linkage re-identification risk, membership inference, utility."""
from __future__ import annotations

import numpy as np
import pandas as pd

from . import transforms as T


def usable_columns(config: dict, rec) -> list:
    """Fields the recipient can link on: known to them, not removed,
    and (for tokens) only if they hold the key."""
    cols = []
    for f in rec.knows:
        k = T.kind(config[f])
        if k == T.REMOVED or (k == T.KEYED and not rec.has_key):
            continue
        cols.append(f)
    return cols


def group_sizes(enc: pd.DataFrame, cols: list) -> pd.Series:
    """Size of each record's crowd: records sharing all its linkable values."""
    if not cols:
        return pd.Series(len(enc), index=enc.index)
    return enc.groupby(cols, sort=False, dropna=False)[cols[0]].transform("size")


def linkage_risk(enc: pd.DataFrame, config: dict, rec, max_risk: float) -> dict:
    """Prosecutor model: an attacker who knows a target is in the release and knows
    `rec.knows` picks one of the matching records at random. Risk = 1/|crowd|."""
    sizes = group_sizes(enc, usable_columns(config, rec))
    risk = 1.0 / sizes
    over = risk > max_risk + 1e-12
    return dict(avg_risk=float(risk.mean()), max_risk=float(risk.max()),
                unique_share=float((sizes == 1).mean()), over_share=float(over.mean()),
                _over_mask=over)


def model_scores(train: pd.DataFrame, test: pd.DataFrame, target: str, seed: int, n_trees: int = 60,
                 min_samples_leaf: int = 20) -> dict:
    """Train a random forest on the release as a recipient would.
    utility = AUC on held-out people; MIA = confidence attack (Yeom et al.):
    can the model's confidence on the true label tell members from non-members?"""
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import roc_auc_score, roc_curve

    ytr = train[target].astype(str)
    yte = test[target].astype(str)
    pos = sorted(ytr.unique())[-1]
    ytr, yte = (ytr == pos).astype(int), (yte == pos).astype(int)
    Xtr, Xte = train.drop(columns=[target]).copy(), test.drop(columns=[target]).copy()
    for c in Xtr.columns:
        if not pd.api.types.is_numeric_dtype(Xtr[c]):
            cats = pd.Index(pd.unique(Xtr[c].astype(str)))
            Xtr[c] = cats.get_indexer(Xtr[c].astype(str))
            Xte[c] = cats.get_indexer(Xte[c].astype(str))
        else:
            Xtr[c] = pd.to_numeric(Xtr[c], errors="coerce").fillna(-1)
            Xte[c] = pd.to_numeric(Xte[c], errors="coerce").fillna(-1)
    clf = RandomForestClassifier(n_estimators=n_trees, min_samples_leaf=min_samples_leaf,
                                 n_jobs=-1, random_state=seed).fit(Xtr, ytr)
    p_te = clf.predict_proba(Xte)[:, 1]
    p_tr = clf.predict_proba(Xtr)[:, 1]
    rng = np.random.default_rng(seed)
    n = min(len(Xtr), len(Xte), 3000)
    im, inn = rng.choice(len(Xtr), n, replace=False), rng.choice(len(Xte), n, replace=False)
    cm = np.where(ytr.values[im] == 1, p_tr[im], 1 - p_tr[im])
    cn = np.where(yte.values[inn] == 1, p_te[inn], 1 - p_te[inn])
    lab, sc = np.r_[np.ones(n), np.zeros(n)], np.r_[cm, cn]
    fpr, tpr, _ = roc_curve(lab, sc)
    return dict(utility_auc=float(roc_auc_score(yte, p_te)), mia_auc=float(roc_auc_score(lab, sc)),
                mia_tpr_at_1pct_fpr=float(np.interp(0.01, fpr, tpr)))
