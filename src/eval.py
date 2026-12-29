"""Métriques, intervalles de confiance bootstrap et modèles comparés.

Partagé par les notebooks du plan utilisateur et du plan de contrôle.
"""
from __future__ import annotations

import time

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, precision_score, recall_score


def fpr(y, p):
    """Taux de fausses alertes : part des négatifs classés positifs."""
    neg = y == 0
    return float((p[neg] == 1).mean()) if neg.any() else float("nan")


def resume(y, p):
    y, p = np.asarray(y), np.asarray(p)
    return {
        "f1_macro": float(f1_score(y, p, average="macro", zero_division=0)),
        "rappel": float(recall_score(y, p, zero_division=0)),
        "precision": float(precision_score(y, p, zero_division=0)),
        "fpr": fpr(y, p),
        "n": int(len(y)), "positifs": int((y == 1).sum()),
    }


def ic_bootstrap(y, p, stat, n=1000, blocs=None, graine=0):
    """IC 95 % par bootstrap ; si blocs est donné, rééchantillonne des blocs (flux liés)."""
    rng = np.random.default_rng(graine)
    y, p = np.asarray(y), np.asarray(p)
    vals = []
    if blocs is None:
        idx = np.arange(len(y))
        for _ in range(n):
            e = rng.choice(idx, len(idx), replace=True)
            vals.append(stat(y[e], p[e]))
    else:
        blocs = np.asarray(blocs)
        uniq = np.unique(blocs)
        groupes = {b: np.where(blocs == b)[0] for b in uniq}
        for _ in range(n):
            e = np.concatenate([groupes[b] for b in rng.choice(uniq, len(uniq), replace=True)])
            vals.append(stat(y[e], p[e]))
    v = np.array([x for x in vals if np.isfinite(x)])
    return float(np.nanmean(v)), float(np.nanpercentile(v, 2.5)), float(np.nanpercentile(v, 97.5))


def ic_blocs(y, p, taille=1000, n=2000, graine=0):
    """IC 95 % du F1 macro en rééchantillonnant des blocs de flux consécutifs (flux d'une même rafale liés)."""
    y, p = np.asarray(y).astype(int), np.asarray(p).astype(int)
    b = np.arange(len(y)) // taille
    c = np.stack([np.bincount(b, (y == i) & (p == j)) for i, j in ((1, 1), (0, 1), (1, 0), (0, 0))])
    t = np.random.default_rng(graine).multinomial(c.shape[1], np.full(c.shape[1], 1 / c.shape[1]), size=n)
    vp, fp, fn, vn = (t @ c.T).T
    f1 = (2 * vp / np.maximum(2 * vp + fp + fn, 1) + 2 * vn / np.maximum(2 * vn + fp + fn, 1)) / 2
    return [float(np.percentile(f1, 2.5)), float(np.percentile(f1, 97.5))]


def seuil_sur_validation(score_val, y_val, fpr_cible=0.05):
    """Plus bas seuil dont le FPR sur la validation bénigne ne dépasse pas la cible."""
    s = np.sort(score_val[y_val == 0])
    if len(s) == 0:
        return float(np.median(score_val))
    return float(s[min(len(s) - 1, int(np.ceil((1 - fpr_cible) * len(s))) - 1)])


def latence_par_lot(fn, X, repet=5):
    """Temps de décision moyen par échantillon (ms)."""
    fn(X[:64])  # échauffement
    t = []
    for _ in range(repet):
        d = time.perf_counter()
        fn(X)
        t.append((time.perf_counter() - d) / len(X) * 1e3)
    return float(np.median(t))


def random_forest(n_estimators=200, **kw):
    return RandomForestClassifier(n_estimators=n_estimators, n_jobs=6, random_state=0,
                                  class_weight="balanced_subsample", **kw)
