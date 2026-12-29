"""Évaluation du plan utilisateur sur 5G-NIDD (hypothèses H1, H2, H3).

Usage : python run_nidd.py <variante>
  publie    : étiquettes telles que publiées (contradiction BS1/BS2 comprise)
  corrige   : copie de BS2 retirée de BS1 (amendement A3)
  sans_ttl  : corrigé, sans les variables liées à la position dans le réseau (TTL, sauts)
Écrit results/nidd_<variante>.json. Aucun réglage n'utilise BS2.
"""
from __future__ import annotations

import json
import sys

import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

import eval as E
import nidd
from autoenc import Detecteur
from paths import RESULTATS

GRAINES = range(5)


def modeles():
    return {
        "seuil": DecisionTreeClassifier(max_depth=1, class_weight="balanced", random_state=0),
        "rf": E.random_forest(n_estimators=120),
        "xgb": XGBClassifier(n_estimators=250, max_depth=6, learning_rate=0.1, subsample=0.8,
                             eval_metric="logloss", n_jobs=6, random_state=0, tree_method="hist"),
    }


def par_attaque(d, alerte):
    return {a: {"rappel": float(alerte[(d["attaque"] == a).to_numpy()].mean()), "n": int((d["attaque"] == a).sum())}
            for a in sorted(set(d["attaque"]) - {"Benign"})}


def mesurer(d, alerte):
    y = d["y"].to_numpy()
    return E.resume(y, alerte) | {"f1_ic": E.ic_blocs(y, alerte), "par_attaque": par_attaque(d, alerte)}


def principal(variante):
    bs1p, bs2 = nidd.charger("BS1", corrige=False), nidd.charger("BS2")
    res = {"variante": variante, "totaux_publies": nidd.verifier_totaux(bs1p, bs2),
           "copies_bs2_dans_bs1": int(bs1p["copie_bs2"].sum()),
           "attaques_etiquetees_benin": int(bs1p["copie_bs2"].sum()
                                            - ((bs2["fichier"] == "UDPFlood2") & (bs2["y"] == 0)).sum())}
    bs1 = bs1p if variante == "publie" else nidd.charger("BS1")
    cols = nidd.colonnes_X(bs1)
    if variante == "sans_ttl":
        cols = [c for c in cols if c not in nidd.TOPOLOGIE]
    u = bs1[~bs1.duplicated(subset=cols + ["y"])].reset_index(drop=True)
    res |= {"n_variables": len(cols), "variables": cols, "bs1_flux": len(bs1), "bs1_uniques": len(u), "bs2_flux": len(bs2)}

    # H1 : même station
    tr, te = train_test_split(u, test_size=0.3, stratify=u["y"], random_state=0)
    M = nidd.Matrice(tr, cols)
    Xtr, Xte = M(tr), M(te)
    res["H1"] = {}
    for nom, m in modeles().items():
        m.fit(Xtr, tr["y"])
        res["H1"][nom] = mesurer(te, m.predict(Xte))
        if nom == "seuil":
            res["variable_seuil"] = cols[int(m.tree_.feature[0])]

    # H2 : autre station
    M = nidd.Matrice(u, cols)
    Xu, X2 = M(u), M(bs2)
    res["H2"] = {}
    for nom, m in modeles().items():
        m.fit(Xu, u["y"])
        res["H2"][nom] = mesurer(bs2, m.predict(X2)) | {"latence_us": 1000 * E.latence_par_lot(m.predict, X2[:50000])}
    print(variante, "H1", {k: round(v["f1_macro"], 3) for k, v in res["H1"].items()},
          "H2", {k: (round(v["f1_macro"], 3), round(v["fpr"], 3)) for k, v in res["H2"].items()}, flush=True)

    # H3 : attaque inconnue. L'autoencodeur ne voit que du trafic bénin de BS1.
    b = u[u["y"] == 0]
    runs = []
    for g in GRAINES:
        m = b.sample(frac=1, random_state=g)
        i, j = int(.6 * len(m)), int(.8 * len(m))
        tr, va, tb = m.iloc[:i], m.iloc[i:j], m.iloc[j:]
        M = nidd.Matrice(tr, cols)
        det = Detecteur(epoques=30, graine=g).fit(M(tr))
        s = float(np.percentile(det.score(M(va)), 95))
        att1, ben2 = u[u["y"] == 1], bs2[bs2["y"] == 0]
        ben2u = ben2[~ben2.duplicated(subset=cols)]  # même traitement que BS1
        runs.append({"fpr_bs1": float((det.score(M(tb)) > s).mean()), "fpr_bs2": float((det.score(M(ben2)) > s).mean()),
                     "fpr_bs1_tous": float((det.score(M(bs1[bs1["y"] == 0])) > s).mean()),
                     "fpr_bs2_uniques": float((det.score(M(ben2u)) > s).mean()),
                     "bs1": {k: v["rappel"] for k, v in par_attaque(att1, det.score(M(att1)) > s).items()},
                     "bs2": {k: v["rappel"] for k, v in par_attaque(bs2, det.score(X2) > s).items()}})
    moy = lambda f: float(np.mean([f(r) for r in runs]))
    res["H3"] = {"graines": len(runs), "fpr_bs1": moy(lambda r: r["fpr_bs1"]), "fpr_bs2": moy(lambda r: r["fpr_bs2"]),
                 "fpr_bs1_tous": moy(lambda r: r["fpr_bs1_tous"]),
                 "fpr_bs2_uniques": moy(lambda r: r["fpr_bs2_uniques"])}
    for st in ("bs1", "bs2"):
        res["H3"][st] = {a: {"moy": moy(lambda r: r[st][a]), "min": min(r[st][a] for r in runs),
                             "max": max(r[st][a] for r in runs)} for a in runs[0][st]}
        res["H3"][f"detectees_{st}"] = sum(v["moy"] >= 0.5 for v in res["H3"][st].values())
    (RESULTATS / f"nidd_{variante}.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    print(variante, "H3", {k: v for k, v in res["H3"].items() if not isinstance(v, dict)},
          {k: round(v["moy"], 2) for k, v in res["H3"]["bs1"].items()}, flush=True)


if __name__ == "__main__":
    principal(sys.argv[1] if len(sys.argv) > 1 else "corrige")
