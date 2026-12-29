"""Évaluation du plan utilisateur sur 5G-NIDD, selon le protocole figé.

Produit results/nidd.json :
  - H1 : supervisé vs seuil, même station (BS1, découpage stratifié après dédoublonnage)
  - H2 : transfert BS1 -> BS2 (réglage sur BS1 seule)
  - H3 : attaque inconnue (leave-one-attack-out) avec autoencodeur
Les hyperparamètres ne sont réglés que sur BS1 ; BS2 n'est lu qu'à la toute fin.
"""
from __future__ import annotations

import json
import sys

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

import eval as E
import nidd
from autoenc import Detecteur
from paths import RESULTATS


def log(*a):
    print(*a, flush=True)


def _xgb():
    return XGBClassifier(n_estimators=250, max_depth=6, learning_rate=0.1, subsample=0.8,
                         eval_metric="logloss", n_jobs=-1, random_state=0, tree_method="hist")


def dedoublonne(d, cols):
    """Retire les flux strictement identiques (mêmes variables ET même étiquette)."""
    av = len(d)
    d = d.loc[~d.duplicated(subset=cols + ["y"])].reset_index(drop=True)
    return d, av - len(d)


def seuil_simple(Xtr, ytr, Xte, cols):
    """Référence : seuil sur la variable la plus corrélée à l'étiquette, calé sur l'entraînement."""
    c = [abs(np.corrcoef(Xtr[:, k], ytr)[0, 1]) if Xtr[:, k].std() > 0 else 0 for k in range(Xtr.shape[1])]
    j = int(np.argmax(c))
    s = Xtr[:, j]
    grille = np.quantile(s, np.linspace(0.05, 0.95, 19))
    f1s = [E.resume(ytr, (s > t).astype(int))["f1_macro"] for t in grille]
    t = grille[int(np.argmax(f1s))]
    return (Xte[:, j] > t).astype(int), cols[j]


def principal():
    res = {}
    bs1 = nidd.charger("BS1")
    cols = nidd.colonnes_X(bs1)
    res["variables"], res["n_variables"] = cols, len(cols)
    bs1, nd = dedoublonne(bs1, cols)
    log(f"BS1 {len(bs1)} flux après retrait de {nd} doublons exacts | {len(cols)} variables")

    # --- Découpage stratifié (chaque flux Argus est un enregistrement complet) ---
    tr, te = train_test_split(bs1, test_size=0.3, stratify=bs1["y"], random_state=0)
    Xtr, ytr = nidd.matrice(tr, cols), tr["y"].to_numpy()
    Xte, yte = nidd.matrice(te, cols), te["y"].to_numpy()

    # ---------------- H1 : même station ----------------
    h1 = {}
    pred, var = seuil_simple(Xtr, ytr, Xte, cols)
    h1["seuil"] = E.resume(yte, pred) | {"variable": var}
    for nom, p in [("rf", E.random_forest(n_estimators=120)), ("xgb", _xgb())]:
        p.fit(Xtr, ytr)
        pred = p.predict(Xte)
        _, lo, hi = E.ic_bootstrap(yte, pred, lambda y, q: E.resume(y, q)["f1_macro"], n=300)
        lat = E.latence_par_lot(p.predict, Xte[:50000])
        h1[nom] = E.resume(yte, pred) | {"f1_ic": [lo, hi], "latence_ms": lat}
        if nom == "xgb":
            res["_xgb_h1"] = p
    res["H1_meme_station"] = h1
    log("H1:", {k: round(v["f1_macro"], 3) for k, v in h1.items()})

    # ---------------- H2 : transfert BS1 -> BS2 ----------------
    Xall, yall = nidd.matrice(bs1, cols), bs1["y"].to_numpy()
    bs2 = nidd.charger("BS2")
    Xb2, yb2 = nidd.matrice(bs2, cols), bs2["y"].to_numpy()
    h2 = {}
    for nom, p in [("rf", E.random_forest(n_estimators=120)), ("xgb", _xgb())]:
        p.fit(Xall, yall)
        pred = p.predict(Xb2)
        _, lo, hi = E.ic_bootstrap(yb2, pred, lambda y, q: E.resume(y, q)["f1_macro"], n=300)
        paratt = {a: float((pred[(bs2["attaque"] == a).to_numpy()] == 1).mean())
                  for a in sorted(x for x in bs2["attaque"].unique() if x != "Benign")}
        h2[nom] = E.resume(yb2, pred) | {"f1_ic": [lo, hi], "rappel_par_attaque": paratt}
    res["H2_transfert"] = h2
    log("H2:", {k: round(v["f1_macro"], 3) for k, v in h2.items()})

    # ---------------- H3 : attaque inconnue (autoencodeur) ----------------
    benin = bs1[bs1.y == 0]
    Xb = nidd.matrice(benin, cols)
    rng = np.random.default_rng(0)
    idx = rng.permutation(len(Xb))
    n_val = len(Xb) // 5
    det = Detecteur(epoques=30).fit(Xb[idx[n_val:]])
    s_val = det.score(Xb[idx[:n_val]])
    seuil = float(np.percentile(s_val, 95))
    fpr_val = float((s_val > seuil).mean())
    h3 = {}
    for fam in sorted(a for a in bs1["attaque"].unique() if a != "Benign"):
        m = bs1[bs1.attaque == fam]
        h3[fam] = {"rappel": float((det.score(nidd.matrice(m, cols)) > seuil).mean()), "n": int(len(m))}
    res["H3_inconnue"] = {"fpr_benin": fpr_val, "seuil": seuil, "par_attaque": h3,
                          "detectees_rappel_0.5": int(sum(v["rappel"] >= 0.5 for v in h3.values()))}
    log("H3: FPR", round(fpr_val, 3), "détectées", res["H3_inconnue"]["detectees_rappel_0.5"], "/8")

    res.pop("_xgb_h1", None)
    (RESULTATS / "nidd.json").write_text(json.dumps(res, indent=2, ensure_ascii=False))
    return res


if __name__ == "__main__":
    r = principal()
    log("OK ->", RESULTATS / "nidd.json")
