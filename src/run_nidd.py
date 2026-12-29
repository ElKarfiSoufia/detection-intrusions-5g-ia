"""Évaluation du plan utilisateur sur 5G-NIDD (H1, H2, H3), selon les amendements A7, A8 et A17.

Usage : python run_nidd.py <variante>
  publie           étiquettes telles que publiées
  corrige          copie de BS2 retirée de BS1 : variante PRINCIPALE (27 variables)
  avec_ttl         corrigé, en ajoutant le TTL et le nombre de sauts
  avec_horodatage  corrigé, en ajoutant l'horodatage caché « IdleTime »
  ameliore         exploratoire (A13) : protocole ajouté, chaque profil pesé par sa fréquence
Écrit results/nidd_<variante>.json.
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
GARDER = {"avec_ttl": nidd.TOPOLOGIE, "avec_horodatage": nidd.HORODATAGE}


def modeles(graine=0):
    return {
        "seuil": DecisionTreeClassifier(max_depth=1, class_weight="balanced", random_state=0),
        "arbre": DecisionTreeClassifier(max_depth=3, class_weight="balanced", random_state=0),
        "rf": E.random_forest(n_estimators=120, graine=graine),
        "xgb": XGBClassifier(n_estimators=250, max_depth=6, learning_rate=0.1, subsample=0.8,
                             eval_metric="logloss", n_jobs=6, random_state=graine, tree_method="hist"),
    }


def uniques(d, cols):
    return d[~d.duplicated(subset=cols + ["y"])].reset_index(drop=True)


def par_attaque(d, alerte):
    return {a: {"rappel": float(alerte[(d["attaque"] == a).to_numpy()].mean()), "n": int((d["attaque"] == a).sum())}
            for a in sorted(set(d["attaque"]) - {"Benign"})}


def mesurer(d, alerte):
    return E.resume(d["y"], alerte) | {"f1_ic": E.ic_blocs(d["y"], alerte), "par_attaque": par_attaque(d, alerte)}


def resumer_graines(L):
    """Moyenne des graines, étendue, et enveloppe des intervalles de confiance de chaque graine."""
    moy = lambda f: float(np.mean([f(r) for r in L]))
    f1 = [r["f1_macro"] for r in L]
    return {"f1_macro": float(np.mean(f1)), "f1_min": min(f1), "f1_max": max(f1), "graines": len(L), "fpr": moy(lambda r: r["fpr"]),
            "fpr_max": max(r["fpr"] for r in L), "rappel": moy(lambda r: r["rappel"]),
            "f1_ic": [min(r["f1_ic"][0] for r in L), max(r["f1_ic"][1] for r in L)],
            "par_attaque": {a: {"rappel": moy(lambda r: r["par_attaque"][a]["rappel"]), "min": min(r["par_attaque"][a]["rappel"] for r in L),
                                "n": v["n"]} for a, v in L[0]["par_attaque"].items()},
            "neufs": {k: moy(lambda r: r["neufs"][k]) for k in ("f1_macro", "fpr")} | {"n": L[0]["neufs"]["n"], "f1_min": min(r["neufs"]["f1_macro"] for r in L)},
            "latence_us": L[0]["latence_us"]}


def transfert(train, test, cols, frequences=False, graines=1):
    """Entraîne sur une station, teste sur l'autre ; score aussi les seuls flux au profil jamais vu."""
    y = test["y"].to_numpy()
    if frequences:
        u = train.groupby(cols + ["y"], dropna=False, sort=False).size().rename("poids").reset_index()
    else:
        u = uniques(train, cols).assign(poids=1)
    M = nidd.Matrice(u, cols)
    X, neuf = M(test), ~nidd.deja_vus(train, test, cols)
    out = {"n_neufs": int(neuf.sum())}
    Xu, essais = M(u), {}
    for g in range(graines):
        for nom, m in modeles(g).items():
            if g and nom in ("seuil", "arbre"):  # sans hasard : une seule fois suffit
                continue
            if frequences and nom == "rf":
                m.set_params(class_weight=None)
            p = m.fit(Xu, u["y"], sample_weight=u["poids"] if frequences else None).predict(X)
            essais.setdefault(nom, []).append(mesurer(test, p) | {"neufs": E.resume(y[neuf], p[neuf]),
                "latence_us": 1000 * E.latence_par_lot(m.predict, X[:50000]) if g == 0 else None})
            if nom == "seuil":
                out["variable_seuil"] = cols[int(m.tree_.feature[0])]
    return out | {nom: resumer_graines(L) for nom, L in essais.items()}


def autoencodeur(bs1, bs2, cols):
    """H3 : l'autoencodeur ne voit que du trafic bénin de BS1 ; seuil au 95e centile d'une validation bénigne."""
    u = uniques(bs1, cols)
    b, att = u[u["y"] == 0], u[u["y"] == 1]
    ben1, ben2 = bs1[bs1["y"] == 0], bs2[bs2["y"] == 0]
    runs = []
    for g in GRAINES:
        m = b.sample(frac=1, random_state=g)
        i, j = int(.6 * len(m)), int(.8 * len(m))
        tr, va, tb = m.iloc[:i], m.iloc[i:j], m.iloc[j:]
        M = nidd.Matrice(tr, cols)
        det = Detecteur(epoques=30, graine=g).fit(M(tr))
        s = float(np.percentile(det.score(M(va)), 95))
        al = lambda d: det.score(M(d)) > s
        runs.append({"fpr_bs1": al(tb).mean(), "fpr_bs2": al(uniques(ben2, cols)).mean(),
                     "fpr_bs1_tous": al(ben1).mean(), "fpr_bs2_tous": al(ben2).mean(),
                     "bs1": {k: v["rappel"] for k, v in par_attaque(att, al(att)).items()},
                     "bs2": {k: v["rappel"] for k, v in par_attaque(bs2, al(bs2)).items()}})
    res = {k: {"moy": float(np.mean([r[k] for r in runs])), "min": float(min(r[k] for r in runs)), "max": float(max(r[k] for r in runs))}
           for k in ("fpr_bs1", "fpr_bs2", "fpr_bs1_tous", "fpr_bs2_tous")}
    for st in ("bs1", "bs2"):
        res[st] = {a: {"moy": float(np.mean([r[st][a] for r in runs])), "min": float(min(r[st][a] for r in runs)),
                       "max": float(max(r[st][a] for r in runs))} for a in runs[0][st]}
        res[f"detectees_{st}"] = sum(v["moy"] >= .5 for v in res[st].values())
        res[f"detectees_{st}_par_essai"] = [sum(x >= .5 for x in r[st].values()) for r in runs]
    return res


def connexions_ambigues(bs1, cols):
    """Un balayage TCP Connect ressemble-t-il à une tentative de connexion normale ? Étiquettes des mêmes profils."""
    c = [x for x in cols]
    k = bs1[bs1["attaque"] == "TCPConnectScan"][c].fillna(-1).drop_duplicates().assign(z=1)
    m = bs1[c + ["attaque"]].fillna(-1).merge(k, on=c, how="inner")
    return {str(a): int(n) for a, n in m["attaque"].value_counts().items()}


def principal(variante):
    bs1p, bs2 = nidd.charger("BS1", corrige=False), nidd.charger("BS2")
    bs1 = bs1p if variante == "publie" else nidd.charger("BS1")
    if variante == "ameliore":
        a, b = nidd.ajouter_protocole(bs1), nidd.ajouter_protocole(bs2)
        cols = nidd.colonnes_X(bs1) + ["p_tcp", "p_udp", "p_icmp"]
        res = {"variante": variante, "n_variables": len(cols), "H2": transfert(a, b, cols, True, len(GRAINES)),
               "H2_inverse": transfert(b, a, cols, True, len(GRAINES))}
        for k in ("H2", "H2_inverse"):
            print(variante, k, {m: [round(res[k][m][x], 3) for x in ("f1_macro", "f1_min", "f1_max")] for m in ("arbre", "rf", "xgb")}, flush=True)
        (RESULTATS / f"nidd_{variante}.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
        return
    cols = nidd.colonnes_X(bs1, GARDER.get(variante, ()))
    u = uniques(bs1, cols)
    res = {"variante": variante, "totaux_publies": nidd.verifier_totaux(bs1p, bs2), "n_variables": len(cols), "variables": cols,
           "copies_bs2_dans_bs1": int(bs1p["copie_bs2"].sum()),
           "attaques_etiquetees_benin": int(bs1p["copie_bs2"].sum() - ((bs2["fichier"] == "UDPFlood2") & (bs2["y"] == 0)).sum()),
           "bs1_flux": len(bs1), "bs1_uniques": len(u), "bs2_flux": len(bs2)}

    tr, te = train_test_split(u, test_size=0.3, stratify=u["y"], random_state=0)
    M = nidd.Matrice(tr, cols)
    res["H1"] = {n: mesurer(te, m.fit(M(tr), tr["y"]).predict(M(te))) for n, m in modeles().items()}
    graines = len(GRAINES) if variante in ("corrige", "publie") else 1
    res["H2"] = transfert(bs1, bs2, cols, graines=graines)
    f = lambda d: {k: (round(d[k]["f1_macro"], 3), round(d[k].get("f1_min", 0), 3), round(d[k]["fpr"], 4)) for k in ("seuil", "arbre", "rf", "xgb")}
    print(variante, len(cols), "variables | H1", f(res["H1"]), "| BS1->BS2", f(res["H2"]), flush=True)
    if variante == "corrige":
        res["H2_inverse"] = transfert(bs2, bs1, cols, graines=graines)
        res["connexions_ambigues"] = connexions_ambigues(bs1, cols)
        print("BS2->BS1", f(res["H2_inverse"]), "| profils TCP Connect :", res["connexions_ambigues"], flush=True)
    if variante in ("corrige", "publie"):
        res["H3"] = autoencodeur(bs1, bs2, cols)
        print(variante, "H3", {k: (round(v["moy"], 3) if "moy" in v else "") for k, v in res["H3"].items() if k.startswith("fpr")},
              res["H3"]["detectees_bs1_par_essai"], res["H3"]["detectees_bs2_par_essai"], {k: round(v["moy"], 2) for k, v in res["H3"]["bs1"].items()}, flush=True)
    (RESULTATS / f"nidd_{variante}.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    principal(sys.argv[1] if len(sys.argv) > 1 else "corrige")
