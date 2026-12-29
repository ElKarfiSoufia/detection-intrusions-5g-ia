"""Évaluation du plan de contrôle (PFCP / N4) : hypothèses H4 et H5, plus une règle simple.

Détecteur PCA appris sur le trafic normal du testbed. Règle exploratoire (amendement A4) :
alerte si au moins 3 requêtes de session de la seconde n'ont reçu aucune réponse favorable.
Produit results/pfcp.json.
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.preprocessing import RobustScaler

import pfcp
import pfcp_features as pf
from paths import PROC, RESULTATS

TESTBED = PROC.parent / "testbed"
V = pf.VARIABLES
ATTAQUES = ("attaque_estab", "attaque_del", "attaque_mod")
FAUX_SMF = "127.0.0.44"
MIN_ECHECS = 3


class DetecteurPCA:
    """Normalise (robuste), projette sur les axes du trafic normal, score par résidu."""

    def fit(self, Xn, var=0.95):
        self.sc = RobustScaler().fit(Xn)
        self.pca = PCA(n_components=var, svd_solver="full").fit(self.sc.transform(Xn))
        return self

    def score(self, X):
        Z = self.sc.transform(X)
        return ((Z - self.pca.inverse_transform(self.pca.transform(Z))) ** 2).mean(1)


def messages(nom):
    return pfcp.table_messages(str(TESTBED / f"{nom}.pcap"))


def ajouter_echecs(f, m):
    """Ajoute à chaque fenêtre le nombre de requêtes de session sans réponse favorable (cause 1)."""
    q = m[m["type"].isin([50, 52, 54])]
    r = m[m["type"].isin([51, 53, 55]) & (m["cause"] == 1)]
    acceptees = set(zip(r["src"], r["dst"], r["type"], r["seq"]))
    ko = np.array([(b, a, t + 1, s) not in acceptees for a, b, t, s in zip(q["src"], q["dst"], q["type"], q["seq"])], bool)
    w = ((q["ts"] - m["ts"].min()) // pf.FENETRE).astype(int)
    return f.assign(req_ko=f["w"].map(w[ko].value_counts()).fillna(0).astype(int),
                    attaque=f["w"].isin(set(((m.ts[m.src == FAUX_SMF] - m.ts.min()) // pf.FENETRE).astype(int))))


def fenetres(nom):
    m = messages(nom)
    return ajouter_echecs(pf.fenetres(m), m)


def attaque_diluee(fond, inond, debit, graine=0):
    """Rejoue hors ligne une fraction de l'inondation capturée sur le trafic normal (simulation)."""
    a = inond[inond["src"] == FAUX_SMF]
    duree = a["ts"].max() - a["ts"].min()
    a = a.sample(n=int(debit * duree), random_state=graine)
    a = a.assign(ts=a["ts"] - a["ts"].min() + fond["ts"].min() + 5)
    m = pd.concat([fond[fond["ts"] < a["ts"].max()], a]).sort_values("ts").reset_index(drop=True)
    f = ajouter_echecs(pf.fenetres(m), m)
    return f[f["attaque"]]


def principal():
    benin, reco = fenetres("benin"), fenetres("reconnexion")
    X = benin[V].to_numpy("float32")
    i = np.random.default_rng(0).permutation(len(X))
    nv = max(10, len(X) // 4)
    det = DetecteurPCA().fit(X[i[nv:]])
    seuil = float(np.percentile(det.score(X[i[:nv]]), 95))
    pca = lambda f: det.score(f[V].to_numpy("float32")) > seuil
    regle = lambda f: (f["req_ko"] >= MIN_ECHECS).to_numpy()
    taux = lambda f: {"n": len(f), "pca": float(pca(f).mean()), "regle": float(regle(f).mean())}

    res = {"n_benin": len(benin), "seuil": seuil, "fausses_alertes": {"reconnexion": taux(reco)}, "testbed": {}, "public": {}}
    res["fausses_alertes"]["benin"] = {"n": len(benin), "regle": float(regle(benin).mean())}
    for a in ATTAQUES:
        f = fenetres(a)
        res["testbed"][a] = taux(f[f["attaque"]])

    # Captures publiques : la part d'échecs y est déjà lue par fenêtre (« echecs » = réponses de refus).
    p = pd.read_parquet(PROC / "pfcp_public_fenetres.parquet")
    p["req_ko"] = p["echecs"]
    avec = (p["req_estab"] + p["req_mod"] + p["req_del"]) > 0
    for a, g in p[avec].groupby("attaque"):
        res["public"][a] = taux(g)
    res["fausses_alertes"]["public_sans_attaque"] = taux(p[~avec])

    fond, inond = messages("benin"), messages("attaque_estab")
    res["dilution"] = {}
    for d in (1, 2, 5, 10, 20, 50, 200):
        L = [taux(attaque_diluee(fond, inond, d, g)) for g in range(5)]
        res["dilution"][d] = {k: float(np.mean([x[k] for x in L])) for k in ("pca", "regle")}

    # Suite temporelle pour la figure 5
    e = fenetres("attaque_estab")
    res["serie"] = {"t": (e["t"] - e["t"].min()).tolist(), "msg_s": e["msg_s"].tolist(),
                    "score": det.score(e[V].to_numpy("float32")).tolist(), "attaque": e["attaque"].tolist()}
    (RESULTATS / "pfcp.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    return res


if __name__ == "__main__":
    r = principal()
    for k in ("fausses_alertes", "testbed", "public", "dilution"):
        print(k, {a: {c: round(x, 3) for c, x in v.items()} for a, v in r[k].items()})
