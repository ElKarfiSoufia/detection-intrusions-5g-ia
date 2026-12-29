"""Évaluation du plan de contrôle (PFCP / N4), selon le protocole figé.

Détecteur d'anomalies appris sur le trafic NORMAL du testbed (peu de fenêtres : un
détecteur PCA robuste convient mieux qu'un autoencodeur). On mesure :
  - H4 : rappel sur les attaques du testbed, FPR sur la reconnexion massive (négatif difficile)
  - H5 : rappel du MÊME modèle sur les 4 attaques PFCP publiques (transfert)
Produit results/pfcp.json.
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.preprocessing import RobustScaler

import pfcp_features as pf
from paths import PROC, RESULTATS

TESTBED = PROC.parent / "testbed"  # data/testbed


def fenetres_pcap(nom):
    f = TESTBED / f"{nom}.pcap"
    d = pf.depuis_capture(str(f)) if f.exists() else pd.DataFrame()
    return d


class DetecteurPCA:
    """Normalise (robuste), projette sur les axes du trafic normal, score par résidu."""

    def fit(self, Xn, var=0.95):
        self.sc = RobustScaler().fit(Xn)
        Z = self.sc.transform(Xn)
        self.pca = PCA(n_components=var, svd_solver="full").fit(Z)
        return self

    def score(self, X):
        Z = self.sc.transform(X)
        return ((Z - self.pca.inverse_transform(self.pca.transform(Z))) ** 2).mean(1)


def principal():
    V = pf.VARIABLES
    benin = fenetres_pcap("benin")
    reconnexion = fenetres_pcap("reconnexion")
    if benin.empty:
        raise SystemExit("capture benin absente : relancer le testbed")

    Xb = benin[V].to_numpy("float32")
    rng = np.random.default_rng(0)
    idx = rng.permutation(len(Xb))
    nval = max(10, len(Xb) // 4)
    det = DetecteurPCA().fit(Xb[idx[nval:]])
    s_val = det.score(Xb[idx[:nval]])
    seuil = float(np.percentile(s_val, 95))

    res = {"n_benin": int(len(benin)), "seuil": seuil,
           "fpr_benin_val": float((s_val > seuil).mean())}

    # H4 : négatif difficile (reconnexion) + attaques du testbed
    if not reconnexion.empty:
        sr = det.score(reconnexion[V].to_numpy("float32"))
        res["fpr_reconnexion"] = float((sr > seuil).mean())
    tb = {}
    for a in ("attaque_estab", "attaque_del", "attaque_mod"):
        d = fenetres_pcap(a)
        if d.empty:
            continue
        # fenêtres pendant l'inondation : on garde celles au débit élevé (> 3x médiane bénigne)
        sa = det.score(d[V].to_numpy("float32"))
        tb[a] = {"rappel": float((sa > seuil).mean()), "n": int(len(d)),
                 "msg_s_med": float(d.msg_s.median())}
    res["H4_testbed"] = tb

    # H5 : même détecteur sur les attaques publiques
    pub = pd.read_parquet(PROC / "pfcp_public_fenetres.parquet")
    h5 = {}
    for a in sorted(pub["attaque"].unique()):
        d = pub[pub["attaque"] == a]
        sa = det.score(d[V].to_numpy("float32"))
        h5[a] = {"rappel": float((sa > seuil).mean()), "n": int(len(d))}
    res["H5_public"] = h5

    (RESULTATS / "pfcp.json").write_text(json.dumps(res, indent=2, ensure_ascii=False))
    return res


if __name__ == "__main__":
    r = principal()
    print("FPR reconnexion:", round(r.get("fpr_reconnexion", float("nan")), 3))
    print("testbed:", {k: round(v["rappel"], 2) for k, v in r["H4_testbed"].items()})
    print("public :", {k: round(v["rappel"], 2) for k, v in r["H5_public"].items()})
