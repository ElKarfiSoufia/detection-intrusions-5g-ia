"""Évaluation du plan de contrôle : H4, H5, H6, H8 (N4) et H7 (N2, N3), selon les amendements A9 à A16.

Sessions légitimes séparées : normal_app (apprentissage), normal_reg (seuil), normal_test et affluence (premier
test), puis normal_test2, affluence2 et echecs2 (confirmation, enregistrées après le gel de A15).
Produit results/controle.json.
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler, StandardScaler
from sklearn.svm import OneClassSVM

import ngap
import pfcp
import pfcp_features as pf
from paths import PROC, RESULTATS

BANC = PROC.parent / "testbed"
V = pf.VARIABLES
ATTAQUES = ("attaque_estab", "attaque_del", "attaque_mod")
FAUX_SMF = "127.0.0.44"
MIN_ECHECS = 3  # règle N4 (A10) et N2 (A11)


class DetecteurPCA:
    """Normalise (robuste), projette sur les axes du trafic normal, score par résidu."""

    def fit(self, Xn, var=0.95):
        self.sc = RobustScaler().fit(Xn)
        self.pca = PCA(n_components=var, svd_solver="full").fit(self.sc.transform(Xn))
        return self

    def score(self, X):
        Z = self.sc.transform(X)
        return ((Z - self.pca.inverse_transform(self.pca.transform(Z))) ** 2).mean(1)


def wilson(k, n, z=1.96):
    """Intervalle de confiance à 95 % d'une proportion, valable pour de petits effectifs."""
    if n == 0:
        return {"k": 0, "n": 0, "taux": float("nan"), "ic": [0.0, 1.0]}
    p = k / n
    c, d = (p + z * z / 2 / n) / (1 + z * z / n), z * np.sqrt(p * (1 - p) / n + z * z / 4 / n / n) / (1 + z * z / n)
    return {"k": int(k), "n": int(n), "taux": float(p), "ic": [float(max(c - d, 0)), float(min(c + d, 1))]}


# ---------------------------------------------------------------- N4 (PFCP)
def messages(nom):
    return pfcp.table_messages(str(BANC / f"{nom}.n4.pcap.gz"))


def ajouter_echecs(f, m):
    """Ajoute à chaque fenêtre le nombre de requêtes de session sans réponse favorable (cause 1)."""
    q = m[m["type"].isin([50, 52, 54])]
    r = m[m["type"].isin([51, 53, 55]) & (m["cause"] == 1)]
    ok = set(zip(r["src"], r["dst"], r["type"], r["seq"]))
    ko = np.array([(b, a, t + 1, s) not in ok for a, b, t, s in zip(q["src"], q["dst"], q["type"], q["seq"])], bool)
    w = ((q["ts"] - m["ts"].min()) // pf.FENETRE).astype(int)
    return f.assign(req_ko=f["w"].map(w[ko].value_counts()).fillna(0).astype(int),
                    attaque=f["w"].isin(set(((m.ts[m.src == FAUX_SMF] - m.ts.min()) // pf.FENETRE).astype(int))))


def fenetres(m):
    return ajouter_echecs(pf.fenetres(m), m)


def diluer(fond, inond, debit, graine=0):
    """Simulation hors ligne : une fraction de l'inondation captée, superposée au trafic normal."""
    a = inond[inond["src"] == FAUX_SMF]
    a = a.sample(n=int(debit * (a["ts"].max() - a["ts"].min())), random_state=graine)
    a = a.assign(ts=a["ts"] - a["ts"].min() + fond["ts"].min() + 5)
    return pd.concat([fond[fond["ts"] < a["ts"].max()], a]).sort_values("ts").reset_index(drop=True)


PROPORTIONS = ["ratio_req_rsp", "part_hb", "part_echecs", "part_seid_neufs"]  # figées par l'amendement A15
APPRIS = {"pca": DetecteurPCA, "iforest": lambda: IsolationForest(n_estimators=300, random_state=0),
          "svm": lambda: OneClassSVM(nu=0.05, gamma="scale"), "lof": lambda: LocalOutlierFactor(n_neighbors=20, novelty=True)}


def detecteur(fabrique, cols, app, reg):
    """Apprend sur « app », cale le seuil au 95e centile de « reg » ; renvoie la fonction d'alerte."""
    X = lambda f: f[cols].to_numpy("float32")
    if fabrique is DetecteurPCA and cols is V:  # détecteur de H4, inchangé depuis A9
        m, prep = DetecteurPCA(), X
    else:
        sc = StandardScaler().fit(X(app))
        m, prep = fabrique(), lambda f: sc.transform(X(f))
    m.fit(prep(app))
    score = (lambda f: m.score(prep(f))) if isinstance(m, DetecteurPCA) else (lambda f: -m.score_samples(prep(f)))
    seuil = float(np.percentile(score(reg), 95))
    alerte = lambda f: score(f) > seuil
    alerte.seuil, alerte.score = seuil, score
    return alerte


def plan_n4():
    legit = ("normal_app", "normal_reg", "normal_test", "affluence", "normal_test2", "affluence2", "echecs2")
    S = {n: fenetres(messages(n)) for n in (*legit, *ATTAQUES)}
    al = {f"{k}_{t}": detecteur(f, c, S["normal_app"], S["normal_reg"]) for k, f in APPRIS.items() for t, c in (("volumes", V), ("proportions", PROPORTIONS))}
    al["regle"] = lambda f: (f["req_ko"] >= MIN_ECHECS).to_numpy()
    taux = lambda f: {k: wilson(np.sum(g(f)), len(f)) for k, g in al.items()}
    res = {"secondes_actives": {n: len(S[n]) for n in S}, "legitime": {n: taux(S[n]) for n in legit[2:]},
           "attaques": {n: taux(S[n][S[n]["attaque"]]) for n in ATTAQUES}}

    p = pd.read_parquet(PROC / "pfcp_public_fenetres.parquet")
    p["req_ko"] = p["echecs"]  # dans ces captures, chaque refus est une réponse explicite de l'UPF
    avec = (p["req_estab"] + p["req_mod"] + p["req_del"]) > 0
    res["public"] = {a: taux(g) for a, g in p[avec].groupby("attaque")}
    res["legitime"]["public_sans_attaque"] = taux(p[~avec])

    inond = {a: messages(a) for a in ATTAQUES}
    for cle, nom in (("debit_exploratoire", "normal_test"), ("debit", "normal_test2")):
        fond, res[cle] = messages(nom), {}
        for d in (1, 2, 5, 10, 20, 50, 200):
            L = [taux(f[f["attaque"]]) for g in range(3) for a in ATTAQUES for f in [fenetres(diluer(fond, inond[a], d, g))]]
            res[cle][d] = {k: float(np.mean([x[k]["taux"] for x in L])) for k in al}

    e, d = S["attaque_estab"], al["pca_volumes"]
    res["serie"] = {"t": (e["t"] - e["t"].min()).tolist(), "msg_s": e["msg_s"].tolist(), "score": d.score(e).tolist(),
                    "attaque": e["attaque"].tolist(), "seuil": d.seuil}
    return res


# ---------------------------------------------------------------- N2 (NGAP) et N3 (compteurs)
def bornes(nom):
    return tuple(float((BANC / f"{nom}.{x}").read_text()) for x in ("debut", "fin"))


def n2(nom):
    d = ngap.enregistrements(ngap.table_ngap(str(BANC / f"{nom}.n2.pcap.gz")))
    return d.assign(alerte=d["sans_suite"] >= MIN_ECHECS)


def n3(nom):
    d = pd.read_csv(BANC / f"{nom}.n3.csv")
    q = d.diff().iloc[1:]
    return pd.DataFrame({"t": d["t"].iloc[1:], "montant": q["rx_paquets"] / q["t"], "descendant": q["tx_paquets"] / q["t"],
                         "montant_mbit": q["rx_octets"] * 8e-6 / q["t"]}).reset_index(drop=True)


def alerte_n3(d, habituel):
    return (d["montant"] > 2 * habituel) & (d["descendant"] < 0.2 * d["montant"])


def attaque_n2(nom):
    a, b = bornes(nom)
    d = n2(nom)
    att = d[(d["t"] + 10 > a) & (d["t"] < b)]
    pre = att[att["alerte"]]["t"]
    return wilson(att["alerte"].sum(), len(att)) | {"delai_s": float(max(pre.min() + 10 - a, 0)) if len(pre) else None,
                                                    "demandes_max": int(att["demandes"].max()), "sans_suite_max": int(att["sans_suite"].max())}


def attaque_n3(nom, habituel):
    a, b = bornes(nom)
    d = n3(nom)
    d["alerte"] = alerte_n3(d, habituel)
    att = d[(d["t"] > a + 1) & (d["t"] < b)]
    pre = d[d["alerte"] & (d["t"] > a)]["t"]
    return wilson(att["alerte"].sum(), len(att)) | {"delai_s": float(pre.min() - a) if len(pre) else None, "montant_max": float(att["montant"].max()),
                                                    "montant_mbit_max": float(att["montant_mbit"].max()), "descendant_median": float(att["descendant"].median())}


def autres_plans():
    sessions = ("normal_test", "affluence", "normal_test2", "affluence2", "echecs2")
    habituel = float(max(n3("normal_app")["montant"].max(), n3("normal_reg")["montant"].max()))
    res = {"N2": {"legitime": {}}, "N3": {"legitime": {}, "habituel_max": habituel}}
    for n in sessions:
        d = n2(n)
        res["N2"]["legitime"][n] = wilson(d["alerte"].sum(), len(d)) | {"demandes_max": int(d["demandes"].max()), "sans_suite_max": int(d["sans_suite"].max()),
                                                                        "sans_suite_total": int(d["sans_suite"].sum())}
        d = n3(n)
        res["N3"]["legitime"][n] = wilson(alerte_n3(d, habituel).sum(), len(d)) | {"montant_max": float(d["montant"].max()), "descendant_max": float(d["descendant"].max())}
    res["N2"]["attaques"] = {n: attaque_n2(n) for n in ("tempete", "tempete2", "tempete3", "tempete4")}
    res["N3"]["attaques"] = {n: attaque_n3(n, habituel) for n in ("udp", "udp2", "udp3", "udp4")}
    return res


def principal():
    res = {"N4": plan_n4()} | autres_plans()
    (RESULTATS / "controle.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    return res


if __name__ == "__main__":
    r = principal()
    f = lambda x: f"{x['k']}/{x['n']}={x['taux']:.2f}"
    print("secondes actives", r["N4"]["secondes_actives"])
    for g in ("legitime", "attaques", "public"):
        print(g + "\n" + pd.DataFrame({n: {k: f(v) for k, v in x.items()} for n, x in r["N4"][g].items()}).to_string())
    for k in ("debit_exploratoire", "debit"):
        print(k + "\n" + pd.DataFrame(r["N4"][k]).round(2).to_string())
    for p in ("N2", "N3"):
        for g in ("legitime", "attaques"):
            for n, x in r[p][g].items():
                print(p, n, f(x), {k: round(v, 1) if v is not None else None for k, v in x.items() if k not in ("k", "n", "taux", "ic")})
