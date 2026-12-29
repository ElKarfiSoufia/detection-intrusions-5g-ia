"""Chargement de 5G-NIDD (flux Argus par attaque, stations BS1 et BS2).

Trois pièges du jeu sont traités ici :
  - dans UDPFlood2.csv, la colonne « Label » vaut « UDPFlood » au lieu de « Malicious ».
    L'étiquette vient donc de « Attack Type », et les totaux sont comparés à ceux publiés ;
  - UDPFlood1.csv (BS1) contient tout UDPFlood2.csv (BS2), avec les 281 529 flux d'attaque
    étiquetés « Benign ». La colonne « copie_bs2 » les repère ; la version corrigée les retire ;
  - les colonnes qui trahissent l'étiquette sans décrire le trafic (identifiants, temps
    absolus, adresses, ports, position dans la capture) sont retirées.
"""
from __future__ import annotations

import zipfile
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd

from paths import PROC, RAW

FUITES = {
    "SrcId", "Rank", "StartTime", "LastTime", "Seq", "Offset", "SrcAddr", "DstAddr", "Sport", "Dport",
    "sTos", "dTos", "SrcMac", "DstMac", "Smac", "Dmac", "sVid", "dVid",
}
ETIQ = {"Label", "Attack Type", "Attack Tool"}
# Liées à la position de la machine attaquante dans le réseau : gardées, mais testées à part.
TOPOLOGIE = ["sTtl", "dTtl", "sHops", "dHops"]
# Totaux publiés par les auteurs du jeu (les deux stations réunies).
PUBLIE = {"flux": 1215890, "benins": 477737, "malveillants": 738153}


def _lire(args):
    archive, membre = args
    with zipfile.ZipFile(archive).open(membre) as f:
        d = pd.read_csv(f, low_memory=False)
    d.columns = [c.strip() for c in d.columns]
    num = d.drop(columns=[c for c in d.columns if c in FUITES | ETIQ]).apply(pd.to_numeric, errors="coerce")
    num = num.replace([np.inf, -np.inf], np.nan).astype("float32")
    num["attaque"] = d["Attack Type"].astype(str).str.strip()
    num["fichier"] = membre.split("/")[-1].replace(".csv", "")
    return num


CLE = ["SrcAddr", "DstAddr", "Proto", "Sport", "Dport", "Dur", "TotPkts", "TotBytes"]


def _cles(station):
    """Enregistrements de la session UDPFlood, numérotés pour comparer des multi-ensembles."""
    f = zipfile.ZipFile(RAW / "nidd" / f"{station}_each_attack_csv.zip").open(
        f"{station}_each_attack_csv/UDPFlood{station[-1]}.csv")
    d = pd.read_csv(f, usecols=lambda c: c.strip() in CLE, dtype=str)
    d.columns = [c.strip() for c in d.columns]
    d = d[CLE].apply(lambda c: c.str.strip()).fillna("")
    d["rang"] = d.groupby(CLE).cumcount()
    return d


def _copies_de_bs2():
    a, b = _cles("BS1"), _cles("BS2")
    return a.merge(b.assign(copie=True), on=CLE + ["rang"], how="left")["copie"].notna().to_numpy()


def _construire(station):
    archive = RAW / "nidd" / f"{station}_each_attack_csv.zip"
    membres = [n for n in zipfile.ZipFile(archive).namelist() if n.lower().endswith(".csv")]
    with ProcessPoolExecutor(4) as ex:
        d = pd.concat(ex.map(_lire, [(archive, m) for m in membres]), ignore_index=True)
    d["y"] = (d["attaque"] != "Benign").astype("int8")
    d["copie_bs2"] = False
    if station == "BS1":
        d.loc[d["fichier"] == "UDPFlood1", "copie_bs2"] = _copies_de_bs2()
    return d


def charger(station, corrige=True):
    """Table d'une station (mise en cache parquet). corrige=False : étiquettes telles que publiées."""
    cache = PROC / f"nidd_{station}.parquet"
    if not cache.exists():
        _construire(station).to_parquet(cache)
    d = pd.read_parquet(cache)
    if corrige:
        d = d[~d["copie_bs2"]].reset_index(drop=True)
    return d


def verifier_totaux(bs1, bs2):
    """Lève une erreur si nos étiquettes (corrige=False) ne redonnent pas les totaux publiés."""
    vu = {"flux": len(bs1) + len(bs2), "malveillants": int(bs1.y.sum() + bs2.y.sum())}
    vu["benins"] = vu["flux"] - vu["malveillants"]
    assert vu == PUBLIE, f"totaux différents de ceux publiés : {vu} contre {PUBLIE}"
    return vu


def colonnes_X(bs1):
    """Variables numériques exploitables, choisies sur BS1 uniquement."""
    X = bs1.drop(columns=["attaque", "fichier", "y", "copie_bs2"])
    X = X.loc[:, X.notna().mean() > 0.5]
    return list(X.columns[X.std() > 0])


class Matrice:
    """Remplace les valeurs manquantes par la médiane de l'ENTRAÎNEMENT, jamais du test."""

    def __init__(self, train, cols):
        self.cols, self.med = cols, train[cols].median()

    def __call__(self, d):
        return d[self.cols].fillna(self.med).to_numpy("float32")
