"""Chargement de 5G-NIDD (flux Argus par attaque, stations BS1 et BS2).

Les colonnes retirées sont celles qui trahissent l'étiquette sans décrire le trafic :
identifiants, horodatages absolus, adresses et ports. Les garder donnerait des scores
trompeurs (le modèle apprend l'adresse de l'attaquant, pas son comportement).
"""
from __future__ import annotations

import io
import zipfile

import numpy as np
import pandas as pd

from paths import RAW

# Retirées : identifiants de flux, temps absolus, adresses/ports, et les étiquettes elles-mêmes.
FUITES = {
    "SrcId", "Rank", "StartTime", "LastTime", "Seq", "Offset", "SrcAddr", "DstAddr", "Sport", "Dport",
    "sTos", "dTos", "SrcMac", "DstMac", "Smac", "Dmac", "sVid", "dVid",
}
ETIQ = {"Label", "Attack Type", "Attack Tool", "Attack type", "Attack tool"}
ATTAQUES = ["Goldeneye", "ICMPFlood", "Slowloris", "SSH", "SYNFlood",
            "SYNScan", "TCPConnect", "Torshammer", "UDPFlood", "UDPScan"]


def _un_zip(nom):
    z = zipfile.ZipFile(RAW / "nidd" / nom)
    cols = None
    for n in sorted(x for x in z.namelist() if x.lower().endswith(".csv")):
        d = pd.read_csv(io.BytesIO(z.read(n)), low_memory=False)
        d.columns = [c.strip() for c in d.columns]
        d["fichier"] = n.split("/")[-1]
        cols = d.columns if cols is None else cols
        yield d.reindex(columns=cols)


def charger(station):
    """Table complète d'une station : 'BS1' ou 'BS2'."""
    nom = {"BS1": "BS1_each_attack_csv.zip", "BS2": "BS2_each_attack_csv.zip"}[station]
    d = pd.concat(_un_zip(nom), ignore_index=True)
    d["y"] = (d["Label"].astype(str).str.strip().str.lower() == "malicious").astype(int)
    at = next(c for c in d.columns if c.lower() == "attack type")
    d["attaque"] = d[at].astype(str).str.strip().replace({"Benign": "Benign"})
    d["station"] = station
    return d


def colonnes_X(d):
    """Colonnes numériques exploitables (sans fuite ni étiquette)."""
    jeter = FUITES | ETIQ | {"fichier", "y", "attaque", "station"}
    X = d.drop(columns=[c for c in d.columns if c in jeter], errors="ignore")
    X = X.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    # On ne garde que les colonnes renseignées et non constantes.
    X = X.loc[:, X.notna().mean() > 0.5]
    X = X.loc[:, X.std(numeric_only=True) > 0]
    return list(X.columns)


def matrice(d, cols):
    X = d.reindex(columns=cols).apply(pd.to_numeric, errors="coerce")
    return X.replace([np.inf, -np.inf], np.nan).fillna(X.median()).to_numpy("float32")
