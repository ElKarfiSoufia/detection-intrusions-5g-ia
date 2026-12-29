"""Transforme une capture PFCP (interface N4) en fenêtres de comportement.

Mêmes fenêtres et mêmes variables pour les captures publiques et pour le testbed,
afin qu'un modèle entraîné sur l'un s'applique à l'autre. Aucune adresse ni port
n'entre dans les variables : seulement des taux, des comptes et des échecs.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

import pfcp

FENETRE = 1.0  # seconde
REQ = {50: "estab", 52: "mod", 54: "del", 56: "report"}
RSP = {51: "estab", 53: "mod", 55: "del", 57: "report"}


def fenetres(messages: pd.DataFrame, fenetre=FENETRE):
    """Une ligne de variables par fenêtre de temps, vue au point d'observation N4 (UPF)."""
    if messages.empty:
        return pd.DataFrame()
    m = messages.sort_values("ts").reset_index(drop=True)
    t0 = m.ts.iloc[0]
    m["w"] = ((m.ts - t0) // fenetre).astype(int)
    lignes = []
    for w, g in m.groupby("w"):
        n = len(g)
        req = g.type.map(REQ)
        rsp = g.type.map(RSP)
        hb_req = int((g.type == 1).sum())
        hb_rsp = int((g.type == 2).sum())
        nb_req = int(req.notna().sum())
        nb_rsp = int(rsp.notna().sum())
        echecs = int((g.cause > 1).sum())
        iat = g.ts.diff().dropna()
        lignes.append({
            "w": int(w), "t": t0 + w * fenetre, "msg_s": n / fenetre,
            "req_estab": int((g.type == 50).sum()), "req_mod": int((g.type == 52).sum()),
            "req_del": int((g.type == 54).sum()), "req_report": int((g.type == 56).sum()),
            "req_s": nb_req / fenetre, "rsp_s": nb_rsp / fenetre,
            "ratio_req_rsp": nb_req / max(nb_rsp, 1),
            "hb_req": hb_req, "hb_rsp": hb_rsp, "part_hb": (hb_req + hb_rsp) / max(n, 1),
            "seid_uniques": int(g.seid.nunique()), "part_seid_neufs": g.seid.nunique() / max(nb_req, 1),
            "echecs": echecs, "part_echecs": echecs / max(nb_rsp, 1),
            "taille_moy": float(g.taille.mean()),
            "iat_moy": float(iat.mean()) if len(iat) else fenetre,
            "iat_ec": float(iat.std()) if len(iat) > 1 else 0.0,
        })
    return pd.DataFrame(lignes)


VARIABLES = ["msg_s", "req_estab", "req_mod", "req_del", "req_report", "req_s", "rsp_s",
             "ratio_req_rsp", "hb_req", "hb_rsp", "part_hb", "seid_uniques", "part_seid_neufs",
             "echecs", "part_echecs", "taille_moy", "iat_moy", "iat_ec"]


def depuis_capture(chemin, fenetre=FENETRE):
    return fenetres(pfcp.table_messages(chemin), fenetre)
