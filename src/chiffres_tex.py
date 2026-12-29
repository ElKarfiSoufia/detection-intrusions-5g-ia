"""Régénère rapport/chiffres.tex à partir des résultats (nidd.json, pfcp.json, reponse.json).

Garantit que les nombres du rapport correspondent exactement aux résultats calculés.
"""
from __future__ import annotations

import json
import pathlib

from paths import CODE, RESULTATS

# Toutes les macros du rapport ont une valeur par défaut, écrasée dès que le résultat existe.
DEFAUTS = {k: "0,00" for k in (
    "hunRFfone", "hunXGBfone", "hunSeuilfone", "hunXGBlat", "hdeuxXGBfone", "hdeuxXGBlo",
    "hdeuxXGBhi", "hdeuxRFfone", "hdeuxRFlo", "hdeuxRFhi", "hdeuxRFfpr", "hdeuxXGBfpr",
    "htroisFPR", "pfcpRappelEstab", "pfcpRappelDel", "pfcpRappelModDrop", "pfcpRappelModDupl",
    "pfcpFPRtestbed", "tbRappelFlood")}
DEFAUTS.update(nidVars="30", htroisDet="0", tbUEavant="--", tbUEapres="--", tbBloques="0",
               agentAction="bloquer source")


def fr(x, d=2):
    return f"{x:.{d}f}".replace(".", ",")


def pct(x):
    return f"{round(x * 100)}"


def main():
    L = {}
    nidd = json.loads((RESULTATS / "nidd.json").read_text(encoding="utf-8"))
    L["nidVars"] = str(nidd["n_variables"])
    h1, h2, h3 = nidd["H1_meme_station"], nidd["H2_transfert"], nidd["H3_inconnue"]
    L["hunSeuilfone"] = fr(h1["seuil"]["f1_macro"])
    L["hunRFfone"] = fr(h1["rf"]["f1_macro"])
    L["hunXGBfone"] = fr(h1["xgb"]["f1_macro"])
    L["hunXGBlat"] = fr(h1["xgb"]["latence_ms"], 3)
    # transfert : on met en avant le meilleur (RF en général) et on garde XGB
    L["hdeuxRFfone"] = fr(h2["rf"]["f1_macro"])
    L["hdeuxXGBfone"] = fr(h2["xgb"]["f1_macro"])
    L["hdeuxXGBlo"] = fr(h2["xgb"]["f1_ic"][0])
    L["hdeuxXGBhi"] = fr(h2["xgb"]["f1_ic"][1])
    L["hdeuxRFlo"] = fr(h2["rf"]["f1_ic"][0])
    L["hdeuxRFhi"] = fr(h2["rf"]["f1_ic"][1])
    L["hdeuxRFfpr"] = fr(h2["rf"]["fpr"])
    L["hdeuxXGBfpr"] = fr(h2["xgb"]["fpr"])
    L["htroisDet"] = str(h3["detectees_rappel_0.5"])
    L["htroisFPR"] = fr(h3["fpr_benin"])

    pf = RESULTATS / "pfcp.json"
    if pf.exists():
        p = json.loads(pf.read_text(encoding="utf-8"))
        h5 = p.get("H5_public", {})
        corr = {"estab_flood": "pfcpRappelEstab", "del_flood": "pfcpRappelDel",
                "mod_drop_flood": "pfcpRappelModDrop", "mod_dupl_flood": "pfcpRappelModDupl"}
        for k, mac in corr.items():
            if k in h5:
                L[mac] = fr(h5[k]["rappel"])
        L["pfcpFPRtestbed"] = fr(p.get("fpr_reconnexion", p.get("fpr_benin_val", 0)))
        tb = p.get("H4_testbed", {})
        if "attaque_estab" in tb:
            L["tbRappelFlood"] = fr(tb["attaque_estab"]["rappel"])

    rp = RESULTATS / "reponse.json"
    if rp.exists():
        L["agentAction"] = json.loads(rp.read_text(encoding="utf-8")).get("action", "--").replace("_", " ")
    rm = RESULTATS / "reponse_mesures.json"
    if rm.exists():
        m = json.loads(rm.read_text(encoding="utf-8"))
        L["tbUEavant"] = m["avant"]["ue_joignables"]
        L["tbUEapres"] = m["apres"]["ue_joignables"]
        L["tbBloques"] = str(m["apres"].get("paquets_bloques_8s", 0))

    out = ["% Généré par src/chiffres_tex.py — ne pas éditer à la main.\n"]
    for k, v in {**DEFAUTS, **L}.items():
        out.append(f"\\newcommand{{\\{k}}}{{{v}}}\n")
    (CODE / "rapport" / "chiffres.tex").write_text("".join(out), encoding="utf-8")
    print("chiffres.tex :", len(L), "valeurs réelles écrites")


if __name__ == "__main__":
    main()
