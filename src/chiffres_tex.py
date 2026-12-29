"""Écrit rapport/chiffres.tex (macros) et les corps de tableaux depuis results/*.json.

Aucun nombre de résultat n'est tapé à la main dans le rapport : une clé absente fait échouer
la compilation au lieu d'afficher une valeur périmée.
"""
from __future__ import annotations

import json
from collections import Counter

from paths import CODE, RESULTATS

RAP = CODE / "rapport"
FAM = [("HTTPFlood", "Inondation HTTP"), ("ICMPFlood", "Inondation ICMP"), ("SYNFlood", "Inondation SYN"), ("UDPFlood", "Inondation UDP"),
       ("SlowrateDoS", "DoS lent"), ("SYNScan", "Balayage SYN"), ("TCPConnectScan", "Balayage TCP Connect"), ("UDPScan", "Balayage UDP")]
lire = lambda n: json.loads((RESULTATS / n).read_text(encoding="utf-8"))


def fr(x, d=2):
    return f"{x:.{d}f}".replace(".", ",")


def pct(x, d=0):
    return f"{100 * x:.{d}f}".replace(".", ",") + r"~\%"


def ent(n):
    return f"{int(n):,}".replace(",", r"\,")


def main():
    P, C, S = lire("nidd_publie.json"), lire("nidd_corrige.json"), lire("nidd_sans_ttl.json")
    K, A, B = lire("pfcp.json"), lire("agent.json"), lire("reponse_mesures.json")
    m = {}
    m["copies"], m["attBenin"] = ent(P["copies_bs2_dans_bs1"]), ent(P["attaques_etiquetees_benin"])
    m["partBenin"] = pct(P["attaques_etiquetees_benin"] / P["totaux_publies"]["benins"])
    m["beninPublie"] = ent(P["totaux_publies"]["benins"])
    m["bsUn"], m["bsUnBrut"], m["bsUnUniques"], m["bsDeux"] = ent(C["bs1_flux"]), ent(P["bs1_flux"]), ent(C["bs1_uniques"]), ent(C["bs2_flux"])
    m["nVars"], m["nVarsSans"] = C["n_variables"], S["n_variables"]
    m["varSeuil"], m["varSeuilSans"] = C["variable_seuil"], S["variable_seuil"]
    for suf, d in (("P", P), ("C", C), ("S", S)):
        for h, H in (("un", "H1"), ("deux", "H2")):
            for mod, M in (("Seuil", "seuil"), ("RF", "rf"), ("XGB", "xgb")):
                r = d[H][M]
                m[f"{h}{mod}{suf}"] = fr(r["f1_macro"])
                m[f"{h}{mod}{suf}ic"] = f"[{fr(r['f1_ic'][0])}~; {fr(r['f1_ic'][1])}]"
                m[f"{h}{mod}{suf}fpr"] = pct(r["fpr"], 1 if r["fpr"] >= .001 else 2)
    m["latRF"], m["latXGB"] = fr(C["H2"]["rf"]["latence_us"], 1), fr(C["H2"]["xgb"]["latence_us"], 1)
    for suf, d in (("P", P), ("C", C)):
        h = d["H3"]
        m[f"troisDet{suf}"], m[f"troisDetAutre{suf}"] = h["detectees_bs1"], h["detectees_bs2"]
        m[f"troisUDP{suf}"] = fr(h["bs1"]["UDPFlood"]["moy"])
    h = C["H3"]
    m["troisFPR"], m["troisFPRautre"], m["troisFPRuniques"] = pct(h["fpr_bs1"], 1), pct(h["fpr_bs2"]), pct(h["fpr_bs2_uniques"])
    m["troisFPRtous"] = pct(h["fpr_bs1_tous"])
    m["troisUDPmin"], m["troisUDPmax"] = fr(h["bs1"]["UDPFlood"]["min"]), fr(h["bs1"]["UDPFlood"]["max"])

    f = K["fausses_alertes"]
    m["nBenin"], m["nReco"], m["nPubSans"] = K["n_benin"], f["reconnexion"]["n"], f["public_sans_attaque"]["n"]
    m["fprReco"], m["fprPub"] = pct(f["reconnexion"]["pca"]), pct(f["public_sans_attaque"]["pca"])
    m["fprRecoRegle"], m["fprPubRegle"], m["fprBeninRegle"] = pct(f["reconnexion"]["regle"]), pct(f["public_sans_attaque"]["regle"]), pct(f["benin"]["regle"])
    m["rapTestbed"], m["rapTestbedRegle"] = (fr(min(v[k] for v in K["testbed"].values())) for k in ("pca", "regle"))
    m["rapPublic"], m["rapPublicRegle"] = (fr(min(v[k] for v in K["public"].values()), 3) for k in ("pca", "regle"))
    for d, n in (("2", "Deux"), ("5", "Cinq"), ("10", "Dix")):
        m[f"dil{n}Pca"], m[f"dil{n}Regle"] = pct(K["dilution"][d]["pca"]), pct(K["dilution"][d]["regle"])

    juste = lambda c: sum((x[c]["action"] if isinstance(x[c], dict) else x[c]) == x["attendu"] for x in A)
    m["nAlertes"], m["llmSans"], m["llmAvec"], m["regleJuste"] = len(A), juste("llm"), juste("llm_avec_regles"), juste("regle")
    att = [x for x in A if x["cas"].startswith("attaque")]
    m["nAlAtt"], m["nAlFausses"] = len(att), len(A) - len(att)
    m["llmAvecAtt"] = sum(x["llm_avec_regles"]["action"] == x["attendu"] for x in att)
    m["llmAvecFausses"] = m["llmAvec"] - m["llmAvecAtt"]
    assert set(Counter(x["llm"]["action"] for x in A)) == {"limiter_debit"}  # le texte du rapport le dit
    m["llmDelai"] = fr(sorted(x["delai_s"] for x in A)[len(A) // 2], 1)
    m["bloques"], m["ueAvant"], m["ueApres"] = ent(B["apres"]["paquets_bloques_8s"]), B["avant"]["ue_joignables"], B["apres"]["ue_joignables"]

    t = "% Généré par src/chiffres_tex.py : ne pas modifier à la main.\n"
    t += "".join(f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in m.items())
    (RAP / "chiffres.tex").write_text(t, encoding="utf-8", newline="\n")

    gras = lambda x: rf"\textbf{{{fr(x)}}}" if x < .5 else fr(x)
    L = []
    for a, n in FAM:
        L.append(f"{n} & {ent(C['H2']['rf']['par_attaque'][a]['n'])} & " + " & ".join(
            gras(d["H2"][k]["par_attaque"][a]["rappel"]) for d in (P, C, S) for k in ("rf", "xgb")) + r"\\")
    L.append(r"\midrule F1 macro & & " + " & ".join(fr(d["H2"][k]["f1_macro"]) for d in (P, C, S) for k in ("rf", "xgb")) + r"\\")
    L.append(r"Fausses alertes & & " + " & ".join(pct(d["H2"][k]["fpr"], 2) for d in (P, C, S) for k in ("rf", "xgb")) + r"\\")
    L.append(r"\bottomrule")
    (RAP / "tab_attaques.tex").write_text("\n".join(L) + "\n", encoding="utf-8", newline="\n")
    print(len(m), "macros")
    return m


if __name__ == "__main__":
    main()
