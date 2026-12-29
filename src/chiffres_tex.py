"""Écrit rapport/chiffres.tex (macros) et les corps de tableaux depuis results/*.json.

Aucun résultat n'est tapé à la main dans le rapport : une clé absente arrête la génération
ou la compilation, au lieu de laisser une valeur périmée.
"""
from __future__ import annotations

import json
from collections import Counter

from paths import CODE, RESULTATS
from run_pfcp import wilson

RAP = CODE / "rapport"
FAM = [("HTTPFlood", "Inondation HTTP"), ("ICMPFlood", "Inondation ICMP"), ("SYNFlood", "Inondation SYN"), ("UDPFlood", "Inondation UDP"),
       ("SlowrateDoS", "DoS lent"), ("SYNScan", "Balayage SYN"), ("TCPConnectScan", "Balayage TCP Connect"), ("UDPScan", "Balayage UDP")]
lire = lambda n: json.loads((RESULTATS / n).read_text(encoding="utf-8"))
fr = lambda x, d=2: f"{x:.{d}f}".replace(".", ",")
ent = lambda n: f"{int(round(n)):,}".replace(",", r"\,")
pct = lambda x, d=0: f"{100 * x:.{d}f}".replace(".", ",") + r"~\%"
petit = lambda x: pct(x, 0 if x >= .1 else 1 if x >= .01 else 2)


def ic(w):
    """« k/n, soit p % [a ; b] » pour une proportion avec intervalle de Wilson."""
    return rf"{pct(w['taux'])} [{fr(100 * w['ic'][0], 0)}~; {fr(100 * w['ic'][1], 0)}]"


def plan_utilisateur(m):
    P, C, T, H, A = (lire(f"nidd_{v}.json") for v in ("publie", "corrige", "avec_ttl", "avec_horodatage", "ameliore"))
    m["copies"], m["attBenin"] = ent(P["copies_bs2_dans_bs1"]), ent(P["attaques_etiquetees_benin"])
    m["partBenin"], m["beninPublie"] = pct(P["attaques_etiquetees_benin"] / P["totaux_publies"]["benins"]), ent(P["totaux_publies"]["benins"])
    m["bsUnBrut"], m["bsUn"], m["bsUnUniques"], m["bsDeux"] = ent(P["bs1_flux"]), ent(C["bs1_flux"]), ent(C["bs1_uniques"]), ent(C["bs2_flux"])
    m["nVars"] = C["n_variables"]
    M = (("Seuil", "seuil"), ("Arbre", "arbre"), ("RF", "rf"), ("XGB", "xgb"))
    for suf, d in (("P", P), ("C", C), ("T", T), ("H", H), ("A", A)):
        for h, H_ in (("un", "H1"), ("deux", "H2"), ("inv", "H2_inverse")):
            for a, b in M if H_ in d else ():
                r = d[H_][b]
                if "f1_min" in r:
                    m[f"{h}{a}{suf}min"], m[f"{h}{a}{suf}max"] = fr(r["f1_min"], 3 if r["f1_min"] >= .995 else 2), fr(r["f1_max"], 3 if .995 <= r["f1_max"] < .9995 else 2)
                m[f"{h}{a}{suf}"], m[f"{h}{a}{suf}fpr"] = fr(r["f1_macro"], 3 if .995 <= r["f1_macro"] < .9995 else 2), petit(r["fpr"])
                m[f"{h}{a}{suf}ic"] = f"[{fr(r['f1_ic'][0])}~; {fr(r['f1_ic'][1])}]"
                if "neufs" in r:
                    m[f"{h}{a}{suf}neufs"] = fr(r["neufs"]["f1_macro"], 3 if r["neufs"]["f1_macro"] >= .99 else 2)
    m["nNeufs"], m["latRF"] = ent(C["H2"]["n_neufs"]), fr(C["H2"]["rf"]["latence_us"], 0)
    h = C["H3"]
    for k, n in (("fpr_bs1", "FPR"), ("fpr_bs2", "FPRautre"), ("fpr_bs1_tous", "FPRtous"), ("fpr_bs2_tous", "FPRautreTous")):
        m["trois" + n] = petit(h[k]["moy"])
    m["troisDet"], m["troisDetMin"], m["troisDetMax"] = h["detectees_bs1"], min(h["detectees_bs1_par_essai"]), max(h["detectees_bs1_par_essai"])
    m["troisDetAutre"] = h["detectees_bs2"]
    k = C["connexions_ambigues"]
    m["ambBenin"], m["ambScan"] = ent(k["Benign"]), ent(k["TCPConnectScan"])

    gras = lambda x: rf"\textbf{{{fr(x)}}}" if x < .5 else fr(x)
    R = [P["H2"], C["H2"], C["H2_inverse"], A["H2"], A["H2_inverse"]]
    L = [f"{n} & " + " & ".join(gras(d[b]["par_attaque"][a]["rappel"]) for d in R for b in ("rf", "xgb")) + r"\\" for a, n in FAM]
    L.append(r"\midrule F1 macro & " + " & ".join(fr(d[b]["f1_macro"], 3 if .995 <= d[b]["f1_macro"] < .9995 else 2) for d in R for b in ("rf", "xgb")) + r"\\")
    L.append(r"Fausses alertes (\%) & " + " & ".join(fr(100 * d[b]["fpr"], 1) for d in R for b in ("rf", "xgb")) + r"\\\bottomrule")
    ecrire("tab_attaques.tex", L)


def audit(m):
    f, c = (lire("audit_pfcp.json")[k] for k in ("fenetres", "captures"))
    v = [x["attaques_sans_message_attaque"] for x in f.values()]
    m["pfcpVidesMin"], m["pfcpVidesMax"] = pct(min(v), 1), pct(max(v), 1)
    v = [x["modifications_classees_normal"] for x in f.values()]
    m["pfcpModMin"], m["pfcpModMax"] = ent(min(v)), ent(max(v))
    for k, n in (("exactitude_rf", "Tout"), ("exactitude_rf_trois_classes", "Trois"), ("exactitude_rf_deux_autres", "Deux")):
        v = [x[k] for x in f.values()]
        m[f"pfcp{n}Min"], m[f"pfcp{n}Max"] = pct(min(v)), pct(max(v))
    req = sum(x["requetes"] for x in c.values())
    m["pfcpRequetes"], m["pfcpAcceptees"], m["pfcpRefus"] = ent(req), sum(x["acceptees"] for x in c.values()), pct(sum(x["refusees"] for x in c.values()) / req, 2)


def controle(m):
    K = lire("controle.json")
    n4, n2, n3 = K["N4"], K["N2"], K["N3"]
    leg, s = n4["legitime"], n4["secondes_actives"]
    m["secApp"], m["secReg"] = s["normal_app"], s["normal_reg"]
    C = ("pca_volumes", "svm_volumes", "svm_proportions", "regle")
    court = lambda w: rf"{fr(100 * w['taux'], 0)} [{fr(100 * w['ic'][0], 0)}~; {fr(100 * w['ic'][1], 0)}]"
    ligne = lambda n, x: rf"{n} & {ent(x['regle']['n'])} & " + " & ".join(court(x[c]) for c in C) + r"\\"
    L = [r"\multicolumn{6}{l}{\emph{Fausses alertes, premier test}}\\", ligne("Activité normale", leg["normal_test"]), ligne("Affluence", leg["affluence"]),
         r"\multicolumn{6}{l}{\emph{Fausses alertes, confirmation}}\\", ligne("Activité normale", leg["normal_test2"]), ligne("Affluence", leg["affluence2"]),
         ligne("Captures publiques sans attaque", leg["public_sans_attaque"]), r"\midrule\multicolumn{6}{l}{\emph{Attaques détectées (variante la moins bien vue)}}\\"]
    for n, G in (("Inondations du banc d'essai", n4["attaques"]), ("Attaques publiques", n4["public"])):
        L.append(rf"{n} & {ent(sum(x['regle']['n'] for x in G.values()))} & " + " & ".join(fr(100 * min(x[c]["taux"] for x in G.values()), 1) for c in C) + r"\\")
    ecrire("tab_controle.tex", L + [r"\bottomrule"])
    for a, b in (("Test", "normal_test"), ("Affl", "affluence"), ("TestB", "normal_test2"), ("AfflB", "affluence2"), ("Ech", "echecs2"), ("Pub", "public_sans_attaque")):
        x = leg[b]
        m[f"nQ{a}"] = ent(x["regle"]["n"])
        for c, n in (("pca_volumes", "pca"), ("pca_proportions", "pcaProp"), ("svm_volumes", "svmVol"), ("svm_proportions", "svm"), ("regle", "regle")):
            m[f"{n}{a}"], m[f"{n}{a}Taux"] = ic(x[c]), pct(x[c]["taux"])
    for a, b in (("Affl", "affluence"), ("AfflB", "affluence2")):
        for t, n in (("volumes", "vol"), ("proportions", "prop")):
            v = [leg[b][f"{k}_{t}"]["taux"] for k in ("pca", "iforest", "svm", "lof")]
            m[f"{n}{a}Min"], m[f"{n}{a}Max"] = pct(min(v)), pct(max(v))
    for d, n in (("1", "Un"), ("2", "Deux"), ("5", "Cinq"), ("10", "Dix")):
        for c, k in (("Pca", "pca_volumes"), ("Svm", "svm_proportions"), ("Regle", "regle")):
            m[f"dil{n}{c}"] = pct(n4["debit"][d][k])
    for x, p in ((n2, "Ndeux"), (n3, "Ntrois")):
        G = [x["legitime"][k] for k in ("normal_test", "affluence", "normal_test2", "affluence2")]
        m[f"fa{p}"], m[f"nb{p}"], m[f"haut{p}"] = sum(g["k"] for g in G), ent(sum(g["n"] for g in G)), pct(wilson(sum(g["k"] for g in G), sum(g["n"] for g in G))["ic"][1], 1)
    e = n2["legitime"]["echecs2"]
    m["echTaux"], m["echK"], m["echN"], m["echMax"], m["echTotal"] = ic(e), e["k"], e["n"], e["sans_suite_max"], e["sans_suite_total"]
    T, U = list(n2["attaques"].values()), list(n3["attaques"].values())
    fourch = lambda v, d=0: fr(min(v), d) if fr(min(v), d) == fr(max(v), d) else f"{fr(min(v), d)} à {fr(max(v), d)}"
    m["nTempetes"], m["tempDelai"], m["tempDem"], m["tempSans"] = len(T), fourch([t["delai_s"] for t in T]), max(t["demandes_max"] for t in T), max(t["sans_suite_max"] for t in T)
    m["tempK"], m["tempN"] = sum(t["k"] for t in T), sum(t["n"] for t in T)
    m["afflDem"] = max(n2["legitime"][k]["demandes_max"] for k in ("affluence", "affluence2"))
    m["nUdp"], m["udpDelai"], m["udpMin"], m["udpMax"] = len(U), fourch([u["delai_s"] for u in U]), ent(min(u["montant_max"] for u in U)), ent(max(u["montant_max"] for u in U))
    m["udpMbit"], m["udpK"], m["udpN"], m["habituel"] = ent(max(u["montant_mbit_max"] for u in U)), sum(u["k"] for u in U), sum(u["n"] for u in U), ent(n3["habituel_max"])


def agent(m):
    A = lire("agent.json")
    R = [json.loads(x) for x in (RESULTATS / "reponse_mesures.jsonl").read_text(encoding="utf-8").splitlines()]
    act = lambda x, c: x[c]["action"] if isinstance(x[c], dict) else x[c]
    G = [("Faux SMF ou abonné inondant", "bloquer_source", "bloquer la source"), ("Tempête d'enregistrements", "limiter_debit", "limiter le débit"),
         ("Trafic légitime", "aucune_action", "ne rien faire")]
    L = []
    for n, att, t in G:
        g = [x for x in A if x["attendu"] == att]
        L.append(f"{n} & {t} & {len(g)} & " + " & ".join(str(sum(act(x, c) == att for x in g)) for c in ("llm", "llm_avec_regles", "regle")) + r"\\")
    tot = [sum(act(x, c) == x["attendu"] for x in A) for c in ("llm", "llm_avec_regles", "regle")]
    L.append(rf"\midrule \textbf{{Total}} & & {len(A)} & " + " & ".join(f"{t} ({pct(t / len(A))})" for t in tot) + r"\\\bottomrule")
    ecrire("tab_agent.tex", L)
    m["nAlertes"], m["llmSans"], m["llmAvec"], m["regleJuste"] = len(A), *tot
    k, n = Counter(act(x, "llm") for x in A).most_common(1)[0]
    m["llmFavori"], m["llmFavoriN"], m["llmDelai"] = k.replace("_", " ").replace("debit", "le débit"), n, fr(sorted(x["delai_s"] for x in A)[len(A) // 2], 1)
    att = [x for x in A if x["attendu"] != "aucune_action"]
    m["nAlAtt"], m["llmSansRien"], m["llmAvecRien"] = len(att), sum(act(x, "llm") == "aucune_action" for x in att), sum(act(x, "llm_avec_regles") == "aucune_action" for x in att)
    m["nBlocages"], m["bloques"] = len(R), ent(round(min(r["apres"]["paquets_bloques_8s"] for r in R), -3))
    m["ueAvant"], m["ueApres"] = (min(r[k]["ue_joignables"] for r in R) for k in ("avant", "apres"))


def ecrire(nom, lignes):
    (RAP / nom).write_text("\n".join(lignes) + "\n", encoding="utf-8", newline="\n")


def main():
    m = {}
    for f in (plan_utilisateur, audit, controle, agent):
        f(m)
    ecrire("chiffres.tex", ["% Généré par src/chiffres_tex.py : ne pas modifier à la main."] + [f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in m.items()])
    return m


if __name__ == "__main__":
    print(len(main()), "macros")
