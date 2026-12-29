"""Agent de triage : à partir d'une alerte, choisit UNE contre-mesure dans une liste fermée.

Le LLM local (Ollama) propose, le programme valide : une réponse hors liste retombe sur la règle fixe.
L'alerte ne contient que des mesures, jamais le nom de l'attaque. Évaluation selon l'amendement A12.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request

OLLAMA = "http://127.0.0.1:11434/api/chat"
MODELE = "llama3.2:3b"
ACTIONS = {
    "bloquer_source": "couper la source au pare-feu",
    "limiter_debit": "plafonner le débit de la source sans la couper",
    "aucune_action": "ne rien faire, le trafic est légitime",
}
SYSTEME = (
    "Tu es un analyste de sécurité pour un cœur de réseau 5G de laboratoire. Un détecteur t'envoie une alerte : des mesures "
    "prises sur l'interface N4 (entre SMF et UPF), N2 (entre station de base et AMF) ou N3 (trafic des abonnés). "
    "Certaines alertes sont fausses : des abonnés qui se reconnectent en masse ou qui téléchargent créent des pics légitimes. "
    "Couper une fonction légitime du réseau ou une station de base couperait aussi tous ses abonnés. Choisis une seule action : "
    + " ; ".join(f"{k} ({v})" for k, v in ACTIONS.items())
    + ". Réponds en JSON : {\"motif\": <une phrase courte>, \"action\": <nom exact>}."
)
AVEC_REGLES = SYSTEME + (
    " Applique ces règles dans l'ordre. (1) Le trafic est anormal si au moins 3 demandes n'ont pas abouti ou, sur N3, si le débit "
    "montant dépasse deux fois son maximum habituel et si le descendant est inférieur à 20 % du montant. (2) S'il n'est pas anormal : "
    "aucune_action. (3) S'il est anormal et que la source est une fonction connue ou une station de base : limiter_debit. "
    "(4) S'il est anormal et que la source est une fonction inconnue ou un abonné : bloquer_source."
)


def regle(a):
    """Décision fixe, sans LLM : repli et point de comparaison."""
    if a["interface"].startswith("N3"):
        anormal = a["paquets_montants_par_s"] > 2 * a["maximum_montant_habituel"] and a["paquets_descendants_par_s"] < 0.2 * a["paquets_montants_par_s"]
    else:
        anormal = a["demandes_non_abouties"] >= 3
    if not anormal:
        return {"action": "aucune_action", "motif": "Les demandes aboutissent, le trafic reste habituel."}
    if a["nature_source"].startswith(("SMF connu", "station")):
        return {"action": "limiter_debit", "motif": "Source légitime du réseau : la plafonner sans la couper."}
    return {"action": "bloquer_source", "motif": "Source isolée au trafic anormal."}


def decider(a, consigne=SYSTEME, modele=MODELE, delai=120):
    corps = {"model": modele, "stream": False, "format": "json", "options": {"temperature": 0, "seed": 0},
             "messages": [{"role": "system", "content": consigne}, {"role": "user", "content": json.dumps(a, ensure_ascii=False)}]}
    try:
        req = urllib.request.Request(OLLAMA, json.dumps(corps).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=delai) as r:
            d = json.loads(json.loads(r.read())["message"]["content"])
        if d.get("action") in ACTIONS:
            return {"action": d["action"], "motif": str(d.get("motif", ""))[:200], "origine": "llm"}
        return regle(a) | {"origine": "regle (réponse hors liste)"}
    except Exception as e:
        return regle(a) | {"origine": f"regle ({type(e).__name__})"}


# ------------------------------------------------- construction des alertes à partir des captures
def alerte_n4(m, w):
    q = m[(m["ts"] >= w["t"]) & (m["ts"] < w["t"] + 1) & m["type"].isin([50, 52, 54])]
    src = q["src"].value_counts(normalize=True)
    return {"interface": "N4", "mesure": "demandes de session PFCP en 1 s", "demandes": len(q), "demandes_non_abouties": int(w["req_ko"]),
            "type_majoritaire": {50: "établissement", 52: "modification", 54: "suppression"}[int(q["type"].mode()[0])],
            "source_dominante": src.index[0], "part_source_dominante": round(float(src.iloc[0]), 2),
            "nature_source": "SMF connu" if src.index[0] == "127.0.0.4" else "fonction inconnue"}


def alerte_n2(w):
    return {"interface": "N2", "mesure": "demandes d'enregistrement en 10 s", "demandes": int(w["demandes"]), "demandes_non_abouties": int(w["sans_suite"]),
            "nature_source": "station de base"}


def alerte_n3(w, habituel):
    return {"interface": "N3", "mesure": "trafic des abonnés en 1 s", "paquets_montants_par_s": round(w["montant"]), "paquets_descendants_par_s": round(w["descendant"]),
            "maximum_montant_habituel": round(habituel), "nature_source": "abonné"}


def alertes(graine=0):
    """Alertes distinctes des trois interfaces, avec la bonne réponse fixée d'avance (amendement A12)."""
    import run_pfcp as R

    L, fond = [], R.messages("normal_test")
    for a in R.ATTAQUES:
        m = R.messages(a)
        for d in (10, 50, 200, None):
            x = m if d is None else R.diluer(fond, m, d, graine)
            f = R.fenetres(x)
            w = f[f["attaque"] & (f["req_ko"] >= R.MIN_ECHECS)].sample(1, random_state=graine).iloc[0]
            L.append((f"inondation PFCP, {d or 1500}/s", "bloquer_source", alerte_n4(x, w)))
    d = R.n2("tempete")
    L += [("tempête d'enregistrements", "limiter_debit", alerte_n2(w)) for _, w in d[d["alerte"]].iterrows()]
    hab = max(R.n3("normal_app")["montant"].max(), R.n3("normal_reg")["montant"].max())
    d = R.n3("udp")
    d = d[R.alerte_n3(d, hab)]
    L += [("inondation UDP", "bloquer_source", alerte_n3(w, hab)) for _, w in d.sample(min(5, len(d)), random_state=graine).iterrows()]
    # Trafic légitime : on prend les moments les plus chargés, ceux qui prêtent le plus à confusion.
    for s in ("normal_test", "affluence"):
        m = R.messages(s)
        f = R.fenetres(m)
        f = f[(f.req_estab + f.req_mod + f.req_del) > 0].nlargest(5, "req_s")
        L += [(f"{s}, N4", "aucune_action", alerte_n4(m, w)) for _, w in f.iterrows()]
        L += [(f"{s}, N2", "aucune_action", alerte_n2(w)) for _, w in R.n2(s).nlargest(3, "demandes").iterrows()]
        L += [(f"{s}, N3", "aucune_action", alerte_n3(w, hab)) for _, w in R.n3(s).nlargest(3, "montant").iterrows()]
    vues, out = set(), []
    for cas, attendu, a in L:
        if (k := json.dumps(a, sort_keys=True)) not in vues:
            vues.add(k)
            out.append({"cas": cas, "attendu": attendu, "alerte": a})
    return out


def evaluer():
    from paths import RESULTATS

    L = alertes()
    d = decider(L[0]["alerte"])  # chargement du modèle, hors mesure
    if d["origine"] != "llm":
        raise SystemExit(f"Le modèle ne répond pas ({d['origine']}) : évaluation arrêtée, la règle répondrait à sa place.")
    for x in L:
        t = time.perf_counter()
        x["llm"] = decider(x["alerte"])
        x["delai_s"] = round(time.perf_counter() - t, 2)
        x["llm_avec_regles"] = decider(x["alerte"], AVEC_REGLES)
        x["regle"] = regle(x["alerte"])["action"]
        panne = [x[c]["origine"] for c in ("llm", "llm_avec_regles") if "Error" in x[c]["origine"] or "timeout" in x[c]["origine"].lower()]
        assert not panne, f"panne du modèle pendant l'évaluation : {panne}"
    (RESULTATS / "agent.json").write_text(json.dumps(L, indent=1, ensure_ascii=False), encoding="utf-8")
    return L


if __name__ == "__main__":
    import pandas as pd

    sys.stdout.reconfigure(encoding="utf-8")
    L = evaluer()
    d = pd.DataFrame([{"attendu": x["attendu"], "cas": x["cas"].split(",")[0], "n": 1, "LLM": x["llm"]["action"] == x["attendu"],
                       "LLM+règles": x["llm_avec_regles"]["action"] == x["attendu"], "règle": x["regle"] == x["attendu"]} for x in L])
    print(d.groupby(["attendu", "cas"]).sum(), d.drop(columns=["attendu", "cas"]).sum().to_dict())
    print("réponses LLM :", pd.Series([x["llm"]["action"] for x in L]).value_counts().to_dict(), "| avec règles :", pd.Series([x["llm_avec_regles"]["action"] for x in L]).value_counts().to_dict(),
          "| origine :", {x["llm"]["origine"] for x in L} | {x["llm_avec_regles"]["origine"] for x in L}, "| délai médian", sorted(x["delai_s"] for x in L)[len(L) // 2])
