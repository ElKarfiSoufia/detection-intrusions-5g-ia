"""Agent de triage : à partir d'une alerte, choisit UNE contre-mesure dans une liste fermée.

Le LLM local (Ollama) propose, le programme valide : toute réponse hors liste retombe sur une
règle fixe. L'alerte ne contient que des mesures, jamais le nom de l'attaque, et les consignes
ne contiennent aucun exemple tiré des alertes de test.
"""
from __future__ import annotations

import json
import sys
import urllib.request

OLLAMA = "http://127.0.0.1:11434/api/chat"
MODELE = "llama3.2:3b"
ACTIONS = {
    "bloquer_source": "couper au pare-feu la source dominante",
    "limiter_debit": "plafonner le débit de signalisation",
    "aucune_action": "ne rien faire, le trafic est légitime",
}
SYSTEME = (
    "Tu es un analyste de sécurité pour un cœur de réseau 5G de laboratoire. Un détecteur t'envoie une alerte "
    "sur l'interface N4 (PFCP), sous forme de mesures sur une seconde. Une alerte peut être une fausse alerte : "
    "beaucoup d'abonnés qui se reconnectent produisent un pic de requêtes légitimes, que l'UPF accepte. "
    "Bloquer le SMF légitime couperait tout le réseau. Choisis une seule action parmi : "
    + " ; ".join(f"{k} ({v})" for k, v in ACTIONS.items())
    + ". Réponds en JSON : {\"motif\": <une phrase courte>, \"action\": <nom exact>}."
)

# Variante : les règles de décision sont écrites dans la consigne.
AVEC_REGLES = SYSTEME + (
    " Applique ces règles dans l'ordre : (1) si requetes_sans_reponse_favorable < 3, aucune_action ; "
    "(2) sinon, si source_est_le_smf_connu est vrai, limiter_debit ; (3) sinon, bloquer_source."
)


def alerte(messages, f):
    """Résumé chiffré d'une fenêtre d'une seconde (aucune étiquette)."""
    q = messages[messages["type"].isin([50, 52, 54])]
    src = q["src"].value_counts(normalize=True)
    return {"requetes_par_seconde": int(len(q)), "requetes_sans_reponse_favorable": int(f["req_ko"]),
            "source_dominante": src.index[0] if len(src) else None,
            "part_source_dominante": round(float(src.iloc[0]), 2) if len(src) else 0,
            "source_est_le_smf_connu": bool(len(src) and src.index[0] == "127.0.0.4")}


def regle(a):
    """Décision fixe, sans LLM : sert de repli et de point de comparaison."""
    if a["requetes_sans_reponse_favorable"] < 3:
        return {"action": "aucune_action", "motif": "Les requêtes sont acceptées par l'UPF."}
    if a["source_est_le_smf_connu"]:
        return {"action": "limiter_debit", "motif": "Source légitime : ne pas la couper."}
    return {"action": "bloquer_source", "motif": "Source inconnue dont les requêtes échouent."}


def decider(a, modele=MODELE, delai=120, consigne=SYSTEME):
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


def evaluer(n=12, graine=0):
    """Compare LLM et règle sur de vraies fenêtres : attaques, reconnexions et trafic normal."""
    import time

    import run_pfcp as R
    from paths import RESULTATS

    L = []
    for nom, attendu in (("attaque_estab", "bloquer_source"), ("attaque_del", "bloquer_source"),
                         ("attaque_mod", "bloquer_source"), ("reconnexion", "aucune_action"), ("benin", "aucune_action")):
        m = R.messages(nom)
        f = R.ajouter_echecs(R.pf.fenetres(m), m)
        f = f[f["attaque"]] if "attaque_" in nom else f[(f.req_estab + f.req_mod + f.req_del) > 0]
        k = n // 3 if "attaque_" in nom else n // 2
        for _, w in f.sample(n=k, random_state=graine).iterrows():
            a = alerte(m[(m.ts >= w.t) & (m.ts < w.t + 1)], w)
            t = time.perf_counter()
            d = decider(a)
            d2 = decider(a, consigne=AVEC_REGLES)
            L.append({"cas": nom, "attendu": attendu, "alerte": a, "llm": d, "llm_avec_regles": d2, "regle": regle(a)["action"],
                      "delai_s": round((time.perf_counter() - t) / 2, 2)})
    (RESULTATS / "agent.json").write_text(json.dumps(L, indent=1, ensure_ascii=False), encoding="utf-8")
    return L


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    L = evaluer()
    for cas in dict.fromkeys(x["cas"] for x in L):
        g = [x for x in L if x["cas"] == cas]
        print(f"{cas:14} n={len(g)} LLM juste {sum(x['llm']['action'] == x['attendu'] for x in g)}",
              f"LLM avec règles juste {sum(x['llm_avec_regles']['action'] == x['attendu'] for x in g)}",
              f"règle juste {sum(x['regle'] == x['attendu'] for x in g)}", {x["llm"]["action"] for x in g}, {x["llm"]["origine"] for x in g})
    print("délai médian s", sorted(x["delai_s"] for x in L)[len(L) // 2]); print(L[0]["alerte"], L[0]["llm"]); print(L[-8]["alerte"], L[-8]["llm"])
