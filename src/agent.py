"""Agent de triage : à partir d'une alerte, choisit UNE contre-mesure dans une liste fermée.

Le LLM local (Ollama) ne fait que proposer ; l'action est validée contre la liste fermée,
et toute sortie hors liste retombe sur « aucune_action ». L'agent n'agit que dans le lab.
"""
from __future__ import annotations

import json
import urllib.request

OLLAMA = "http://127.0.0.1:11434/api/chat"
MODELE = "llama3.2:3b"

ACTIONS = {
    "bloquer_source": "Bloque l'adresse source de l'alerte au pare-feu (faux SMF, UE abusif).",
    "limiter_debit": "Applique une limite de débit sur l'interface/source concernée.",
    "aucune_action": "Trafic jugé légitime (ex. montée de charge normale) : ne rien faire.",
}

SYSTEME = (
    "Tu es un agent de réponse aux incidents dans un cœur de réseau 5G de laboratoire. "
    "On te donne une alerte (plan concerné, type d'anomalie, mesures). "
    "Tu choisis EXACTEMENT une action dans la liste, et une seule.\n"
    "Actions possibles : " + "; ".join(f"{k} = {v}" for k, v in ACTIONS.items()) + ".\n"
    "Règles de décision :\n"
    "- anomalie = non  ->  aucune_action.\n"
    "- anomalie = oui ET une seule source domine (part_source_dominante > 0,8)  ->  bloquer_source.\n"
    "- anomalie = oui MAIS trafic réparti sur plusieurs sources  ->  limiter_debit.\n"
    "Exemples :\n"
    "  Alerte {\"anomalie\":\"oui\",\"type\":\"inondation_pfcp\",\"msg_s\":1500,"
    "\"part_source_dominante\":0.98} -> {\"action\":\"bloquer_source\","
    "\"motif\":\"Une seule source inonde l'UPF de messages PFCP.\"}\n"
    "  Alerte {\"anomalie\":\"non\",\"msg_s\":20,\"part_source_dominante\":0.1} -> "
    "{\"action\":\"aucune_action\",\"motif\":\"Débit normal, pas d'anomalie.\"}\n"
    "Réponds UNIQUEMENT en JSON strict : {\"action\": <nom>, \"motif\": <une phrase>}."
)


def _demander_llm(alerte: dict, modele=MODELE, timeout=40):
    corps = {
        "model": modele,
        "messages": [{"role": "system", "content": SYSTEME},
                     {"role": "user", "content": "Alerte : " + json.dumps(alerte, ensure_ascii=False)}],
        "stream": False, "format": "json", "options": {"temperature": 0},
    }
    req = urllib.request.Request(OLLAMA, data=json.dumps(corps).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        rep = json.loads(r.read())
    return json.loads(rep["messages"][-1]["content"] if "messages" in rep else rep["message"]["content"])


def _regle(alerte: dict) -> dict:
    """Repli déterministe si le LLM est indisponible ou répond hors liste."""
    if alerte.get("anomalie") == "non":
        return {"action": "aucune_action", "motif": "Aucune anomalie signalée."}
    if alerte.get("part_source_dominante", 0) > 0.8:
        return {"action": "bloquer_source", "motif": "Une seule source domine le trafic d'alerte."}
    return {"action": "limiter_debit", "motif": "Anomalie diffuse : limitation de débit préférée."}


def decider(alerte: dict, modele=MODELE) -> dict:
    """Retourne {action, motif, origine} ; action toujours dans la liste fermée."""
    try:
        d = _demander_llm(alerte, modele)
        action = str(d.get("action", "")).strip()
        if action in ACTIONS:
            return {"action": action, "motif": str(d.get("motif", ""))[:200], "origine": "llm"}
        secours = _regle(alerte)
        return secours | {"origine": "llm_hors_liste->regle"}
    except Exception as e:
        return _regle(alerte) | {"origine": f"regle ({type(e).__name__})"}


def disponible(modele=MODELE) -> bool:
    try:
        with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=5) as r:
            noms = [m["name"] for m in json.loads(r.read()).get("models", [])]
        return any(modele.split(":")[0] in n for n in noms)
    except Exception:
        return False


if __name__ == "__main__":
    for a in [
        {"plan": "controle", "anomalie": "oui", "type": "inondation_pfcp",
         "msg_s": 1500, "part_source_dominante": 0.98, "echecs_s": 0},
        {"plan": "controle", "anomalie": "oui", "type": "reconnexion_massive",
         "msg_s": 60, "part_source_dominante": 0.2, "echecs_s": 0},
        {"plan": "controle", "anomalie": "non", "msg_s": 20, "part_source_dominante": 0.1},
    ]:
        print(a.get("type", "benin"), "->", decider(a))
