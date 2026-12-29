#!/bin/bash
# Boucle détection -> décision (agent) -> réaction, mesurée service avant/après.
# Scénario : inondation PFCP, on mesure le service UE, l'agent choisit, on applique, on remesure.
# À lancer en root, testbed « up », après la suite de scénarios. Écrit results/reponse.json.
set -u
B=/home/dex/ids5g; C=ids5g; R=ids5gran
ICI="$(cd "$(dirname "$0")" && pwd)"
PROJ="$ICI/.."
VENV="/mnt/c/Users/AdminFix/Desktop/Projet Sécurité des réseaux émergents/.venv/Scripts/python.exe"
UPF=127.0.0.7; ATT=127.0.0.44
dansC(){ ip netns exec $C "$@"; }
dansR(){ ip netns exec $R "$@"; }

# service : taux d'UE joignables (ping) et débit PFCP reçu par l'UPF (msg/s sur 5 s)
mesure_service(){
  local n=0 ok=0
  for t in $(dansR ip -o addr show | grep -o 'uesimtun[0-9]*'); do
    n=$((n+1)); dansR ping -c2 -W1 -I "$t" 10.45.0.1 >/dev/null 2>&1 && ok=$((ok+1))
  done
  local pf=$(dansC timeout 5 tcpdump -i lo -c 100000 "udp port 8805 and src host $ATT" 2>/dev/null | wc -l)
  echo "{\"ue_total\":$n,\"ue_joignables\":$ok,\"pfcp_attaque_msg_5s\":$pf}"
}

dansR $B/UERANSIM/build/nr-ue -c $B/conf/ue.yaml -n 5 >$B/log/ue_rep.out 2>&1 &
sleep 10
# fond d'attaque continu pendant la mesure
dansC python3 "$ICI/attaque_pfcp.py" $UPF estab 60 1500 $ATT >/dev/null 2>&1 &
AP=$!; sleep 6
AVANT=$(mesure_service)

# alerte -> agent (LLM local, liste fermée)
ALERTE="{\"plan\":\"controle\",\"anomalie\":\"oui\",\"type\":\"inondation_pfcp\",\"msg_s\":1500,\"part_source_dominante\":0.98,\"source\":\"$ATT\"}"
DEC=$(PYTHONPATH="$PROJ/src" "$VENV" -c "import json,agent;print(json.dumps(agent.decider(json.loads('$ALERTE'))))" 2>/dev/null)
ACTION=$(echo "$DEC" | sed -n 's/.*"action": *"\([^"]*\)".*/\1/p')

# réaction : application de l'action choisie, uniquement dans le lab
case "$ACTION" in
  bloquer_source) dansC iptables -I INPUT -s $ATT -p udp --dport 8805 -j DROP ;;
  limiter_debit)  dansC iptables -I INPUT -s $ATT -p udp --dport 8805 -m limit --limit 20/s -j ACCEPT
                  dansC iptables -A INPUT -s $ATT -p udp --dport 8805 -j DROP ;;
esac
sleep 6
APRES=$(mesure_service)
kill $AP 2>/dev/null; dansC iptables -F INPUT 2>/dev/null
pkill -f "nr-ue -c $B/conf/ue.yaml" 2>/dev/null

printf '{"decision":%s,"avant":%s,"apres":%s}\n' "$DEC" "$AVANT" "$APRES" | tee "$PROJ/results/reponse.json"
