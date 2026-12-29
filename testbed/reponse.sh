#!/bin/bash
# Réaction mesurée sur le banc d'essai. L'action est choisie par la règle de triage (src/agent.py) ;
# ce script reçoit seulement son nom, l'applique dans le lab et mesure l'effet.
#   reponse.sh <bloquer_source|limiter_debit|aucune_action>
# Affiche une ligne JSON ; exemple : reponse.sh bloquer_source >> results/reponse_mesures.jsonl
set -u
B="${IDS5G_BASE:-$HOME/ids5g}"; C=ids5g; R=ids5gran
ICI="$(cd "$(dirname "$0")" && pwd)"
UPF=127.0.0.7; ATT=127.0.0.44
ACTION="${1:-bloquer_source}"
dansC(){ ip netns exec $C "$@"; }
dansR(){ ip netns exec $R "$@"; }

joignables(){ # nombre d'UE dont le ping traverse le cœur
  local n=0 ok=0
  for t in $(dansR ip -o addr show | grep -o 'uesimtun[0-9]*' | sort -u); do
    n=$((n+1)); dansR ping -c2 -W1 -I "$t" 10.45.0.1 >/dev/null 2>&1 && ok=$((ok+1))
  done
  echo "$ok/$n"
}
# paquets d'attaque effectivement BLOQUÉS par la contre-mesure (compteur de la règle DROP)
bloques(){ dansC iptables -L INPUT -v -n -x 2>/dev/null | awk '/DROP/{s+=$1} END{print s+0}'; }

pkill -f "nr-ue -c $B/conf" 2>/dev/null; dansC iptables -F INPUT 2>/dev/null; sleep 1
dansR $B/UERANSIM/build/nr-ue -c $B/conf/ue.yaml -n 5 >$B/log/ue_rep.out 2>&1 &
sleep 10
ip netns exec $C python3 "$ICI/attaque_pfcp.py" $UPF estab 60 1500 $ATT >/dev/null 2>&1 &   # sans fonction intermédiaire : « kill » atteint bien le processus
AP=$!; sleep 6
UE_AV=$(joignables)

# réaction : application de l'action choisie par l'agent, uniquement dans le lab
case "$ACTION" in
  bloquer_source) dansC iptables -I INPUT -s $ATT -p udp --dport 8805 -j DROP ;;
  limiter_debit)  dansC iptables -I INPUT -s $ATT -p udp --dport 8805 -m limit --limit 20/s -j ACCEPT
                  dansC iptables -A INPUT -s $ATT -p udp --dport 8805 -j DROP ;;
esac
sleep 8
BL=$(bloques); UE_AP=$(joignables)
kill $AP 2>/dev/null; wait $AP 2>/dev/null; dansC iptables -F INPUT 2>/dev/null; pkill -f "nr-ue -c $B/conf" 2>/dev/null

printf '{"avant":{"ue_joignables":"%s"},"apres":{"ue_joignables":"%s","paquets_bloques_8s":%s}}\n' "$UE_AV" "$UE_AP" "$BL"
