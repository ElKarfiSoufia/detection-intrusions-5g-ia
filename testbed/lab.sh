#!/bin/bash
# Testbed 5G isolé : coeur Open5GS et radio UERANSIM dans deux espaces réseau dédiés.
# Usage (root, dans WSL) : lab.sh up | down | status
# Dossier de travail : $IDS5G_BASE (défaut : ~/ids5g), qui doit contenir UERANSIM compilé.
# N'écrit que dans ce dossier et n'arrête que ses propres processus.
B="${IDS5G_BASE:-$HOME/ids5g}"; C=ids5g; R=ids5gran
ICI="$(cd "$(dirname "$0")" && pwd)"
dans() { ip netns exec "$@"; }
lancer() { # lancer <espace> <nom> <commande...>
  local ns=$1 nom=$2; shift 2
  setsid ip netns exec "$ns" "$@" >"$B/log/$nom.out" 2>&1 </dev/null &
}
attendre() { # attendre <secondes> <commande de test...>
  local t=$(( $1 * 5 )); shift
  while [ $t -gt 0 ]; do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; t=$((t-1)); done; return 1
}

down() {
  for ns in $R $C; do
    ip netns pids $ns 2>/dev/null | xargs -r kill 2>/dev/null
  done
  sleep 1
  for ns in $R $C; do
    ip netns pids $ns 2>/dev/null | xargs -r kill -9 2>/dev/null
    ip netns del $ns 2>/dev/null
  done
  return 0
}

up() {
  down
  python3 "$ICI/conf.py" || exit 1
  rm -f $B/log/*.log $B/log/*.out
  ip netns add $C && ip netns add $R
  ip link add v-coeur netns $C type veth peer name v-radio netns $R
  dans $C ip addr add 10.99.0.1/24 dev v-coeur; dans $R ip addr add 10.99.0.2/24 dev v-radio
  dans $C ip link set lo up; dans $C ip link set v-coeur up
  dans $R ip link set lo up; dans $R ip link set v-radio up
  dans $C ip tuntap add name ogstun mode tun
  dans $C ip addr add 10.45.0.1/16 dev ogstun; dans $C ip link set ogstun up
  lancer $C mongod mongod --dbpath $B/db --bind_ip 127.0.0.1 --port 27017 --wiredTigerCacheSizeGB 0.25
  attendre 30 dans $C mongosh --quiet --eval 'db.runCommand({ping:1}).ok' || { echo "ECHEC mongod"; tail -3 $B/log/mongod.out; exit 1; }
  dans $C mongosh --quiet mongodb://127.0.0.1/open5gs $B/conf/abonnes.js
  for nf in nrf scp ausf udm udr pcf nssf bsf smf upf amf; do
    lancer $C $nf /usr/bin/open5gs-${nf}d -c $B/conf/$nf.yaml; sleep 0.4
  done
  attendre 15 grep -q "PFCP associated" $B/log/smf.log || echo "ATTENTION : pas d'association PFCP"
  lancer $R gnb $B/UERANSIM/build/nr-gnb -c $B/conf/gnb.yaml
  attendre 15 grep -q "NG Setup procedure is successful" $B/log/gnb.out || { echo "ECHEC gNB"; tail -5 $B/log/gnb.out; exit 1; }
  status
}

status() {
  echo "coeur : $(ip netns pids $C 2>/dev/null | wc -l) processus | radio : $(ip netns pids $R 2>/dev/null | wc -l)"
  for nf in nrf scp ausf udm udr pcf nssf bsf smf upf amf; do
    pgrep -f "open5gs-${nf}d -c $B/conf" >/dev/null || echo "  ARRET : $nf -> $(tail -1 $B/log/$nf.out)"
  done
  grep -h "PFCP associated" $B/log/smf.log | tail -1; grep -h "NG Setup" $B/log/gnb.out | tail -1
}

case "$1" in up) up ;; down) down; echo "testbed arrêté" ;; status) status ;; *) echo "usage: $0 up|down|status"; exit 2 ;; esac
