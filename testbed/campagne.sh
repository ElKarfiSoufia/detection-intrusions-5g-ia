#!/bin/bash
# Campagne de mesures : sessions légitimes séparées (apprentissage, réglage, test), affluence légitime,
# puis reprise de la tempête d'enregistrements et de l'inondation UDP avec la bonne interface.
# Trois points d'observation par session : N4 (lo, PFCP), N2 (v-coeur, NGAP) et compteurs N3 (v-coeur).
# Usage (root, WSL) : campagne.sh initiale | confirmation
set -u
B="${IDS5G_BASE:-$HOME/ids5g}"; export IDS5G_BASE="$B"; C=ids5g; R=ids5gran; UE=$B/UERANSIM/build/nr-ue
ICI="$(cd "$(dirname "$0")" && pwd)"; DEST="$ICI/../data/testbed"
nsC="ip netns exec $C"; nsR="ip netns exec $R"
declare -a CAP=()

debut() { # debut <nom> : lance les trois observations
  CAP=()
  $nsC tcpdump -i lo -U -w "$B/cap/$1.n4.pcap" "udp port 8805" >/dev/null 2>&1 & CAP+=($!)
  $nsC tcpdump -i v-coeur -U -w "$B/cap/$1.n2.pcap" "sctp port 38412" >/dev/null 2>&1 & CAP+=($!)
  $nsC bash -c 's=/sys/class/net/v-coeur/statistics; echo t,rx_paquets,rx_octets,tx_paquets,tx_octets
    while :; do echo "$(date +%s.%N),$(<$s/rx_packets),$(<$s/rx_bytes),$(<$s/tx_packets),$(<$s/tx_bytes)"; sleep 1; done' > "$B/cap/$1.n3.csv" & CAP+=($!)
  sleep 2; echo "[$1] $(date +%T)"
}
fin() { sleep 2; kill "${CAP[@]}" 2>/dev/null; wait "${CAP[@]}" 2>/dev/null; gzip -f "$B/cap/$1".n[24].pcap; cp "$B/cap/$1".n* "$DEST/"; }

groupe() { # groupe <premier IMSI> <fin epoch> <graine> : abonnés qui arrivent, naviguent et repartent
  RANDOM=$3
  while [ "$(date +%s)" -lt "$2" ]; do
    ip netns exec $R $UE -c $B/conf/ue.yaml -i "imsi-0010100000$(printf %05d "$1")" -n $((RANDOM % 8 + 2)) >/dev/null 2>&1 & local p=$!
    sleep 5
    local t; t=$($nsR ip -o -4 addr show | awk '/uesimtun/{print $2}' | shuf -n1)
    if [ -n "$t" ]; then
      if [ $((RANDOM % 2)) = 0 ]; then $nsR timeout 15 curl -s --interface "$t" --limit-rate 6M -o /dev/null http://10.45.0.1:8000/fichier &
      else $nsR timeout 15 ping -q -i 0.05 -s 900 -I "$t" 10.45.0.1 >/dev/null 2>&1 & fi
    fi
    sleep $((RANDOM % 22 + 6)); kill $p 2>/dev/null; wait $p 2>/dev/null; sleep $((RANDOM % 5 + 1))
  done
}
normal() { # normal <nom> <durée> <graine>
  debut "$1"; local f=$(( $(date +%s) + $2 ))
  groupe 1 $f $3 & local a=$!; groupe 16 $f $(($3 + 1)) & local b=$!; groupe 31 $f $(($3 + 2)) & local c=$!
  wait $a $b $c; fin "$1"
}
affluence() { # affluence <nom> : tous les abonnés se reconnectent en même temps, plusieurs fois
  debut "$1"
  for _ in 1 2 3 4 5 6 7; do
    ip netns exec $R $UE -c $B/conf/ue.yaml -n 40 >/dev/null 2>&1 & local p=$!; sleep 14; kill $p; wait $p 2>/dev/null; sleep 3
  done; fin "$1"
}
echecs() { # echecs <nom> <durée> <graine> : activité normale et deux téléphones mal configurés, refusés par le réseau
  local f=$(( $(date +%s) + $2 ))
  ( while [ "$(date +%s)" -lt "$f" ]; do sleep 6; timeout 12 ip netns exec $R $UE -c $B/conf/ue_faux.yaml -n 2 >/dev/null 2>&1; done ) &
  normal "$1" "$2" "$3"
}
tempete() { # tempete <nom> <graine> : abonnés inconnus du réseau, sur fond d'activité normale
  debut "$1"; local f=$(( $(date +%s) + 75 )); groupe 1 $f "$2" & local g=$!; sleep 12; date +%s.%N > "$DEST/$1.debut"
  for _ in 1 2 3 4 5; do ip netns exec $R $UE -c $B/conf/ue_faux.yaml -n 25 >/dev/null 2>&1 & local p=$!; sleep 9; kill $p; wait $p 2>/dev/null; done
  date +%s.%N > "$DEST/$1.fin"; wait $g; fin "$1"
}
udp() { # udp <nom> <graine> : un abonné légitime inonde le lien montant pendant 12 s
  debut "$1"; local f=$(( $(date +%s) + 45 )); groupe 1 $f "$2" & local g=$!
  ip netns exec $R $UE -c $B/conf/ue.yaml -i imsi-001010000000050 -n 1 > $B/log/ue50.out 2>&1 & local p=$!; sleep 12
  local t; t=$(grep -o 'uesimtun[0-9]*' $B/log/ue50.out | head -1); echo "interface de l'abonné : $t"; date +%s.%N > "$DEST/$1.debut"
  $nsR python3 "$ICI/flood_udp.py" "$t" 12; date +%s.%N > "$DEST/$1.fin"; wait $g; kill $p; wait $p 2>/dev/null; fin "$1"
}

mkdir -p "$DEST"; bash "$ICI/lab.sh" up || exit 1; rm -f $B/cap/*
mkdir -p $B/www; head -c 60000000 /dev/urandom > $B/www/fichier
$nsC python3 -m http.server 8000 --bind 10.45.0.1 --directory $B/www >/dev/null 2>&1 & WEB=$!
case "${1:-confirmation}" in
  initiale) normal normal_app 330 11; normal normal_reg 240 21; normal normal_test 330 31; affluence affluence; tempete tempete 91; udp udp 92 ;;
  confirmation) normal normal_test2 330 41; affluence affluence2; echecs echecs2 240 51
    for i in 2 3 4; do tempete tempete$i $((60 + i)); udp udp$i $((70 + i)); done ;;
esac
kill $WEB; cp "$B/log/amf.log" "$DEST/amf.log"; bash "$ICI/lab.sh" status; bash "$ICI/lab.sh" down
rm -f $B/www/fichier $B/log/* $B/cap/*; ls -la "$DEST"
