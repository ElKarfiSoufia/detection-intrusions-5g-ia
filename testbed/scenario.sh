#!/bin/bash
# Joue les scénarios du testbed et capture l'interface N4 (UDP 8805) du côté UPF.
# Chaque scénario -> un pcap dans /home/dex/ids5g/cap. À lancer en root, testbed déjà « up ».
#   scenario.sh tout         : bénin, reconnexion massive, puis les 3 attaques
set -u
B=/home/dex/ids5g; C=ids5g; R=ids5gran
ICI="$(cd "$(dirname "$0")" && pwd)"
UPF=127.0.0.7            # serveur PFCP de l'UPF (interface N4, dans le cœur)
dansC(){ ip netns exec $C "$@"; }
dansR(){ ip netns exec $R "$@"; }

cap_demarre(){ # cap_demarre <nom> <filtre tcpdump>
  rm -f "$B/cap/$1.pcap"
  dansC tcpdump -i lo -w "$B/cap/$1.pcap" -U "$2" >/dev/null 2>&1 &
  sleep 1
}
cap_arrete(){ # on tue le tcpdump qui écrit CE fichier (pas le wrapper netns)
  pkill -f "tcpdump -i lo -w $B/cap/$1.pcap" 2>/dev/null; sleep 0.5; }

ue_pool(){ # ue_pool <n> : démarre n UE légitimes (IMSI provisionnés)
  dansR $B/UERANSIM/build/nr-ue -c $B/conf/ue.yaml -n "$1" >$B/log/ue_pool.out 2>&1 &
  echo $! > $B/cap/pool.pid
}
ue_pool_stop(){ kill "$(cat $B/cap/pool.pid 2>/dev/null)" 2>/dev/null; pkill -f "nr-ue -c $B/conf/ue.yaml" 2>/dev/null; sleep 1; }

benin(){ # trafic normal : UE en service + churn régulier (sessions qui vont et viennent)
  echo "[benin] 12 UE + churn, ~250 s"
  cap_demarre benin "udp port 8805"
  ue_pool 12; sleep 15
  for k in $(seq 1 18); do       # churn fréquent : suppressions/établissements répartis dans le temps
    pkill -f "nr-ue -c $B/conf/ue.yaml"; sleep 2; ue_pool 12; sleep 11
  done
  ue_pool_stop; cap_arrete benin
}

reconnexion(){ # négatif difficile : tout le monde se reconnecte d'un coup (légitime mais massif)
  echo "[reconnexion] rafales de reconnexions légitimes, ~140 s"
  cap_demarre reconnexion "udp port 8805"
  ue_pool 12; sleep 10
  for k in $(seq 1 8); do pkill -f "nr-ue -c $B/conf/ue.yaml"; sleep 1; ue_pool 12; sleep 15; done
  ue_pool_stop; cap_arrete reconnexion
}

attaque(){ # attaque <estab|del|mod> : inondation PFCP par un faux SMF, sur fond de trafic normal
  echo "[attaque_$1] inondation PFCP $1, 90 s"
  cap_demarre "attaque_$1" "udp port 8805"
  ue_pool 8; sleep 10
  dansC python3 "$ICI/attaque_pfcp.py" $UPF "$1" 70 1500
  sleep 5; ue_pool_stop; cap_arrete "attaque_$1"
}

tempete_enregistrements(){ # storm NGAP : UE non provisionnés qui tentent de s'enregistrer
  echo "[tempete] enregistrements d'UE inconnus, 60 s (capture N2/NGAP)"
  cap_demarre tempete "sctp port 38412"
  ue_pool 6; sleep 5                       # fond légitime
  for k in $(seq 1 6); do
    dansR $B/UERANSIM/build/nr-ue -c $B/conf/ue_faux.yaml -n 10 >/dev/null 2>&1 &
    sleep 7; pkill -f "nr-ue -c $B/conf/ue_faux.yaml"
  done
  ue_pool_stop; cap_arrete tempete
}

inondation_udp(){ # flood user-plane : un UE sature le lien montant
  echo "[udp] inondation UDP depuis un UE, 60 s (capture lien montant)"
  ue_pool 4; sleep 6
  TUN=$(dansR ip -o addr show | grep -o 'uesimtun[0-9]*' | head -1)
  cap_demarre udp "ip and not udp port 8805"
  dansR timeout 50 bash -c "cat /dev/zero | tr '\\0' 'X' | head -c 400000000 | timeout 45 ncat -u --send-only -w1 10.45.0.1 9 2>/dev/null || python3 '$ICI/flood_udp.py' $TUN" &
  sleep 55; ue_pool_stop; cap_arrete udp
}

# Nettoyage : tue tout tcpdump/attaque restant d'une exécution précédente.
pkill -f "tcpdump -i lo -w $B/cap" 2>/dev/null; pkill -f "attaque_pfcp.py" 2>/dev/null; sleep 1

case "${1:-tout}" in
  tout) benin; reconnexion; attaque estab; attaque del; attaque mod; tempete_enregistrements; inondation_udp ;;
  *) "$1" "${2:-}" ;;
esac
DEST="$ICI/../data/testbed"
mkdir -p "$DEST"; cp "$B/cap/"*.pcap "$DEST/" 2>/dev/null
ls -la "$B/cap/"*.pcap; echo "copiés vers le projet : $(ls "$DEST"/*.pcap 2>/dev/null | wc -l) pcap"
