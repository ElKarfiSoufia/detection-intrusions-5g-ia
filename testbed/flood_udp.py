#!/usr/bin/env python3
"""Inondation UDP du lien montant depuis un UE (plan utilisateur), via son interface tun.

Usage : flood_udp.py <interface_tun> [duree_s] [débit_cible_pps]
À lancer uniquement dans l'espace réseau radio du testbed.
"""
import socket
import sys
import time

CIBLE = ("10.45.0.1", 9)  # passerelle du réseau de données, port « discard »


def main():
    tun = sys.argv[1]
    duree = float(sys.argv[2]) if len(sys.argv) > 2 else 45.0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, tun.encode())
    except OSError:
        pass
    charge = b"X" * 1200
    fin, n = time.time() + duree, 0
    while time.time() < fin:
        try:
            s.sendto(charge, CIBLE)
            n += 1
        except OSError:
            time.sleep(0.001)
    print(f"udp flood: {n} paquets en {duree:.0f} s ({n / duree:.0f} pps)")


if __name__ == "__main__":
    main()
