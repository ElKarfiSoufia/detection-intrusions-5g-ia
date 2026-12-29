"""Construit les fenêtres PFCP publiques (test de rappel externe) depuis les captures brutes.

Extrait les pcap UPF (point d'observation N4) des archives, en garde le plus grand segment
continu, et applique le même extracteur que pour le testbed. Vérifie aussi que les paquets
fabriqués par l'attaque du testbed sont relus à l'identique.
"""
from __future__ import annotations

import io
import re
import struct
import zipfile

import pandas as pd

import pfcp
import pfcp_features as pf
from paths import PROC, RAW

JOUR2ATTAQUE = {"20221005": "estab_flood", "20221013": "del_flood", "20221310": "del_flood",
                "20221101": "mod_drop_flood", "20221122": "mod_dupl_flood"}


def _pcaps_upf(dossier):
    for zp in sorted(dossier.glob("*Attack.zip")):
        z = zipfile.ZipFile(zp)
        for i in z.infolist():
            if re.search(r"/(20\d{6}).*/UPF\.pcap$", i.filename):
                jour = re.search(r"/(20\d{6})", i.filename).group(1)
                yield jour, z.read(i)


def _plus_grand_segment(d):
    seg = (d["t"].diff().fillna(0) > 120).cumsum()
    return d[seg == seg.value_counts().idxmax()].reset_index(drop=True)


def construire():
    out = []
    for jour, octets in _pcaps_upf(RAW / "pfcp"):
        tmp = PROC / f"_upf_{jour}.pcap"
        tmp.write_bytes(octets)
        d = pf.fenetres(pfcp.table_messages(str(tmp)))
        tmp.unlink()
        if d.empty:
            continue
        d = _plus_grand_segment(d)
        d["attaque"], d["jour"], d["source"] = JOUR2ATTAQUE.get(jour, jour), jour, "public"
        out.append(d)
    D = pd.concat(out, ignore_index=True)
    D.to_parquet(PROC / "pfcp_public_fenetres.parquet")
    return D


def test_aller_retour():
    """Un message fabriqué par l'attaque doit être relu comme estab/del/mod."""
    import sys
    sys.path.insert(0, str((PROC.parent.parent / "testbed")))
    import attaque_pfcp as A

    def ip_udp(p, src="10.99.0.250", dst="10.99.0.1"):
        import socket
        udp = struct.pack(">HHHH", 9999, 8805, 8 + len(p), 0) + p
        iph = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
        iph += socket.inet_aton(src) + socket.inet_aton(dst)
        return iph + udp

    buf = io.BytesIO()
    buf.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
    for i, t in enumerate([A.T_ESTAB, A.T_DEL, A.T_MOD], 1):
        p = ip_udp(A.construire(t, i, "10.99.0.250"))
        buf.write(struct.pack("<IIII", 0, 0, len(p), len(p)) + p)
    f = PROC / "_rt.pcap"
    f.write_bytes(buf.getvalue())
    types = set(pfcp.table_messages(str(f)).type)
    f.unlink()
    assert types == {50, 52, 54}, types
    return types


if __name__ == "__main__":
    print("aller-retour attaque -> extracteur :", sorted(test_aller_retour()), "OK")
    D = construire()
    print("fenêtres PFCP publiques :", len(D))
    print(D.groupby("attaque").agg(fenetres=("msg_s", "size"), msg_s_med=("msg_s", "median"),
                                   req_s_med=("req_s", "median")).round(1).to_string())
