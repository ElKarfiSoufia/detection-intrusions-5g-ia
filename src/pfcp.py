"""Extracteur PFCP (interface N4, UDP 8805) utilisé sur les captures publiques ET sur le testbed.

Un seul extracteur pour les deux sources : c'est la condition pour comparer
un modèle entraîné sur les données publiques à nos propres captures.
Les adresses IP et les ports sont lus, mais jamais donnés aux modèles.
"""
from __future__ import annotations

import gzip
import struct
from collections import namedtuple

import pandas as pd

PORT_PFCP = 8805
MSG = {
    1: "hb_req", 2: "hb_rsp", 5: "assoc_setup_req", 6: "assoc_setup_rsp",
    50: "estab_req", 51: "estab_rsp", 52: "mod_req", 53: "mod_rsp",
    54: "del_req", 55: "del_rsp", 56: "report_req", 57: "report_rsp",
}
IE_CAUSE, CAUSE_OK = 19, 1

Message = namedtuple("Message", "ts src dst type seid seq cause taille")


def lire_paquets(chemin):
    """Produit (horodatage, type_de_lien, octets) depuis un fichier pcap ou pcapng, compressé (.gz) ou non."""
    with (gzip.open if str(chemin).endswith(".gz") else open)(chemin, "rb") as f:
        d = f.read()
    magic = d[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _lire_pcapng(d)
        return
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    if magic not in formats:
        raise ValueError(f"format de capture inconnu : {chemin}")
    e, unite = formats[magic]
    lien = struct.unpack(e + "I", d[20:24])[0] & 0xFFFF
    entete, i, n = struct.Struct(e + "IIII"), 24, len(d)
    while i + 16 <= n:
        s, frac, cap, _ = entete.unpack_from(d, i)
        i += 16
        if i + cap > n:
            break
        yield s + frac * unite, lien, d[i:i + cap]
        i += cap


def _lire_pcapng(d):
    i, n, e, liens = 0, len(d), "<", []
    while i + 12 <= n:
        if d[i:i + 4] == b"\x0a\x0d\x0d\x0a":
            e = "<" if d[i + 8:i + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            liens = []
        typ, lon = struct.unpack_from(e + "II", d, i)
        if lon < 12 or i + lon > n:
            break
        if typ == 1:
            lien = struct.unpack_from(e + "H", d, i + 8)[0]
            resol, j = 1e-6, i + 16
            while j + 4 <= i + lon - 4:
                code, l = struct.unpack_from(e + "HH", d, j)
                if code == 0:
                    break
                if code == 9 and l:
                    v = d[j + 4]
                    resol = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                j += 4 + (l + 3) // 4 * 4
            liens.append((lien, resol))
        elif typ == 6:
            itf, haut, bas, cap = struct.unpack_from(e + "IIII", d, i + 8)
            lien, resol = liens[itf]
            yield ((haut << 32) | bas) * resol, lien, d[i + 28:i + 28 + cap]
        i += lon


def _debut_ipv4(lien, p):
    """Position de l'en-tête IPv4, ou -1 si le paquet n'est pas IPv4."""
    if lien == 1:
        t, i = p[12:14], 14
        while t in (b"\x81\x00", b"\x88\xa8"):
            t, i = p[i + 2:i + 4], i + 4
        return i if t == b"\x08\x00" else -1
    if lien == 113:
        return 16 if p[14:16] == b"\x08\x00" else -1
    if lien == 276:
        return 20 if p[0:2] == b"\x08\x00" else -1
    if lien in (12, 14, 101, 228):
        return 0 if p and p[0] >> 4 == 4 else -1
    return -1


def _cause(p, i, fin):
    """Valeur de l'élément « Cause » d'une réponse PFCP (0 si absent)."""
    while i + 4 <= fin:
        t, l = struct.unpack_from(">HH", p, i)
        if t == IE_CAUSE and l >= 1 and i + 4 < fin:
            return p[i + 4]
        i += 4 + l
    return 0


def lire_messages(chemin):
    """Liste des messages PFCP d'une capture, dans l'ordre d'arrivée."""
    out = []
    for ts, lien, p in lire_paquets(chemin):
        i = _debut_ipv4(lien, p)
        if i < 0 or len(p) < i + 28 or p[i + 9] != 17:
            continue
        if struct.unpack_from(">H", p, i + 6)[0] & 0x1FFF:
            continue  # fragment sans en-tête UDP
        u = i + (p[i] & 0x0F) * 4
        if len(p) < u + 16:
            continue
        sp, dp, lu = struct.unpack_from(">HHH", p, u)
        if PORT_PFCP not in (sp, dp):
            continue
        k, fin = u + 8, min(len(p), u + lu)
        if k + 8 > fin or p[k] >> 5 != 1:
            continue
        a_seid, typ = p[k] & 1, p[k + 1]
        if a_seid and k + 16 > fin:
            continue
        seid = struct.unpack_from(">Q", p, k + 4)[0] if a_seid else 0
        q = k + (12 if a_seid else 4)
        seq = int.from_bytes(p[q:q + 3], "big")
        cause = _cause(p, q + 4, fin) if typ in (51, 53, 55) else 0
        src = ".".join(map(str, p[i + 12:i + 16]))
        dst = ".".join(map(str, p[i + 16:i + 20]))
        out.append(Message(ts, src, dst, typ, seid, seq, cause, fin - k))
    return out


def table_messages(chemin):
    d = pd.DataFrame(lire_messages(chemin), columns=Message._fields)
    d["nom"] = d["type"].map(MSG).fillna("autre")
    return d
