"""Lecteur minimal de l'interface N2 : type de chaque message NGAP transporté par SCTP (port 38412).

On ne décode pas le contenu : l'octet 0 donne la nature du message (demande, succès, échec) et
l'octet 1 le code de procédure (3GPP TS 38.413). C'est suffisant pour compter les enregistrements.
"""
from __future__ import annotations

import struct

import pandas as pd

from pfcp import _debut_ipv4, lire_paquets

PORT, PPID_NGAP = 38412, 60
NATURE = {0x00: "demande", 0x20: "succes", 0x40: "echec"}
PROCEDURE = {15: "InitialUEMessage", 14: "InitialContextSetup", 46: "UplinkNASTransport", 4: "DownlinkNASTransport",
             41: "UEContextRelease", 42: "UEContextReleaseRequest", 21: "NGSetup", 29: "PDUSessionResourceSetup",
             28: "PDUSessionResourceRelease", 24: "Paging"}


def table_ngap(chemin):
    L = []
    for ts, lien, p in lire_paquets(chemin):
        i = _debut_ipv4(lien, p)
        if i < 0 or len(p) < i + 20 or p[i + 9] != 132:  # 132 = SCTP
            continue
        k = i + (p[i] & 15) * 4
        fin = min(len(p), i + struct.unpack_from(">H", p, i + 2)[0])
        if k + 12 > fin:
            continue
        vers_amf = struct.unpack_from(">H", p, k + 2)[0] == PORT
        k += 12
        while k + 4 <= fin:  # un paquet SCTP peut contenir plusieurs blocs
            typ, _, lon = struct.unpack_from(">BBH", p, k)
            if lon < 4:
                break
            if typ == 0 and lon >= 18 and k + 18 <= fin and struct.unpack_from(">I", p, k + 12)[0] == PPID_NGAP:
                L.append((ts, vers_amf, NATURE.get(p[k + 16], "?"), PROCEDURE.get(p[k + 17], str(p[k + 17]))))
            k += (lon + 3) // 4 * 4
    return pd.DataFrame(L, columns=["ts", "vers_amf", "nature", "procedure"])


def enregistrements(m, fenetre=10.0, t0=None):
    """Par fenêtre : demandes d'enregistrement et enregistrements menés à bien (contexte installé)."""
    t0 = m["ts"].min() if t0 is None else t0
    w = ((m["ts"] - t0) // fenetre).astype(int)
    dem = w[(m["procedure"] == "InitialUEMessage") & m["vers_amf"]].value_counts()
    ok = w[(m["procedure"] == "InitialContextSetup") & (m["nature"] == "succes")].value_counts()
    d = pd.DataFrame({"demandes": dem, "aboutis": ok}).reindex(range(int(w.max()) + 1)).fillna(0).astype(int)
    d["sans_suite"] = (d["demandes"] - d["aboutis"]).clip(lower=0)
    d["t"] = t0 + d.index * fenetre
    return d.rename_axis("w").reset_index()
