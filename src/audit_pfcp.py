"""Audit du jeu 5GC PFCP : contenu réel des classes, plafond atteignable, refus dans les captures brutes."""
from __future__ import annotations

import io
import json
import re
import zipfile

import pandas as pd
from sklearn.ensemble import RandomForestClassifier

import pfcp
from paths import PROC, RAW, RESULTATS

IDENT = ["Unnamed: 0", "flow ID", "source IP", "destination IP", "source port", "destination port", "protocol", "Label"]


def tableaux():
    z = zipfile.ZipFile(RAW / "pfcp" / "Balanced PFCP APP Layer.zip")
    d = {}
    for n in z.namelist():
        if n.endswith(".csv"):
            t = pd.read_csv(io.BytesIO(z.read(n)))
            t.columns = t.columns.str.strip()
            d[(int(re.search(r"/(\d+)-sec", n).group(1)), "Training" in n)] = t
    return d


def principal():
    T, res = tableaux(), {"fenetres": {}}
    for s in sorted({k[0] for k in T}):
        tr, te = T[(s, True)], T[(s, False)]
        a = pd.concat([tr, te])
        nb = lambda k: a[f"PFCPSession{k}Request_counter"] + a[f"PFCPSession{k}Response_counter"]
        modif, suppr = nb("Modification"), nb("Deletion")
        vides = ((modif == 0) & a.Label.isin(["Mal_Mod", "Mal_Mod2"])) | ((suppr == 0) & (a.Label == "Mal_Del"))
        cible = a.Label.isin(["Mal_Mod", "Mal_Mod2", "Mal_Del"])
        X = [c for c in tr.columns if c not in IDENT]
        p = RandomForestClassifier(300, n_jobs=6, random_state=0).fit(tr[X], tr.Label).predict(te[X])
        trois = te.Label.isin(["Mal_Mod", "Mal_Mod2", "Mal_Del"]).to_numpy()
        res["fenetres"][s] = {"flux": len(a), "attaques_sans_message_attaque": float(vides.sum() / cible.sum()),
                              "modifications_classees_normal": int(modif[a.Label == "Normal"].sum()),
                              "exactitude_rf": float((p == te.Label).mean()),
                              "exactitude_rf_trois_classes": float((p == te.Label)[trois].mean()),
                              "exactitude_rf_deux_autres": float((p == te.Label)[~trois].mean())}
    res["captures"] = {}
    for zp in sorted((RAW / "pfcp").glob("*Attack.zip")):
        z = zipfile.ZipFile(zp)
        for i in z.infolist():
            if m := re.search(r"/(20\d{6}).*/UPF\.pcap$", i.filename):
                tmp = PROC / f"_audit_{m.group(1)}.pcap"
                tmp.write_bytes(z.read(i))
                d = pfcp.table_messages(str(tmp))
                tmp.unlink()
                c = d[d.type.isin([51, 53, 55])].cause
                res["captures"][m.group(1)] = {"requetes": int(d.type.isin([50, 52, 54]).sum()), "acceptees": int((c == 1).sum()),
                                               "refusees": int((c > 1).sum())}
    (RESULTATS / "audit_pfcp.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    return res


if __name__ == "__main__":
    r = principal()
    print(pd.DataFrame(r["fenetres"]).T.round(3).to_string()); print(r["captures"])
