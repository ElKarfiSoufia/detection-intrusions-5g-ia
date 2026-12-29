"""Génère les configurations du testbed dans un dossier à part (lecture seule sur /etc/open5gs)."""
import copy
import json
import os
import pathlib
import sys

import yaml

BASE = pathlib.Path(os.environ.get("IDS5G_BASE", pathlib.Path.home() / "ids5g"))
CONF, LOG = BASE / "conf", BASE / "log"
COEUR, RADIO = "10.99.0.1", "10.99.0.2"
NFS = ["nrf", "scp", "ausf", "udm", "udr", "pcf", "nssf", "bsf", "smf", "upf", "amf"]
# Clés de test publiques fournies avec UERANSIM : aucun abonné réel.
KI, OPC = "465B5CE8B199B49FAA5F0A2EE238A6BC", "E8ED289DEBA952E4283B54E88E6183CA"
N_ABONNES = 60


def open5gs():
    for nf in NFS:
        c = yaml.safe_load(open(f"/etc/open5gs/{nf}.yaml"))
        c["logger"] = {"file": {"path": str(LOG / f"{nf}.log")}, "level": "info"}
        if nf == "amf":
            c["amf"]["ngap"]["server"] = [{"address": COEUR}]
        if nf == "upf":
            c["upf"]["gtpu"]["server"] = [{"address": COEUR}]
        # PLMN avec zéros de tête : à garder en texte, sinon YAML lit « 1 »
        texte = yaml.safe_dump(corriger_plmn(copy.deepcopy(c)), sort_keys=False)
        (CONF / f"{nf}.yaml").write_text(texte)


def corriger_plmn(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "mcc":
                o[k] = f"{int(str(v)):03d}"
            elif k == "mnc":
                o[k] = f"{int(str(v)):02d}"
            else:
                corriger_plmn(v)
    elif isinstance(o, list):
        for v in o:
            corriger_plmn(v)
    return o


def ueransim():
    src = BASE / "UERANSIM/config"
    g = yaml.safe_load(open(src / "open5gs-gnb.yaml"))
    g.update(mcc="001", mnc="01", tac=7, linkIp=RADIO, ngapIp=RADIO, gtpIp=RADIO,
             amfConfigs=[{"address": COEUR, "port": 38412}])
    (CONF / "gnb.yaml").write_text(yaml.safe_dump(g, sort_keys=False))
    u = yaml.safe_load(open(src / "open5gs-ue.yaml"))
    u.update(supi="imsi-001010000000001", mcc="001", mnc="01", key=KI, op=OPC, gnbSearchList=[RADIO])
    (CONF / "ue.yaml").write_text(yaml.safe_dump(u, sort_keys=False))
    # UE inconnu du réseau (IMSI non enregistré) pour la tempête d'enregistrements
    u["supi"] = "imsi-001010000900001"
    (CONF / "ue_faux.yaml").write_text(yaml.safe_dump(u, sort_keys=False))


def abonnes():
    def un(i):
        q = {"index": 9, "arp": {"priority_level": 8, "pre_emption_capability": 1, "pre_emption_vulnerability": 2}}
        a = {s: {"value": 1000000000, "unit": 0} for s in ("downlink", "uplink")}
        return {"schema_version": 1, "imsi": f"0010100000{i:05d}", "msisdn": [], "imeisv": [], "mme_host": [],
                "mm_realm": [], "purge_flag": [], "access_restriction_data": 32, "subscriber_status": 0,
                "operator_determined_barring": 0, "network_access_mode": 0, "subscribed_rau_tau_timer": 12,
                "slice": [{"sst": 1, "default_indicator": True,
                           "session": [{"name": "internet", "type": 1, "qos": q, "ambr": a, "pcc_rule": []}]}],
                "ambr": a, "security": {"k": KI, "amf": "8000", "op": None, "opc": OPC}, "__v": 0}
    docs = json.dumps([un(i) for i in range(1, N_ABONNES + 1)])
    js = ("function n(o){for(const k in o){const v=o[k];if(typeof v==='number')o[k]=(v>2147483647)?Long(String(v)):Int32(v);"
          "else if(v&&typeof v==='object')n(v)}return o}\n"
          f"db.subscribers.deleteMany({{}});db.subscribers.insertMany({docs}.map(n));"
          "db.subscribers.createIndex({imsi:1},{unique:true});print('abonnes',db.subscribers.countDocuments())\n")
    (CONF / "abonnes.js").write_text(js)


if __name__ == "__main__":
    for d in (CONF, LOG, BASE / "db", BASE / "cap"):
        d.mkdir(parents=True, exist_ok=True)
    open5gs(), ueransim(), abonnes()
    print("configurations écrites dans", CONF, file=sys.stderr)
