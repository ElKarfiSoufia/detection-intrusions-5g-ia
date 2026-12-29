"""Contrôles rapides : extracteur PFCP, métriques, règle de triage, étiquettes. Lancer : pytest tests"""
import pathlib, sys

import numpy as np
import pytest

RACINE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "src"))
import agent, eval as E, ngap, nidd, paths, pfcp, run_pfcp


def test_extracteur_contre_scapy(tmp_path):
    """Notre lecteur PFCP doit retrouver ce que Scapy, bibliothèque indépendante, a écrit."""
    from scapy.all import IP, UDP, wrpcap
    from scapy.contrib.pfcp import PFCP, IE_Cause, PFCPHeartbeatRequest, PFCPSessionDeletionResponse
    f = str(tmp_path / "t.pcap")
    ip = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=8805, dport=8805)
    wrpcap(f, [ip / PFCP(version=1, S=0, seq=7) / PFCPHeartbeatRequest(),
               ip / PFCP(version=1, S=1, seid=99, seq=8) / PFCPSessionDeletionResponse(IE_list=[IE_Cause(cause=65)])], linktype=101)
    m = pfcp.table_messages(f)
    assert m["nom"].tolist() == ["hb_req", "del_rsp"] and m["seq"].tolist() == [7, 8]
    assert m["seid"].tolist() == [0, 99] and m["cause"].tolist() == [0, 65]


def test_metriques():
    r = E.resume([0, 0, 1, 1, 1], [0, 1, 1, 1, 0])
    assert r["fpr"] == .5 and r["rappel"] == pytest.approx(2 / 3)
    y = np.random.default_rng(0).integers(0, 2, 50000)
    bas, haut = E.ic_blocs(y, y)
    assert bas == haut == 1


def test_lecteur_ngap_contre_scapy(tmp_path):
    """Deux blocs SCTP dans un même paquet : une demande d'enregistrement, puis un contexte installé."""
    from scapy.all import IP, SCTP, SCTPChunkData, wrpcap
    f = str(tmp_path / "n.pcap")
    bloc = lambda octets: SCTPChunkData(proto_id=60, beginning=1, ending=1, data=octets)
    wrpcap(f, [IP(src="10.99.0.2", dst="10.99.0.1") / SCTP(sport=40000, dport=38412) / bloc(b"\x00\x0f\x40\x01") / bloc(b"\x20\x0e\x00\x01")], linktype=101)
    m = ngap.table_ngap(f)
    assert m[["nature", "procedure"]].values.tolist() == [["demande", "InitialUEMessage"], ["succes", "InitialContextSetup"]]
    assert ngap.enregistrements(m)["sans_suite"].tolist() == [0]


def test_wilson():
    w = run_pfcp.wilson(0, 29)
    assert w["taux"] == 0 and w["ic"][0] == 0 and w["ic"][1] == pytest.approx(.117, abs=.001)


def test_regle_de_triage():
    n4 = {"interface": "N4", "demandes_non_abouties": 1500, "nature_source": "SMF connu"}
    assert agent.regle(n4)["action"] == "limiter_debit"  # ne jamais couper le vrai SMF
    assert agent.regle(n4 | {"nature_source": "fonction inconnue"})["action"] == "bloquer_source"
    assert agent.regle(n4 | {"demandes_non_abouties": 2})["action"] == "aucune_action"
    assert agent.regle({"interface": "N2", "demandes_non_abouties": 40, "nature_source": "station de base"})["action"] == "limiter_debit"
    n3 = {"interface": "N3", "paquets_montants_par_s": 90000, "paquets_descendants_par_s": 10, "maximum_montant_habituel": 2000, "nature_source": "abonné"}
    assert agent.regle(n3)["action"] == "bloquer_source"
    assert agent.regle(n3 | {"paquets_descendants_par_s": 60000})["action"] == "aucune_action"  # échange dans les deux sens


@pytest.mark.skipif(not (paths.PROC / "nidd_BS1.parquet").exists(), reason="données non téléchargées")
def test_etiquettes_nidd():
    a, b = nidd.charger("BS1", corrige=False), nidd.charger("BS2")
    nidd.verifier_totaux(a, b)
    assert int(a["copie_bs2"].sum()) == 286197 == int((b["fichier"] == "UDPFlood2").sum())
    assert not nidd.charger("BS1")["copie_bs2"].any()
    assert not set(nidd.colonnes_X(a)) & (nidd.FUITES | set(nidd.HORODATAGE) | set(nidd.TOPOLOGIE))
    assert b.groupby("fichier")["IdleTime"].nunique().max() == 1  # c'est bien une date de session, pas une durée
