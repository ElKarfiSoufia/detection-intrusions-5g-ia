"""Contrôles rapides : extracteur PFCP, métriques, règle de triage, étiquettes. Lancer : pytest tests"""
import pathlib, sys

import numpy as np
import pytest

RACINE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "src"))
import agent, eval as E, nidd, paths, pfcp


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


def test_regle_ne_coupe_jamais_le_smf():
    a = {"requetes_sans_reponse_favorable": 1500, "source_est_le_smf_connu": True}
    assert agent.regle(a)["action"] == "limiter_debit"
    assert agent.regle(a | {"source_est_le_smf_connu": False})["action"] == "bloquer_source"
    assert agent.regle(a | {"requetes_sans_reponse_favorable": 0})["action"] == "aucune_action"


@pytest.mark.skipif(not (paths.PROC / "nidd_BS1.parquet").exists(), reason="données non téléchargées")
def test_etiquettes_nidd():
    a, b = nidd.charger("BS1", corrige=False), nidd.charger("BS2")
    nidd.verifier_totaux(a, b)
    assert int(a["copie_bs2"].sum()) == 286197 == int((b["fichier"] == "UDPFlood2").sum())
    assert not nidd.charger("BS1")["copie_bs2"].any()
    assert not set(nidd.colonnes_X(a)) & nidd.FUITES
