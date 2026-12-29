"""Génère les figures du rapport, en PDF vectoriel, lisibles en noir et blanc.

Palette validée (daltonisme + impression N&B) : bleu, orange, vert d'eau, avec en plus
des marqueurs/hachures pour ne pas dépendre de la couleur seule.
"""
from __future__ import annotations

import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from paths import FIGURES, PROC, RESULTATS

BLEU, ORANGE, AQUA, GRIS = "#257de0", "#f47230", "#00b894", "#9c9c9c"
plt.rcParams.update({"font.size": 10, "font.family": "DejaVu Sans", "axes.spines.top": False,
                     "axes.spines.right": False, "axes.grid": True, "grid.color": "#e7e7e7",
                     "grid.linewidth": 0.6, "figure.dpi": 120})


def _save(fig, nom):
    fig.tight_layout()
    fig.savefig(FIGURES / nom, bbox_inches="tight")
    plt.close(fig)
    print("écrit", nom)


def fig_archi():
    fig, ax = plt.subplots(figsize=(8.2, 3.6))
    ax.axis("off")
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 5)

    def boite(x, y, w, h, texte, c=BLEU):
        ax.add_patch(plt.Rectangle((x, y), w, h, fc="white", ec=c, lw=1.6, zorder=2))
        ax.text(x + w / 2, y + h / 2, texte, ha="center", va="center", fontsize=9, zorder=3)

    def fleche(x1, y1, x2, y2):
        ax.annotate("", (x2, y2), (x1, y1), arrowprops=dict(arrowstyle="-|>", color=GRIS, lw=1.4))

    boite(0.2, 3.5, 2.3, 1.1, "5G-NIDD\n(plan utilisateur)", AQUA)
    boite(0.2, 2.0, 2.3, 1.1, "PFCP public\n(plan contrôle)", AQUA)
    boite(0.2, 0.5, 2.3, 1.1, "Testbed\nOpen5GS+UERANSIM", ORANGE)
    boite(3.4, 3.4, 2.6, 1.2, "Supervisé\n(RF, XGBoost)", BLEU)
    boite(3.4, 1.9, 2.6, 1.1, "Autoencodeur\n(attaque inconnue)", BLEU)
    boite(3.4, 0.5, 2.6, 1.1, "Détecteur PCA\n(anomalie N4)", BLEU)
    boite(6.9, 2.0, 2.7, 1.6, "Agent IA local\n(LLM, liste fermée\nde contre-mesures)", ORANGE)
    for y in (4.05, 2.55):
        fleche(2.5, y, 3.4, y if y > 3 else 2.45)
    fleche(2.5, 1.05, 3.4, 1.05)
    fleche(2.5, 1.2, 3.4, 2.3)
    for y in (4.0, 2.45, 1.05):
        fleche(6.0, y if y < 3 else 4.0, 6.9, 2.8)
    fleche(8.2, 2.0, 8.2, 1.0)
    ax.text(8.25, 0.75, "réaction (lab)", ha="center", fontsize=8, color=GRIS)
    _save(fig, "fig_archi.pdf")


def fig_transfert():
    f = RESULTATS / "nidd.json"
    if not f.exists():
        return
    d = json.loads(f.read_text(encoding="utf-8"))
    modeles = ["rf", "xgb"]
    noms = {"rf": "Random Forest", "xgb": "XGBoost"}
    h1 = [d["H1_meme_station"][m]["f1_macro"] for m in modeles]
    h2 = [d["H2_transfert"][m]["f1_macro"] for m in modeles]
    e1 = [[d["H1_meme_station"][m]["f1_macro"] - d["H1_meme_station"][m]["f1_ic"][0] for m in modeles],
          [d["H1_meme_station"][m]["f1_ic"][1] - d["H1_meme_station"][m]["f1_macro"] for m in modeles]]
    e2 = [[d["H2_transfert"][m]["f1_macro"] - d["H2_transfert"][m]["f1_ic"][0] for m in modeles],
          [d["H2_transfert"][m]["f1_ic"][1] - d["H2_transfert"][m]["f1_macro"] for m in modeles]]
    x = np.arange(len(modeles))
    fig, ax = plt.subplots(figsize=(5.6, 3.6))
    ax.bar(x - 0.2, h1, 0.38, yerr=e1, capsize=3, color=BLEU, label="Même station (BS1→BS1)")
    ax.bar(x + 0.2, h2, 0.38, yerr=e2, capsize=3, color=ORANGE, hatch="//",
           edgecolor="white", label="Autre station (BS1→BS2)")
    for xi, (a, b) in enumerate(zip(h1, h2)):
        ax.text(xi - 0.2, a + 0.02, f"{a:.2f}".replace(".", ","), ha="center", fontsize=8)
        ax.text(xi + 0.2, b + 0.02, f"{b:.2f}".replace(".", ","), ha="center", fontsize=8)
    ax.axhline(0.80, ls="--", lw=1.2, color=GRIS)
    ax.text(len(modeles) - 0.5, 0.81, "seuil H2 = 0,80", fontsize=8, color=GRIS, ha="right")
    ax.set_xticks(x)
    ax.set_xticklabels([noms[m] for m in modeles])
    ax.set_ylabel("F1 macro")
    ax.set_ylim(0, 1.05)
    ax.legend(fontsize=8, loc="lower left")
    _save(fig, "fig_transfert.pdf")


def fig_inconnue():
    f = RESULTATS / "nidd.json"
    if not f.exists():
        return
    d = json.loads(f.read_text(encoding="utf-8"))["H3_inconnue"]
    par = d["par_attaque"]
    o = sorted(par.items(), key=lambda kv: kv[1]["rappel"])
    noms = [k for k, _ in o]
    rec = [v["rappel"] for _, v in o]
    fig, ax = plt.subplots(figsize=(6.2, 3.8))
    couleurs = [AQUA if r >= 0.5 else GRIS for r in rec]
    ax.barh(noms, rec, color=couleurs)
    for i, r in enumerate(rec):
        ax.text(r + 0.01, i, f"{r:.2f}".replace(".", ","), va="center", fontsize=8)
    ax.axvline(0.5, ls="--", lw=1.2, color=ORANGE)
    ax.text(0.5, len(noms) - 0.3, "rappel 0,5", color=ORANGE, fontsize=8, ha="center")
    ax.set_xlabel("Rappel (attaque retirée de l'entraînement)")
    ax.set_xlim(0, 1.05)
    _save(fig, "fig_inconnue.pdf")


def fig_testbed():
    import pfcp_features as pf
    tb = PROC.parent / "testbed"
    if not (tb / "benin.pcap").exists() or not (tb / "attaque_estab.pcap").exists():
        return
    b = pf.depuis_capture(str(tb / "benin.pcap"))
    a = pf.depuis_capture(str(tb / "attaque_estab.pcap"))
    if b.empty or a.empty:
        return
    from run_pfcp import DetecteurPCA
    V = pf.VARIABLES
    det = DetecteurPCA().fit(b[V].to_numpy("float32"))
    seuil = float(np.percentile(det.score(b[V].to_numpy("float32")), 95))
    # ligne de temps : 40 s de normal puis l'inondation
    bb = b.tail(40).reset_index(drop=True)
    aa = a[a.msg_s > 3 * b.msg_s.median()].reset_index(drop=True)
    msg = np.concatenate([bb.msg_s.to_numpy(), aa.msg_s.to_numpy()])
    sc = np.concatenate([det.score(bb[V].to_numpy("float32")), det.score(aa[V].to_numpy("float32"))])
    t = np.arange(len(msg))
    t0 = len(bb)
    fig, (a1, a2) = plt.subplots(2, 1, figsize=(7.0, 4.2), sharex=True)
    a1.plot(t, msg, color=BLEU, lw=1.8)
    a1.axvspan(t0, len(msg), color=ORANGE, alpha=0.08)
    a1.set_ylabel("messages PFCP / s")
    a1.set_yscale("log")
    a2.plot(t, sc, color=ORANGE, lw=1.8, marker="o", ms=3)
    a2.axhline(seuil, ls="--", lw=1.2, color=GRIS)
    a2.axvspan(t0, len(msg), color=ORANGE, alpha=0.08)
    a2.text(1, seuil * 1.3, "seuil d'anomalie", fontsize=8, color=GRIS)
    a2.annotate("début de l'inondation", (t0, sc.max() * 0.6), (t0 - 18, sc.max() * 0.8),
                fontsize=8, arrowprops=dict(arrowstyle="-|>", color=GRIS))
    a2.set_ylabel("score d'anomalie")
    a2.set_yscale("log")
    a2.set_xlabel("temps (fenêtres de 1 s)")
    _save(fig, "fig_testbed.pdf")


if __name__ == "__main__":
    fig_archi()
    fig_transfert()
    fig_inconnue()
    fig_testbed()
