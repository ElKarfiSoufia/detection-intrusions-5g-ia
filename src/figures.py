"""Génère les figures du rapport en PDF vectoriel, lisibles en noir et blanc.

Palette validée (daltonisme) : bleu, orange, vert d'eau ; hachures ou marqueurs en plus de la couleur.
"""
from __future__ import annotations

import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from paths import CODE, RESULTATS

BLEU, ORANGE, AQUA, GRIS, ENCRE = "#257de0", "#f47230", "#00b894", "#666666", "#191919"
SORTIE = CODE / "rapport" / "figures"
SORTIE.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.size": 9.5, "font.family": "DejaVu Sans", "axes.spines.top": False, "axes.spines.right": False,
                     "axes.edgecolor": "#c2c2c2", "xtick.color": GRIS, "ytick.color": GRIS, "axes.labelcolor": GRIS,
                     "grid.color": "#e7e7e7", "grid.linewidth": 0.7, "axes.axisbelow": True, "pdf.fonttype": 42})
NOMS = {"HTTPFlood": "Inondation HTTP", "ICMPFlood": "Inondation ICMP", "SYNFlood": "Inondation SYN", "UDPFlood": "Inondation UDP",
        "SlowrateDoS": "DoS lent", "SYNScan": "Balayage SYN", "TCPConnectScan": "Balayage TCP Connect", "UDPScan": "Balayage UDP"}
fr = lambda x, d=2: f"{x:.{d}f}".replace(".", ",")
virgule = plt.FuncFormatter(lambda x, _: f"{x:g}".replace(".", ","))


def lire(nom):
    return json.loads((RESULTATS / nom).read_text(encoding="utf-8"))


def sauver(fig, nom):
    fig.tight_layout()
    fig.savefig(SORTIE / nom, bbox_inches="tight")
    plt.close(fig)


def architecture():
    fig, ax = plt.subplots(figsize=(8.4, 3.3))
    ax.axis("off"); ax.set_xlim(0, 10.6); ax.set_ylim(0, 4.4)

    def boite(x, y, l, h, t, c):
        ax.add_patch(plt.Rectangle((x, y), l, h, fc="white", ec=c, lw=1.6))
        ax.text(x + l / 2, y + h / 2, t, ha="center", va="center", fontsize=8.6, color=ENCRE, linespacing=1.35)

    def fleche(a, b):
        ax.annotate("", b, a, arrowprops=dict(arrowstyle="-|>", color=GRIS, lw=1.3, shrinkA=0, shrinkB=0))

    for y, t in ((3.9, "PLAN UTILISATEUR"), (1.85, "PLAN DE CONTRÔLE")):
        ax.text(0, y + .22, t, fontsize=7.6, color=GRIS, weight="bold")
    boite(0, 2.75, 2.3, 1.1, "Flux 5G-NIDD\nstations BS1 et BS2", AQUA)
    boite(3.1, 2.75, 3.1, 1.1, "RF, XGBoost : attaques connues\nautoencodeur : inconnues", BLEU)
    boite(0, .95, 2.3, .75, "Captures PFCP\npubliques", AQUA)
    boite(0, .05, 2.3, .75, "Testbed Open5GS\n+ UERANSIM", AQUA)
    boite(3.1, .35, 3.1, 1.1, "Extracteur PFCP commun\ndétecteur PCA + règle simple", BLEU)
    boite(7.1, 1.5, 3.4, 1.35, "Triage de l'alerte\nrègle fixe ou LLM local,\nliste fermée d'actions", ORANGE)
    fleche((2.3, 3.3), (3.1, 3.3)); fleche((2.3, 1.32), (3.1, 1.05)); fleche((2.3, .42), (3.1, .75))
    fleche((6.2, 3.3), (7.1, 2.5)); fleche((6.2, .9), (7.1, 1.85)); fleche((8.8, 1.5), (8.8, .72))
    ax.text(8.8, .45, "pare-feu du testbed", ha="center", fontsize=8.4, color=GRIS)
    sauver(fig, "fig_archi.pdf")


def transfert():
    p, c = lire("nidd_publie.json"), lire("nidd_corrige.json")
    M = [("seuil", "Seuil simple"), ("rf", "Random Forest"), ("xgb", "XGBoost")]
    S = [("Même station (étiquettes corrigées)", c["H1"], BLEU, ""), ("Autre station, étiquettes publiées", p["H2"], ORANGE, "////"),
         ("Autre station, étiquettes corrigées", c["H2"], AQUA, "")]
    fig, ax = plt.subplots(figsize=(7.2, 3.3))
    for i, (nom, d, coul, hach) in enumerate(S):
        v = np.array([d[m]["f1_macro"] for m, _ in M]); ic = np.array([d[m]["f1_ic"] for m, _ in M])
        x = np.arange(3) + (i - 1) * .27
        ax.bar(x, v, .25, color=coul, hatch=hach, edgecolor="white", linewidth=0, label=nom,
               yerr=np.clip([v - ic[:, 0], ic[:, 1] - v], 0, None), error_kw=dict(lw=1, ecolor=ENCRE, capsize=2.5))
        for a, b, h in zip(x, v, ic[:, 1]):
            ax.text(a, max(b, h) + .02, fr(b), ha="center", fontsize=8.4, color=ENCRE)
    ax.axhline(.8, color=GRIS, lw=1.2, ls=(0, (6, 4)), zorder=0); ax.text(2.52, .8, "critère\nH2 : 0,80", fontsize=8, color=GRIS, va="center")
    ax.set_xticks(range(3), [n for _, n in M]); ax.set_ylabel("F1 macro"); ax.set_xlim(-.5, 2.5); ax.set_ylim(0, 1.12); ax.yaxis.set_major_formatter(virgule); ax.grid(axis="y")
    ax.legend(frameon=False, fontsize=8.2, ncol=1, loc="upper center", bbox_to_anchor=(.5, 1.33))
    sauver(fig, "fig_transfert.pdf")


def inconnue():
    p, c = lire("nidd_publie.json")["H3"], lire("nidd_corrige.json")["H3"]
    o = sorted(c["bs1"], key=lambda a: c["bs1"][a]["moy"])
    fig, ax = plt.subplots(figsize=(6.6, 3.2)); y = np.arange(len(o))
    v = np.array([c["bs1"][a]["moy"] for a in o]); lo = np.array([c["bs1"][a]["min"] for a in o]); hi = np.array([c["bs1"][a]["max"] for a in o])
    ax.barh(y, v, .55, color=BLEU, label="étiquettes corrigées (moyenne de 5 essais, étendue)", xerr=[v - lo, hi - v], error_kw=dict(lw=1, ecolor=ENCRE, capsize=2.5))
    ax.plot([p["bs1"][a]["moy"] for a in o], y, "D", ms=6, mfc="white", mec=ORANGE, mew=1.6, label="étiquettes publiées", zorder=5)
    for i, a in enumerate(v): ax.text(1.07, i, fr(a), va="center", fontsize=8.4, color=ENCRE)
    ax.text(1.07, len(o) - .35, "corrigé", fontsize=7.6, color=GRIS)
    ax.axvline(.5, color=GRIS, lw=1.2, ls=(0, (6, 4)))
    ax.set_yticks(y, [NOMS[a] for a in o]); ax.set_xlim(0, 1.18); ax.set_xticks(np.arange(0, 1.01, .2)); ax.xaxis.set_major_formatter(virgule); ax.set_xlabel("Rappel (trait : critère H3, 0,5)"); ax.grid(axis="x")
    ax.legend(frameon=False, fontsize=8.2, loc="upper center", bbox_to_anchor=(.42, 1.2), ncol=2)
    sauver(fig, "fig_inconnue.pdf")


def debit_faible():
    r = lire("pfcp.json"); d = {int(k): v for k, v in r["dilution"].items()}; x = sorted(d)
    fig, ax = plt.subplots(figsize=(5.8, 2.7))
    for k, n, coul, m in (("pca", "Détecteur PCA", BLEU, "o"), ("regle", "Règle simple", ORANGE, "s")):
        ax.plot(x, [d[i][k] for i in x], color=coul, lw=2, marker=m, ms=6, mec="white", mew=1, label=n)
    ax.set_xscale("log"); ax.set_xticks(x, [str(i) for i in x]); ax.minorticks_off(); ax.set_ylim(0, 1.06); ax.yaxis.set_major_formatter(virgule)
    ax.set_xlabel("Débit de l'attaque (requêtes par seconde, échelle log)"); ax.set_ylabel("Part des secondes\nd'attaque détectées"); ax.grid(axis="y")
    ax.legend(frameon=False, fontsize=8.4, loc="lower right")
    sauver(fig, "fig_debit.pdf")


def testbed():
    r = lire("pfcp.json"); s = r["serie"]; t, m, sc, a = (np.array(s[k]) for k in ("t", "msg_s", "score", "attaque"))
    d0, d1 = t[a].min(), t[a].max() + 1
    fig, (h, b) = plt.subplots(2, 1, figsize=(6.8, 3.6), sharex=True)
    for ax, v, coul in ((h, m, BLEU), (b, sc, ORANGE)):
        ax.axvspan(d0, d1, color="#efefef", lw=0); ax.plot(t, v, color=coul, lw=1.8, marker="o", ms=3); ax.set_yscale("log"); ax.grid(axis="y")
    h.set_ylabel("Messages\nPFCP / s"); b.set_ylabel("Score\nd'anomalie"); b.set_xlabel("Temps (s)")
    h.text((d0 + d1) / 2, m.max() * .28, "inondation en cours", ha="center", fontsize=8.6, color=GRIS)
    b.axhline(r["seuil"], color=GRIS, lw=1.3, ls=(0, (6, 4))); b.text(d1 - 1, r["seuil"] * 1.9, f"seuil {fr(r['seuil'], 3)}", ha="right", fontsize=8.4, color=GRIS)
    sauver(fig, "fig_testbed.pdf")


if __name__ == "__main__":
    for f in (architecture, transfert, inconnue, debit_faible, testbed):
        f(); print("ok", f.__name__)
