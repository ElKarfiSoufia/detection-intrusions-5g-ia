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
    boite(0, .05, 2.3, .75, "Banc d'essai Open5GS\nN2, N3 et N4", AQUA)
    boite(3.1, .35, 3.1, 1.1, "Lecteurs PFCP (N4) et NGAP (N2)\ndétecteur PCA et règle simple", BLEU)
    boite(7.1, 1.5, 3.4, 1.35, "Triage de l'alerte\nrègle fixe ou LLM local,\nliste fermée d'actions", ORANGE)
    fleche((2.3, 3.3), (3.1, 3.3)); fleche((2.3, 1.32), (3.1, 1.05)); fleche((2.3, .42), (3.1, .75))
    fleche((6.2, 3.3), (7.1, 2.5)); fleche((6.2, .9), (7.1, 1.85)); fleche((8.8, 1.5), (8.8, .72))
    ax.text(8.8, .45, "pare-feu du banc d'essai", ha="center", fontsize=8.4, color=GRIS)
    sauver(fig, "fig_archi.pdf")


def transfert():
    p, c = lire("nidd_publie.json"), lire("nidd_corrige.json")
    M = [("seuil", "Seuil simple"), ("arbre", "Petit arbre\n(3 niveaux)"), ("rf", "Random Forest"), ("xgb", "XGBoost")]
    S = [("BS1 vers BS2, étiquettes publiées", p["H2"], ORANGE, "////"), ("BS1 vers BS2, étiquettes corrigées", c["H2"], BLEU, ""),
         ("BS2 vers BS1, étiquettes corrigées", c["H2_inverse"], AQUA, "")]
    fig, ax = plt.subplots(figsize=(7.2, 3.3))
    for i, (nom, d, coul, hach) in enumerate(S):
        v = np.array([d[m]["f1_macro"] for m, _ in M]); ic = np.array([d[m]["f1_ic"] for m, _ in M])
        x = np.arange(4) + (i - 1) * .27
        ax.bar(x, v, .25, color=coul, hatch=hach, edgecolor="white", linewidth=0, label=nom,
               yerr=np.clip([v - ic[:, 0], ic[:, 1] - v], 0, None), error_kw=dict(lw=1, ecolor=ENCRE, capsize=2.5))
        for a, b, h in zip(x, v, ic[:, 1]):
            ax.text(a, max(b, h) + .02, fr(b), ha="center", fontsize=8.4, color=ENCRE)
    ax.axhline(.8, color=GRIS, lw=1.2, ls=(0, (6, 4)), zorder=0); ax.text(3.52, .8, "critère\nH2 : 0,80", fontsize=8, color=GRIS, va="center")
    ax.set_xticks(range(4), [n for _, n in M]); ax.set_ylabel("F1 macro sur l'autre station"); ax.set_xlim(-.5, 3.5); ax.set_ylim(0, 1.12)
    ax.yaxis.set_major_formatter(virgule); ax.grid(axis="y")
    ax.legend(frameon=False, fontsize=8.2, ncol=1, loc="upper center", bbox_to_anchor=(.5, 1.33))
    sauver(fig, "fig_transfert.pdf")


def inconnue():
    c = lire("nidd_corrige.json")["H3"]
    o = sorted(c["bs1"], key=lambda a: c["bs1"][a]["moy"])
    fig, ax = plt.subplots(figsize=(6.6, 3.3)); y = np.arange(len(o))
    for dec, st, coul, hach, nom in ((.19, "bs1", BLEU, "", "BS1, station d'entraînement"), (-.19, "bs2", ORANGE, "////", "BS2, autre station")):
        v, lo, hi = (np.array([c[st][a][k] for a in o]) for k in ("moy", "min", "max"))
        ax.barh(y + dec, v, .34, color=coul, hatch=hach, edgecolor="white", linewidth=0, label=nom, xerr=[v - lo, hi - v], error_kw=dict(lw=.9, ecolor=ENCRE, capsize=2))
    ax.axvline(.5, color=GRIS, lw=1.2, ls=(0, (6, 4)))
    ax.set_yticks(y, [NOMS[a] for a in o]); ax.set_xlim(0, 1.03); ax.xaxis.set_major_formatter(virgule); ax.grid(axis="x")
    ax.set_xlabel("Rappel : moyenne et étendue sur 5 essais (trait : critère H3, 0,5)")
    ax.legend(frameon=False, fontsize=8.2, loc="upper center", bbox_to_anchor=(.42, 1.17), ncol=2)
    sauver(fig, "fig_inconnue.pdf")


def variables():
    """Fausses alertes pendant une affluence : mêmes détecteurs, nourris de volumes ou de proportions."""
    L = lire("controle.json")["N4"]["legitime"]; D = [("lof", "Local Outlier Factor"), ("iforest", "Isolation Forest"), ("svm", "One-Class SVM"), ("pca", "PCA")]
    fig, axes = plt.subplots(1, 2, figsize=(8.0, 2.6), sharey=True)
    for ax, s, titre in zip(axes, ("affluence", "affluence2"), ("Première session (découverte)", "Session de confirmation")):
        for y, (k, _) in enumerate(D):
            a, b = (100 * L[s][f"{k}_{t}"]["taux"] for t in ("volumes", "proportions"))
            ax.plot([a, b], [y, y], color="#c2c2c2", lw=2, zorder=1)
            ax.plot(a, y, "D", ms=7, color=ORANGE, mec="white", mew=1, label="volumes" if y == 0 else None); ax.plot(b, y, "o", ms=8, color=BLEU, mec="white", mew=1, label="proportions" if y == 0 else None)
            ax.text(max(a, b) + 2, y, fr(a, 0), va="center", fontsize=8.4, color=ENCRE)
        ax.axvline(5, color=GRIS, lw=1.2, ls=(0, (6, 4)), zorder=0); ax.set_title(titre, fontsize=9.5, color=ENCRE)
        ax.set_yticks(range(4), [n for _, n in D]); ax.set_xlim(-2, 60); ax.set_ylim(-.6, 3.6); ax.grid(axis="x"); ax.set_xlabel("Fausses alertes (% des secondes)")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, ["variables : " + x for x in l], frameon=False, fontsize=8.4, ncol=2, loc="upper center", bbox_to_anchor=(.55, 1.07))
    sauver(fig, "fig_variables.pdf")


def debit_faible():
    d = {int(k): v for k, v in lire("controle.json")["N4"]["debit"].items()}; x = sorted(d)
    fig, ax = plt.subplots(figsize=(5.8, 2.7))
    for k, n, coul, m in (("svm_proportions", "One-Class SVM, proportions", BLEU, "o"), ("pca_volumes", "PCA, volumes", AQUA, "^"), ("regle", "Règle simple", ORANGE, "s")):
        ax.plot(x, [d[i][k] for i in x], color=coul, lw=2, marker=m, ms=6, mec="white", mew=1, label=n)
    ax.set_xscale("log"); ax.set_xticks(x, [str(i) for i in x]); ax.minorticks_off(); ax.set_ylim(0, 1.06); ax.yaxis.set_major_formatter(virgule)
    ax.set_xlabel("Débit de l'attaque (requêtes par seconde, échelle log)"); ax.set_ylabel("Part des secondes\nd'attaque détectées"); ax.grid(axis="y")
    ax.legend(frameon=False, fontsize=8.4, loc="lower right")
    sauver(fig, "fig_debit.pdf")


def testbed():
    s = lire("controle.json")["N4"]["serie"]; t, m, sc, a = (np.array(s[k]) for k in ("t", "msg_s", "score", "attaque"))
    d0, d1 = t[a].min(), t[a].max() + 1
    fig, (h, b) = plt.subplots(2, 1, figsize=(6.8, 3.6), sharex=True)
    for ax, v, coul in ((h, m, BLEU), (b, sc, ORANGE)):
        ax.axvspan(d0, d1, color="#efefef", lw=0); ax.plot(t, v, color=coul, lw=1.8, marker="o", ms=3); ax.set_yscale("log"); ax.grid(axis="y")
    h.set_ylabel("Messages\nPFCP / s"); b.set_ylabel("Score\nd'anomalie"); b.set_xlabel("Temps (s)")
    h.text((d0 + d1) / 2, m.max() * .28, "inondation en cours", ha="center", fontsize=8.6, color=GRIS)
    b.axhline(s["seuil"], color=GRIS, lw=1.3, ls=(0, (6, 4))); b.text(d1 - 1, s["seuil"] * 2.2, "seuil d'alerte", ha="right", fontsize=8.4, color=GRIS)
    sauver(fig, "fig_testbed.pdf")


def autres_interfaces():
    import run_pfcp as R
    fig, (g, d) = plt.subplots(1, 2, figsize=(8.2, 2.9))
    w = R.n2("tempete"); a, b = R.bornes("tempete"); t0 = w["t"].min(); x = w["t"] - t0
    g.axvspan(a - t0, b - t0, color="#efefef", lw=0)
    g.bar(x + 2.9, w["demandes"], 3.9, color=ORANGE, hatch="////", edgecolor="white", linewidth=0, label="demandes"); g.bar(x + 7.1, w["aboutis"], 3.9, color=BLEU, label="abouties")
    g.set_title("N2 : tempête d'enregistrements", fontsize=9.5, color=ENCRE); g.set_xlabel("Temps (s)"); g.set_ylabel("Enregistrements en 10 s")
    w = R.n3("udp"); a, b = R.bornes("udp"); t0 = w["t"].min()
    d.axvspan(a - t0, b - t0, color="#efefef", lw=0)
    d.plot(w["t"] - t0, w["montant"].clip(lower=1), color=ORANGE, lw=1.9, label="montant"); d.plot(w["t"] - t0, w["descendant"].clip(lower=1), color=BLEU, lw=1.9, ls="--", label="descendant")
    d.axhline(2 * lire("controle.json")["N3"]["habituel_max"], color=GRIS, lw=1.2, ls=(0, (6, 4))); d.set_yscale("log")
    d.set_title("N3 : inondation UDP par un abonné", fontsize=9.5, color=ENCRE); d.set_xlabel("Temps (s)"); d.set_ylabel("Paquets par seconde")
    for ax in (g, d):
        ax.grid(axis="y"); ax.legend(frameon=False, fontsize=8.2, loc="best")
    sauver(fig, "fig_n2n3.pdf")


if __name__ == "__main__":
    for f in (architecture, transfert, inconnue, variables, debit_faible, testbed, autres_interfaces):
        f(); print("ok", f.__name__)
