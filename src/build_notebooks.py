"""Construit et exécute les 4 notebooks livrables à partir des modules et des résultats.

Les notebooks chargent les résultats déjà calculés (rapides à exécuter) et montrent
le code clé ; ils ne relancent pas les entraînements longs.
"""
from __future__ import annotations

import pathlib

import nbformat
from nbclient import NotebookClient
from nbformat.v4 import new_code_cell, new_markdown_cell, new_notebook

from paths import CODE

NB = CODE / "notebooks"
NB.mkdir(exist_ok=True)
PRE = ("import sys, json; sys.path.insert(0, '../src')\n"
       "import pandas as pd")


def md(s):
    return new_markdown_cell(s)


def code(s):
    return new_code_cell(s)


NOTEBOOKS = {
    "01_donnees.ipynb": [
        md("# 01 — Données et audit d'étiquetage\n"
           "Chargement de 5G-NIDD (plan utilisateur) et audit des étiquettes PFCP (plan de contrôle)."),
        code(PRE + "\nimport nidd\nbs1 = nidd.charger('BS1'); bs2 = nidd.charger('BS2')\n"
             "print('BS1', bs1.shape, '| BS2', bs2.shape)\n"
             "bs1.groupby('attaque').size()"),
        md("### Variables retenues (sans fuite : ni identifiant, ni temps, ni adresse)"),
        code("cols = nidd.colonnes_X(bs1)\nprint(len(cols), 'variables'); print(cols)"),
        md("### Audit PFCP : l'étiquette publique suit l'adresse IP, pas le contenu\n"
           "La colonne « requêtes de suppression » totalise 0 alors que les captures en "
           "contiennent des dizaines de milliers : les CSV publics sont inutilisables tels quels."),
        code("import zipfile, io\n"
             "from paths import RAW\n"
             "z = zipfile.ZipFile(RAW/'pfcp'/'Balanced PFCP APP Layer.zip')\n"
             "d = pd.concat([pd.read_csv(io.BytesIO(z.read(n))) for n in z.namelist() if n.endswith('.csv')])\n"
             "d.columns = [c.strip() for c in d.columns]\n"
             "print('Total PFCPSessionDeletionRequest_counter =', int(d['PFCPSessionDeletionRequest_counter'].sum()))\n"
             "pd.crosstab(d['source IP'].str[-3:], d['Label'])"),
    ],
    "02_plan_utilisateur.ipynb": [
        md("# 02 — Plan utilisateur (5G-NIDD)\n"
           "Résultats H1 (même station), H2 (transfert), H3 (attaque inconnue)."),
        code(PRE + "\nr = json.load(open('../results/nidd.json', encoding='utf-8'))\n"
             "pd.DataFrame(r['H1_meme_station']).T[['f1_macro','rappel','fpr']]"),
        md("### H2 — transfert BS1→BS2 : dépend du modèle"),
        code("pd.DataFrame({m: {'F1': r['H2_transfert'][m]['f1_macro'], 'FPR': r['H2_transfert'][m]['fpr']}\n"
             "              for m in ('rf','xgb')}).T"),
        md("Même avec un F1 global élevé, Random Forest **manque entièrement** certaines attaques sur BS2 :"),
        code("pd.Series(r['H2_transfert']['rf']['rappel_par_attaque']).sort_values()"),
        md("### H3 — attaque inconnue (autoencodeur, log1p)"),
        code("print('détectées', r['H3_inconnue']['detectees_rappel_0.5'], '/ 8 | FPR', r['H3_inconnue']['fpr_benin'])\n"
             "pd.Series({k: v['rappel'] for k, v in r['H3_inconnue']['par_attaque'].items()}).sort_values()"),
        md("![transfert](../figures/fig_transfert.pdf) · voir aussi `figures/fig_inconnue.pdf`"),
    ],
    "03_plan_controle.ipynb": [
        md("# 03 — Plan de contrôle (PFCP / N4)\n"
           "Détecteur d'anomalies entraîné sur le trafic normal du testbed Open5GS+UERANSIM.\n"
           "H4 (testbed + reconnexion), H5 (attaques publiques)."),
        code(PRE + "\nr = json.load(open('../results/pfcp.json', encoding='utf-8'))\n"
             "print('fenêtres bénignes:', r['n_benin'], '| FPR reconnexion:', round(r.get('fpr_reconnexion', float('nan')),3))\n"
             "pd.DataFrame(r['H4_testbed']).T"),
        md("### H5 — le même détecteur sur les 4 attaques PFCP publiques"),
        code("pd.DataFrame(r['H5_public']).T"),
        md("### Les variables de fenêtre PFCP (mêmes pour le testbed et le public)"),
        code("import pfcp_features as pf\nprint(pf.VARIABLES)"),
    ],
    "04_agent.ipynb": [
        md("# 04 — Agent de triage (LLM local)\n"
           "L'agent propose, mais l'action est **validée contre une liste fermée** ; "
           "toute sortie hors liste retombe sur une règle déterministe. Il n'agit que dans le lab."),
        code(PRE + "\nimport agent\nprint('actions:', list(agent.ACTIONS))\nprint('LLM dispo:', agent.disponible())"),
        md("### Décisions sur trois alertes"),
        code("for a in [\n"
             "    {'anomalie':'oui','type':'inondation_pfcp','msg_s':1500,'part_source_dominante':0.98},\n"
             "    {'anomalie':'oui','type':'reconnexion','msg_s':60,'part_source_dominante':0.2},\n"
             "    {'anomalie':'non','msg_s':20,'part_source_dominante':0.1}]:\n"
             "    print(a.get('type','benin'), '->', agent.decider(a))"),
        md("### Boucle détection → décision → réaction (si mesurée sur le testbed)"),
        code("import os\n"
             "if os.path.exists('../results/reponse.json'):\n"
             "    print(json.load(open('../results/reponse.json', encoding='utf-8')))\n"
             "else:\n"
             "    print('reponse.json absent (exécuter testbed/reponse.sh)')"),
    ],
}


def construire():
    for nom, cellules in NOTEBOOKS.items():
        nb = new_notebook(cells=cellules)
        nb.metadata.kernelspec = {"name": "python3", "display_name": "Python 3"}
        p = NB / nom
        try:
            NotebookClient(nb, timeout=180, kernel_name="python3").execute()
            etat = "exécuté"
        except Exception as e:
            etat = f"écrit sans exécution ({type(e).__name__})"
        nbformat.write(nb, p)
        print(nom, "->", etat)


if __name__ == "__main__":
    construire()
