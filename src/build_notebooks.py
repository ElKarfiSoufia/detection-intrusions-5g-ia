"""Construit et exécute les 4 notebooks du rendu (sorties visibles). Usage : python build_notebooks.py"""
from __future__ import annotations

import os
import sys
from concurrent.futures import ThreadPoolExecutor

import nbformat
from nbclient import NotebookClient
from nbformat.v4 import new_code_cell as C
from nbformat.v4 import new_markdown_cell as T
from nbformat.v4 import new_notebook

from paths import CODE

DEBUT = "import sys, json, warnings; sys.path.insert(0, '../src'); warnings.filterwarnings('ignore')\nimport pandas as pd, numpy as np\npd.set_option('display.precision', 3)\nlire = lambda n: json.load(open(f'../results/{n}.json', encoding='utf-8'))\n"

CAHIERS = {
    "01_donnees": [
        T("# 1. Données et contrôle des étiquettes\nObjectif : vérifier les données **avant** d'entraîner quoi que ce soit."),
        C(DEBUT + "import nidd\nbs1 = nidd.charger('BS1', corrige=False)   # étiquettes telles que publiées\nbs2 = nidd.charger('BS2')\nprint('Totaux identiques à ceux publiés :', nidd.verifier_totaux(bs1, bs2))\npd.DataFrame({'BS1': bs1.attaque.value_counts(), 'BS2': bs2.attaque.value_counts()})"),
        T("## 5G-NIDD : le même trafic, deux étiquettes\n`UDPFlood1` (BS1) contient tout `UDPFlood2` (BS2). Voici comment ces flux identiques sont étiquetés de chaque côté."),
        C("copies = bs1[bs1.copie_bs2]\norig = bs2[bs2.fichier == 'UDPFlood2']\nprint(len(copies), 'flux de BS2 présents dans BS1')\npd.DataFrame({'étiquette dans BS1': copies.attaque.value_counts(), 'étiquette dans BS2': orig.attaque.value_counts()}).fillna(0).astype(int)"),
        C("n = int((orig.y == 1).sum()); b = int((bs1.y == 0).sum() + (bs2.y == 0).sum())\nprint(f\"{n} attaques étiquetées « Benign », soit {n/b:.0%} du trafic bénin publié ({b} flux)\")"),
        T("## 5GC PFCP : l'étiquette suit l'adresse, pas le contenu\nPart des flux de chaque classe qui contiennent vraiment des messages de session."),
        C("import zipfile, io\nfrom paths import RAW\nz = zipfile.ZipFile(RAW/'pfcp'/'Balanced PFCP APP Layer.zip')\nd = pd.concat([pd.read_csv(io.BytesIO(z.read(n))) for n in z.namelist() if n.endswith('.csv')]); d.columns = d.columns.str.strip()\nfor nom, k in (('établissement', 'Establishment'), ('modification', 'Modification'), ('suppression', 'Deletion')):\n    d[nom] = d[f'PFCPSession{k}Request_counter'] + d[f'PFCPSession{k}Response_counter']\ncol = ['établissement', 'modification', 'suppression']\ndisplay((d[col] > 0).groupby(d.Label).mean().style.format('{:.1%}'))\nd.groupby('Label')[col].sum()"),
        T("Les flux « Mal_Del » et « Mal_Mod » ne contiennent presque aucun message d'attaque : ceux-ci sont dans la classe « Normal ». Nous repartons donc des captures brutes."),
    ],
    "02_plan_utilisateur": [
        T("# 2. Plan utilisateur : même station, autre station, attaque inconnue\nLes calculs longs sont dans `src/run_nidd.py` ; ce cahier en montre une version courte, puis tous les résultats enregistrés."),
        C(DEBUT + "import nidd, eval as E\nbs1, bs2 = nidd.charger('BS1'), nidd.charger('BS2')\ncols = [c for c in nidd.colonnes_X(bs1) if c not in nidd.TOPOLOGIE]   # sans TTL ni nombre de sauts\nu = bs1.drop_duplicates(subset=cols + ['y'])\nM = nidd.Matrice(u, cols)\nrf = E.random_forest(n_estimators=40).fit(M(u), u.y)\np = rf.predict(M(bs2))\npd.Series(E.resume(bs2.y, p)).rename('Entraîné sur BS1, testé sur BS2 (40 arbres)')"),
        T("## Résultats complets sur l'autre station (H2)"),
        C("R = {'publiées': lire('nidd_publie'), 'corrigées': lire('nidd_corrige'), 'corrigées, sans TTL': lire('nidd_sans_ttl')}\nL = [{'étiquettes': v, 'modèle': m, 'même station': r['H1'][m]['f1_macro'], 'autre station': r['H2'][m]['f1_macro'], 'IC 95 %': np.round(r['H2'][m]['f1_ic'], 3).tolist(), 'fausses alertes': r['H2'][m]['fpr']}\n     for v, r in R.items() for m in ('seuil', 'rf', 'xgb')]\npd.DataFrame(L).set_index(['étiquettes', 'modèle'])"),
        C("import matplotlib.pyplot as plt\nt = pd.DataFrame({(v, m): {a: x['rappel'] for a, x in r['H2'][m]['par_attaque'].items()} for v, r in R.items() for m in ('rf', 'xgb')})\nt.style.background_gradient(cmap='Blues', vmin=0, vmax=1).format('{:.2f}')"),
        T("## Attaque inconnue : autoencodeur (H3)\nMoyenne, minimum et maximum sur 5 essais, étiquettes corrigées."),
        C("h = R['corrigées']['H3']\nprint({k: round(v, 3) for k, v in h.items() if k.startswith('fpr')})\npd.concat({'BS1': pd.DataFrame(h['bs1']).T, 'BS2': pd.DataFrame(h['bs2']).T}, axis=1)"),
    ],
    "03_plan_controle": [
        T("# 3. Plan de contrôle : banc d'essai Open5GS + UERANSIM\nCaptures de l'interface N4 (PFCP), entre le SMF et l'UPF."),
        C(DEBUT + "import run_pfcp as R\nr = R.principal()\npd.DataFrame({n: R.messages(n).groupby('src').nom.value_counts().unstack(0).fillna(0).sum() for n in ('benin', 'reconnexion', *R.ATTAQUES)}).fillna(0).astype(int)"),
        T("`127.0.0.4` est le vrai SMF, `127.0.0.7` l'UPF et `127.0.0.44` le faux SMF.\n\n## Requêtes acceptées par l'UPF"),
        C("L = {}\nfor n in ('benin', 'reconnexion', *R.ATTAQUES):\n    m = R.messages(n); q = m[m.type.isin([50, 52, 54])]\n    ok = set(zip(*[m[m.type.isin([51, 53, 55]) & (m.cause == 1)][c] for c in ('src', 'dst', 'type', 'seq')]))\n    a = np.array([(d, s, t + 1, e) in ok for s, d, t, e in zip(q.src, q.dst, q.type, q.seq)])\n    f = (q.src == R.FAUX_SMF).to_numpy()\n    L[n] = {'légitimes': (~f).sum(), 'légitimes acceptées': a[~f].sum(), 'attaque': f.sum(), 'attaque acceptées': a[f].sum()}\npd.DataFrame(L).T"),
        T("## Alertes : détecteur PCA contre règle simple (H4, H5)"),
        C("pd.concat({k: pd.DataFrame(r[k]).T for k in ('testbed', 'public', 'fausses_alertes')})"),
        T("## Attaque lente (capture diluée hors ligne)"),
        C("import matplotlib.pyplot as plt\nd = pd.DataFrame(r['dilution']).T; ax = d.plot(logx=True, marker='o', figsize=(6, 3)); ax.set(xlabel=\"requêtes d'attaque par seconde\", ylabel='part détectée', ylim=(0, 1.05)); plt.show(); d"),
    ],
    "04_agent": [
        T("# 4. Agent de triage\nUn modèle de langage local propose une action, validée contre une liste fermée. L'alerte ne contient **pas** le nom de l'attaque."),
        C(DEBUT + "import agent\nprint(agent.SYSTEME)\nL = lire('agent'); L[0]['alerte']"),
        T("## Une décision en direct"),
        C("a = L[0]['alerte']\nprint('LLM, consignes générales :', agent.decider(a))\nprint('LLM, règles écrites      :', agent.decider(a, consigne=agent.AVEC_REGLES))\nprint('Règle fixe               :', agent.regle(a))"),
        T("## Bilan sur les 24 alertes"),
        C("d = pd.DataFrame([{'cas': x['cas'], 'LLM': x['llm']['action'] == x['attendu'], 'LLM + règles': x['llm_avec_regles']['action'] == x['attendu'], 'règle fixe': x['regle'] == x['attendu']} for x in L])\npd.concat([d.groupby('cas').sum(), d.drop(columns='cas').sum().to_frame('TOTAL').T])"),
        T("## Effet du blocage, mesuré sur le banc d'essai"),
        C("lire('reponse_mesures')"),
    ],
}


def faire(item):
    nom, cellules = item
    nb = new_notebook(cells=cellules, metadata={"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"}})
    NotebookClient(nb, timeout=170, resources={"metadata": {"path": str(CODE / "notebooks")}}).execute()
    nbformat.write(nb, CODE / "notebooks" / f"{nom}.ipynb")
    return nom


if __name__ == "__main__":
    os.environ["PATH"] = os.path.dirname(sys.executable) + os.pathsep + os.environ["PATH"]
    choix = sys.argv[1:] or list(CAHIERS)
    with ThreadPoolExecutor(2) as ex:
        for n in ex.map(faire, [(k, CAHIERS[k]) for k in choix]):
            print("exécuté :", n)
