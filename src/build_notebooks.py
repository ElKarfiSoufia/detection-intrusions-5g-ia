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
        T("## 5G-NIDD : le même trafic, deux étiquettes\n`UDPFlood1` (BS1) contient tout `UDPFlood2` (BS2). Voici l'étiquette de ces flux identiques de chaque côté."),
        C("copies = bs1[bs1.copie_bs2]; orig = bs2[bs2.fichier == 'UDPFlood2']\nn = int((orig.y == 1).sum()); b = int((bs1.y == 0).sum() + (bs2.y == 0).sum())\nprint(len(copies), 'flux de BS2 présents dans BS1, dont', n, f'attaques étiquetées « Benign », soit {n/b:.0%} du trafic bénin publié')\npd.DataFrame({'étiquette dans BS1': copies.attaque.value_counts(), 'étiquette dans BS2': orig.attaque.value_counts()}).fillna(0).astype(int)"),
        T("## Un horodatage caché\n`IdleTime` devrait être une durée. C'est une date, constante par session : un modèle peut s'en servir pour reconnaître la session au lieu de l'attaque."),
        C("pd.DataFrame({n: pd.to_datetime(d.groupby('fichier').IdleTime.first(), unit='s').reset_index(drop=True) for n, d in (('BS1', bs1), ('BS2', bs2))})"),
        T("## Le TTL trahit l'attaquant\nTTL le plus fréquent des flux d'attaque, et part du trafic normal ayant le même TTL (étiquettes corrigées)."),
        C("c = nidd.charger('BS1'); L = {}\nfor a, g in c[c.y == 1].groupby('attaque'):\n    t = g.sTtl.mode()[0]; L[a] = {'TTL dominant': t, \"part de l'attaque\": (g.sTtl == t).mean(), 'part du trafic normal': (c[c.y == 0].sTtl == t).mean()}\npd.DataFrame(L).T"),
        T("## 5GC PFCP : l'étiquette suit l'adresse, pas le contenu\nPar durée de fenêtre : part des flux « suppression » ou « modification » sans aucun message de ce type, et exactitude d'un Random Forest entraîné et testé sur les fichiers fournis."),
        C("a = lire('audit_pfcp'); display(pd.DataFrame(a['fenetres']).T); pd.DataFrame(a['captures']).T"),
        T("Le modèle réussit bien sur les deux classes au contenu correct, et à peine mieux que le hasard (33 %) sur les trois autres."),
    ],
    "02_plan_utilisateur": [
        T("# 2. Plan utilisateur : autre station, raccourcis, attaque inconnue\nLes calculs longs sont dans `src/run_nidd.py`. Ce cahier en refait une version courte, puis montre les résultats enregistrés."),
        C(DEBUT + "import nidd, eval as E\nbs1, bs2 = nidd.charger('BS1'), nidd.charger('BS2')\ncols = nidd.colonnes_X(bs1); print(len(cols), 'variables :', cols)\nu = bs1.drop_duplicates(subset=cols + ['y']); M = nidd.Matrice(u, cols)\nrf = E.random_forest(n_estimators=40).fit(M(u), u.y)\npd.Series(E.resume(bs2.y, rf.predict(M(bs2)))).rename('Entraîné sur BS1, testé sur BS2 (40 arbres)')"),
        T("## H2 : transfert entre stations, et effet des raccourcis"),
        C("R = {v: lire('nidd_' + v) for v in ('publie', 'corrige', 'avec_ttl', 'avec_horodatage', 'ameliore')}\nL = [{'variante': v, 'sens': s, 'modèle': m, 'F1 macro': r[h][m]['f1_macro'], 'IC 95 %': np.round(r[h][m]['f1_ic'], 3).tolist(), 'fausses alertes': r[h][m]['fpr'], 'F1, profils jamais vus': r[h][m]['neufs']['f1_macro']}\n     for v, r in R.items() for h, s in (('H2', 'BS1 vers BS2'), ('H2_inverse', 'BS2 vers BS1')) if h in r for m in ('seuil', 'arbre', 'rf', 'xgb')]\npd.DataFrame(L).set_index(['variante', 'sens', 'modèle'])"),
        T("## Rappel par attaque sur l'autre station"),
        C("t = pd.DataFrame({(v, s, m): {a: x['rappel'] for a, x in r[h][m]['par_attaque'].items()} for v, r in R.items() if v in ('publie', 'corrige', 'ameliore') for h, s in (('H2', '1→2'), ('H2_inverse', '2→1')) if h in r for m in ('rf', 'xgb')})\nt.style.background_gradient(cmap='Blues', vmin=0, vmax=1).format('{:.2f}')"),
        T("## H3 : attaque inconnue (autoencodeur, 5 essais)"),
        C("h = R['corrige']['H3']\ndisplay(pd.DataFrame({k: v for k, v in h.items() if k.startswith('fpr')}).T)\npd.concat({'BS1': pd.DataFrame(h['bs1']).T, 'BS2': pd.DataFrame(h['bs2']).T}, axis=1)"),
    ],
    "03_plan_controle": [
        T("# 3. Plan de contrôle : banc d'essai Open5GS + UERANSIM\nTrois interfaces : N4 (PFCP), N2 (NGAP) et N3 (trafic des abonnés)."),
        C(DEBUT + "import run_pfcp as R\nr = lire('controle')\nf = lambda w: f\"{w['k']}/{w['n']} = {w['taux']:.1%} [{w['ic'][0]:.1%} ; {w['ic'][1]:.1%}]\"\npd.DataFrame({(g, n): {k: f(v) for k, v in x.items()} for g in ('legitime', 'attaques', 'public') for n, x in r['N4'][g].items()}).T"),
        T("**Lecture** : avec des *volumes*, les quatre détecteurs appris confondent affluence et attaque ; avec des *proportions*, beaucoup moins. `normal_test2`, `affluence2` et `echecs2` ont été enregistrées après le gel des règles."),
        T("## Contenu d'une capture d'attaque\n`127.0.0.4` est le vrai SMF, `127.0.0.7` l'UPF, `127.0.0.44` le faux SMF."),
        C("m = R.messages('attaque_estab'); m.groupby(['src', 'dst', 'nom']).size().unstack(fill_value=0)"),
        T("## Attaque lente (simulation hors ligne)"),
        C("import matplotlib.pyplot as plt\nd = pd.DataFrame(r['N4']['debit']).T; d.index = d.index.astype(int); ax = d[['svm_proportions', 'pca_volumes', 'regle']].plot(logx=True, marker='o', figsize=(6, 3)); ax.set(xlabel=\"requêtes d'attaque par seconde\", ylabel='part détectée', ylim=(0, 1.05)); plt.show(); d"),
        T("## N2 : tempête d'enregistrements, par tranche de 10 s"),
        C("print({n: f(w) for n, w in r['N2']['legitime'].items()}); display(pd.DataFrame(r['N2']['attaques']).T.drop(columns='ic')); R.n2('tempete').drop(columns='t')"),
        T("## N3 : inondation UDP par un abonné"),
        C("print({n: f(w) for n, w in r['N3']['legitime'].items()}); display(pd.DataFrame(r['N3']['attaques']).T.drop(columns='ic'))\nd = R.n3('udp'); d['alerte'] = R.alerte_n3(d, r['N3']['habituel_max']); d.assign(t=d.t - d.t.min()).round(1)[d.montant > 2000]"),
    ],
    "04_agent": [
        T("# 4. Agent de triage\nUn modèle de langage local propose une action, validée contre une liste fermée. L'alerte ne contient **pas** le nom de l'attaque."),
        C(DEBUT + "import agent\nprint(agent.SYSTEME); L = lire('agent')\npd.DataFrame([x['alerte'] | {'cas': x['cas'], 'attendu': x['attendu']} for x in L]).fillna('')"),
        T("## Une décision en direct"),
        C("a = L[0]['alerte']; print(a)\nprint('LLM, consignes générales :', agent.decider(a))\nprint('LLM, règles écrites      :', agent.decider(a, agent.AVEC_REGLES))\nprint('Règle fixe               :', agent.regle(a))"),
        T("## Bilan"),
        C("d = pd.DataFrame([{'attendu': x['attendu'], 'alertes': 1, 'LLM': x['llm']['action'] == x['attendu'], 'LLM + règles': x['llm_avec_regles']['action'] == x['attendu'], 'règle fixe': x['regle'] == x['attendu']} for x in L])\ndisplay(pd.concat([d.groupby('attendu').sum(), d.drop(columns='attendu').sum().to_frame('TOTAL').T]))\npd.crosstab([x['attendu'] for x in L], [x['llm']['action'] for x in L], rownames=['bonne réponse'], colnames=['réponse du LLM'])"),
        T("## Effet du blocage, mesuré sur le banc d'essai"),
        C("pd.DataFrame([{k: v for d in json.loads(x).items() for k, v in {f'{d[0]} {a}': b for a, b in d[1].items()}.items()} for x in open('../results/reponse_mesures.jsonl', encoding='utf-8')])"),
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
