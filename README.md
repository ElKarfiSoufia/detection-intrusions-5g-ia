# Détection intelligente des cyberattaques 5G/6G par l'IA

Projet « Sécurité des réseaux émergents » — INPT, encadrant Pr A. Chaoub.
Auteurs : AHOULIMI Bidenim, LAZAAR El Mehdi, EL KARFI Soufia, BENSELLOUM Nizar, ABOUBAKAR Sidiki.

Un détecteur d'intrusions **à deux plans** pour la 5G, évalué honnêtement : station
croisée, attaque inconnue, et un protocole figé **avant** les résultats.

## Ce que fait le projet

- **Plan utilisateur** (jeu [5G-NIDD]) : Random Forest, XGBoost et un autoencodeur, testés
  sur une **autre** station de base (BS1→BS2) et sur des **attaques retirées** de l'entraînement.
- **Plan de contrôle** (PFCP / interface N4) : audit et correction de l'étiquetage du jeu
  public [5GC PFCP], puis un détecteur d'anomalies validé sur un **testbed Open5GS + UERANSIM**
  que nous montons, avec trois attaques simulées.
- **Agent de réaction** : un LLM local (Ollama) choisit une contre-mesure dans une **liste
  fermée**, appliquée uniquement dans le lab.

## Résultats clés

| Épreuve | Résultat |
|---|---|
| Même station (H1) | RF / XGBoost : F1 macro ≈ 1,00 (vs seuil 0,78) |
| Transfert BS1→BS2 (H2) | RF **0,97**, XGBoost **0,68** (FPR 0,40) — dépend du modèle |
| Angle mort (H2) | l'inondation UDP n'est **plus détectée** sur BS2 malgré un F1 global élevé |
| Attaque inconnue (H3) | autoencodeur : **6/8** familles (FPR 0,05) |
| Contrôle (H4/H5) | rappel ≥ 0,95 sur le testbed et les attaques publiques |

## Organisation

```
protocole/      protocole figé avant les résultats + amendements datés
src/            modules (chargement, extracteur PFCP, modèles, figures)
notebooks/      4 notebooks exécutés (données, plan utilisateur, plan contrôle, agent)
testbed/        montage Open5GS+UERANSIM isolé, attaques, réaction de l'agent
rapport/        rapport LaTeX (14 pages max, style INPT)
results/        résultats JSON ; figures/ ; data/ (brut ignoré par Git)
```

## Reproduire

Les données brutes (CC BY 4.0) ne sont pas versionnées. Les placer dans `data/raw/` :
`nidd/BS1_each_attack_csv.zip`, `nidd/BS2_each_attack_csv.zip` ; `pfcp/*Attack.zip`.

```bash
uv venv --python 3.11 .venv
uv pip install --python .venv/Scripts/python.exe torch --index-url https://download.pytorch.org/whl/cpu
uv pip install --python .venv/Scripts/python.exe numpy pandas scikit-learn xgboost matplotlib \
    scapy jupyterlab nbclient nbformat ipykernel pyarrow

export PYTHONPATH=$PWD/src
python src/pfcp_public.py     # fenêtres PFCP publiques (+ test aller-retour)
python src/run_nidd.py        # H1, H2, H3  -> results/nidd.json
# testbed (WSL, root) : bash testbed/lab.sh up ; bash testbed/scenario.sh tout ; bash testbed/reponse.sh
python src/run_pfcp.py        # H4, H5      -> results/pfcp.json
python src/figures.py         # figures PDF
python src/chiffres_tex.py    # injecte les nombres dans le rapport
python src/build_notebooks.py # notebooks exécutés
cd rapport && pdflatex main.tex && pdflatex main.tex
```

[5G-NIDD]: https://ieee-dataport.org/node/10203
[5GC PFCP]: https://zenodo.org/records/7888347
