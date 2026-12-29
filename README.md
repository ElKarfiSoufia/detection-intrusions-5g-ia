# Détection intelligente des cyberattaques dans les réseaux 5G/6G par l'IA

Projet du module « Sécurité des réseaux émergents », INPT. Encadrant : Pr A. Chaoub.
Auteurs : AHOULIMI Bidenim, LAZAAR El Mehdi, EL KARFI Soufia, BENSELLOUM Nizar, ABOUBAKAR Sidiki.

**À lire d'abord : `rapport/main.pdf`**, puis les notebooks dans l'ordre.

## Résultats en bref

| Question | Réponse |
|---|---|
| Les données sont-elles fiables ? | Non. 281 529 attaques UDP de 5G-NIDD sont étiquetées « Benign » (59 % du trafic bénin publié), et les CSV de 5GC PFCP sont étiquetés selon l'adresse. |
| Un modèle marche-t-il sur une autre station ? | Oui après correction : F1 de 0,96 (Random Forest) et 0,92 sans le TTL, contre 0,39 avec les étiquettes publiées. |
| Et face à une attaque inconnue ? | Pas de façon fiable (autoencodeur instable, trop de fausses alertes). |
| Et sur le plan de contrôle ? | Le détecteur appris confond affluence et attaque (24 % de fausses alertes) ; une règle simple fait mieux. |
| Un petit LLM peut-il choisir la réaction ? | Non : 0 attaque sur 12 bien traitée. La décision revient à une règle fixe. |

## Contenu

| Dossier | Contenu |
|---|---|
| `rapport/` | Rapport LaTeX et PDF, figures |
| `notebooks/` | 4 notebooks exécutés : données, plan utilisateur, plan de contrôle, agent |
| `src/` | Code commun |
| `testbed/` | Banc d'essai Open5GS + UERANSIM (WSL). À n'utiliser que dans ce lab isolé. |
| `protocole/` | Protocole écrit avant les résultats, et ses amendements |
| `results/` | Résultats JSON ; `invalides/` garde une version erronée pour mémoire |
| `tests/` | Contrôles automatiques |

## Reproduire

Données (CC BY 4.0) à placer dans `data/raw/` :
[5G-NIDD](https://etsin.fairdata.fi/dataset/9d13ef28-2ca7-44b0-9950-225359afac65) (`nidd/BS1_each_attack_csv.zip`, `nidd/BS2_each_attack_csv.zip`)
et [5GC PFCP](https://zenodo.org/records/7888347) (`pfcp/*.zip`). Les captures du banc d'essai vont dans `data/testbed/`.

```powershell
uv venv --python 3.11 .venv
uv pip install --python .venv torch --index-url https://download.pytorch.org/whl/cpu
uv pip install --python .venv -r requirements.txt
.venv\Scripts\python src/pfcp_public.py            # fenêtres des captures publiques
.venv\Scripts\python src/run_nidd.py publie        # puis : corrige, sans_ttl
.venv\Scripts\python src/run_pfcp.py
.venv\Scripts\python src/agent.py                  # demande Ollama et llama3.2:3b
.venv\Scripts\python src/chiffres_tex.py           # nombres du rapport
.venv\Scripts\python src/figures.py
.venv\Scripts\python src/build_notebooks.py
.venv\Scripts\python -m pytest tests
cd rapport; pdflatex main; pdflatex main
```
