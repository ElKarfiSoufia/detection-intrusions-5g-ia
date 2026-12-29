# Détection intelligente des cyberattaques dans les réseaux 5G/6G par l'IA

Projet du module « Sécurité des réseaux émergents », INPT, 3e année cycle ingénieur télécom. Encadrant : Pr A. Chaoub.
Auteurs : AHOULIMI Bidenim, LAZAAR El Mehdi, EL KARFI Soufia, BENSELLOUM Nizar, ABOUBAKAR Sidiki.

**À lire d'abord : `rapport/main.pdf`**, puis les notebooks dans l'ordre.

## Résultats en bref

| Question | Réponse |
|---|---|
| Les données sont-elles fiables ? | Non. 281 529 attaques UDP de 5G-NIDD sont étiquetées « Benign » (erreur [déjà signalée](https://github.com/Faiz7557/5g-nidd-ids-audit)), et les CSV de 5GC PFCP sont étiquetés selon l'adresse. |
| Un modèle marche-t-il sur une autre station ? | Oui pour les attaques connues : F1 moyen de 0,91 à 0,97, étiquettes corrigées et raccourcis retirés. |
| Et face à une attaque inconnue ? | Non : l'autoencodeur est instable et sonne trop souvent à tort. |
| Peut-on distinguer une attaque d'une affluence ? | Oui, avec les bonnes variables : 42 % de fausses alertes avec des volumes, 5 % avec des proportions (même détecteur). Une règle simple n'en donne aucune sur N4. |
| Un petit LLM peut-il choisir la réaction ? | Non : 12 bonnes décisions sur 39, même avec les règles écrites. La décision revient à une règle fixe. |

## Contenu

| Dossier | Contenu |
|---|---|
| `rapport/` | Rapport LaTeX et PDF, figures |
| `notebooks/` | 4 notebooks exécutés : données, plan utilisateur, plan de contrôle, agent |
| `src/` | Code commun |
| `testbed/` | Banc d'essai Open5GS + UERANSIM (WSL). À n'utiliser que dans ce lab isolé. |
| `data/testbed/` | Captures du banc d'essai (compressées) |
| `protocole/` | Protocole écrit avant les résultats, et ses amendements |
| `results/` | Résultats JSON ; `invalides/` garde les versions erronées pour mémoire |
| `tests/` | Contrôles automatiques |

## Reproduire

Données publiques (CC BY 4.0) à placer dans `data/raw/` :
[5G-NIDD](https://etsin.fairdata.fi/dataset/9d13ef28-2ca7-44b0-9950-225359afac65) (`nidd/BS1_each_attack_csv.zip`, `nidd/BS2_each_attack_csv.zip`)
et [5GC PFCP](https://zenodo.org/records/7888347) (`pfcp/*.zip`).

```powershell
uv venv --python 3.11 .venv
uv pip install --python .venv torch --index-url https://download.pytorch.org/whl/cpu
uv pip install --python .venv -r requirements.txt
$p = ".venv\Scripts\python"
& $p src/audit_pfcp.py                       # audit des CSV PFCP
& $p src/pfcp_public.py                      # fenêtres des captures publiques
foreach ($v in "publie","corrige","avec_ttl","avec_horodatage","ameliore") { & $p src/run_nidd.py $v }
& $p src/run_pfcp.py                         # banc d'essai : N4, N2, N3
& $p src/agent.py                            # demande Ollama et llama3.2:3b
& $p src/chiffres_tex.py; & $p src/figures.py; & $p src/build_notebooks.py
& $p -m pytest tests
cd rapport; pdflatex main; pdflatex main
```

## Banc d'essai (facultatif)

Les captures sont déjà dans `data/testbed/`. Pour les refaire, sous Linux ou WSL, en root, avec Open5GS 2.8, MongoDB et
UERANSIM compilé dans `$IDS5G_BASE/UERANSIM` :

```bash
export IDS5G_BASE=~/ids5g
bash testbed/campagne.sh initiale        # environ 22 minutes
bash testbed/campagne.sh confirmation    # environ 20 minutes
```

Les scripts créent leurs propres espaces réseau et ne modifient pas `/etc/open5gs`. Ils génèrent du trafic d'attaque :
**à n'utiliser que dans ce laboratoire isolé**, jamais sur un réseau réel.

## Crédits

`data/processed/pfcp_public_fenetres.parquet` est dérivé du jeu 5GC PFCP (G. Amponis et al., CC BY 4.0). Les autres sources
sont citées dans le rapport.
