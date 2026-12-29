# Protocole d'évaluation — figé avant les résultats

**Projet** : Détection intelligente des cyberattaques dans les réseaux 5G/6G par l'IA.
**Auteurs** : AHOULIMI Bidenim, LAZAAR El Mehdi, EL KARFI Soufia, BENSELLOUM Nizar, ABOUBAKAR Sidiki.
**Encadrant** : Pr A. Chaoub.
**Date de rédaction** : 29 décembre 2026, avant tout entraînement évalué.

Ce document fixe, avant de voir le moindre score, la question posée, les données, les
variables, les découpages, les méthodes, les métriques et les critères de réussite. Le but
est d'éviter le biais le plus courant d'une telle étude : régler le détecteur jusqu'à ce
qu'il gagne sur les données de test. Un résultat obtenu ainsi peut décevoir, mais il est
fiable. L'ordre est attesté par l'historique Git du dépôt.

## 1. Question

Un détecteur d'intrusions entraîné sur une station de base, et sur un ensemble d'attaques
connues, reste-t-il efficace (a) sur une **autre** station de base, et (b) face à une
**attaque jamais vue** à l'entraînement ? Et sur le plan de contrôle du cœur 5G, un modèle
appris uniquement sur du trafic normal détecte-t-il une attaque de signalisation sans crier
à tort sur une montée de charge légitime ?

## 2. Jeux de données

- **Plan utilisateur — 5G-NIDD** (Université d'Oulu, CC BY 4.0). Flux Argus par attaque,
  deux stations de base : **BS1** (728 316 flux, 44,1 % malveillants) et **BS2** (487 574
  flux, 27,7 % malveillants). Huit familles d'attaque plus le trafic bénin : HTTPFlood,
  UDPFlood, SlowrateDoS, SYNFlood, SYNScan, TCPConnectScan, UDPScan, ICMPFlood.
- **Plan de contrôle — 5GC PFCP** (K3Y / projet SANCUS, CC BY 4.0). Captures brutes de
  l'interface N4, quatre attaques enregistrées chacune un jour distinct : inondation
  d'établissement (05/10), de suppression (13/10), de modification DROP (01/11) et DUPL
  (22/11) de sessions PFCP.
- **Plan de contrôle — testbed** (le nôtre) : Open5GS 2.8 + UERANSIM, isolé dans deux
  espaces réseau dédiés, capture N4 au point d'observation UPF.

### 2.1. Audit d'étiquetage de PFCP — défaut constaté

Les CSV « prêts à l'emploi » de PFCP (Balanced PFCP APP Layer) sont **mal étiquetés** :
l'étiquette suit l'adresse IP, pas le contenu du flux.

- Tout flux impliquant l'adresse de l'attaquant (`.120`) est marqué malveillant ; tout flux
  `.107 ↔ .110` est marqué « Normal », y compris les inondations de suppression et de
  modification qui usurpent l'adresse `.107`.
- Conséquence mesurée : la colonne « DeletionRequest » totalise **0** dans tout le jeu, alors
  que les captures contiennent **83 084** requêtes de suppression sur le jour correspondant.
  La classe « Normal » contient en moyenne 27 paquets non comptés par aucune variable.

Nous **n'utilisons donc pas** ces CSV. Les variables du plan de contrôle sont recalculées à
partir des captures brutes par notre propre extracteur (`src/pfcp.py`), identique pour les
captures publiques et pour le testbed.

### 2.2. Ce que PFCP public peut et ne peut pas établir

Les captures publiques sont saturées par l'inondation : 6 à 9 requêtes de session par
seconde pendant 4 h, contre une poignée de messages de session légitimes. Il n'existe donc
**pas de classe bénigne propre** dans ces captures. Elles servent uniquement de **test de
rappel externe** (l'attaque est-elle détectée ?). La mesure des **fausses alertes** sur le
plan de contrôle se fait **sur le testbed**, qui produit du trafic normal maîtrisé.

## 3. Variables et colonnes exclues

- **5G-NIDD** : 31 variables numériques de comportement de flux (durée, débits, tailles
  moyennes, compteurs de paquets, TTL, sauts…). Sont **exclues** les colonnes qui trahissent
  l'étiquette sans décrire le trafic : identifiants (`SrcId`, `Rank`, `Seq`), temps absolus
  (`StartTime`, `LastTime`), position dans la capture (`Offset`), adresses et ports
  (`SrcAddr`, `DstAddr`, `Sport`, `Dport`), adresses MAC et VLAN. Vérifié : aucune de ces
  colonnes ne subsiste dans la matrice d'entrée.
- **PFCP** (18 variables, `src/pfcp_features.py`) : fenêtres de 1 s au point N4 — messages/s,
  requêtes par type, ratio requêtes/réponses, part de battements de cœur, SEID uniques,
  échecs (cause ≠ succès), taille moyenne, inter-arrivées. **Aucune adresse ni port** n'entre
  dans les variables.

## 4. Découpages et règles figées

1. **5G-NIDD, station croisée** : réglage (choix du seuil, hyperparamètres) **uniquement sur
   BS1** ; **BS2 n'est pas touchée** avant l'évaluation finale. On rapporte BS1→BS1 (par blocs
   temporels disjoints) **et** BS1→BS2.
2. **5G-NIDD, attaque inconnue** : *leave-one-attack-out* — pour chaque famille, on retire
   ses flux de l'entraînement et on mesure le rappel sur cette famille seule.
3. **Découpage temporel** : jamais aléatoire. Entraînement et test sont des **blocs de temps
   disjoints** (début de capture / fin de capture), pour ne pas mélanger deux moitiés d'un
   même flux.
4. **Seuils** : fixés sur un sous-ensemble de **validation bénigne**, jamais sur le test.
5. **PFCP** : le modèle bénin est entraîné sur des fenêtres **normales du testbed** ; le
   rappel est mesuré sur les quatre attaques publiques **et** sur les attaques du testbed.
   *Leave-one-attack-out* y équivaut à *leave-one-day-out* (chaque attaque = un jour).
6. **Jamais** mélanger attaques publiques et trafic bénin du testbed dans un même entraînement
   (le modèle apprendrait la source, pas l'attaque).

## 5. Méthodes comparées

- **Seuil** sur une variable de débit (référence simple à battre).
- **Random Forest** (supervisé).
- **XGBoost** (supervisé).
- **Autoencodeur** entraîné sur le trafic normal seul (non supervisé), pour les attaques
  inconnues et le plan de contrôle.

## 6. Métriques et intervalles de confiance

- **F1 macro**, **rappel par attaque**, **taux de fausses alertes (FPR)**, **latence de
  décision** (temps par fenêtre/flux).
- Intervalles de confiance à 95 % par **bootstrap** ; pour les flux liés (même capture),
  bootstrap par **blocs**. Un écart est dit significatif quand son intervalle exclut 0.

## 7. Critères de réussite — hypothèses datées

- **H1** : un modèle supervisé dépasse le seuil simple sur BS1→BS1 (F1 macro, IC exclut 0).
- **H2 (transfert station)** : sur BS1→BS2, le F1 macro reste **≥ 0,80**. *Prédiction : la
  performance baissera par rapport à BS1→BS1 ; l'ampleur de la baisse est l'objet du rapport.*
- **H3 (attaque inconnue)** : l'autoencodeur détecte (rappel ≥ 0,50 à FPR ≤ 0,05) **au moins 5
  des 8** familles retirées. *Les scans furtifs sont attendus comme les plus difficiles.*
- **H4 (plan de contrôle)** : sur le testbed, le modèle bénin détecte les 3 attaques (rappel
  ≥ 0,90) avec **FPR ≤ 0,05**, la montée de charge légitime (reconnexion massive) comptant
  comme négatif difficile.
- **H5 (rappel externe)** : le même modèle bénin, appliqué aux captures PFCP publiques,
  détecte les 4 attaques (rappel ≥ 0,90).

## 8. Testbed — attaques et réaction

- **Attaques** (depuis le lab uniquement) : (a) inondation PFCP par un faux SMF interne,
  (b) tempête d'enregistrements d'UE non provisionnés, (c) inondation UDP depuis un UE.
- **Agent de triage** (LLM local, Ollama) : à partir d'une alerte, il choisit **une action
  dans une liste fermée** (bloquer une source, limiter un débit, ne rien faire) et la
  justifie. Il n'agit **que dans le lab**. On mesure le service (débit UE, succès
  d'établissement) **avant et après** la contre-mesure.

## 9. Ce qui est figé

À la date de ce commit, sont figés : la question, les jeux de données, l'audit PFCP, la
liste des variables et des colonnes exclues, les découpages, les méthodes, les métriques et
les critères H1–H5. Tout écart ultérieur sera consigné comme amendement daté, et les
résultats invalides conservés, comme dans le rapport de référence du laboratoire.

## 10. Amendements datés (après le gel)

- **A1 (5G-NIDD, découpage)** — 29 décembre 2026. Le protocole prévoyait un découpage par
  blocs de temps. À l'exécution, l'horodatage `StartTime` de 5G-NIDD s'est révélé non
  numérique (format `mm:ss` par fichier, sans horloge commune), et 70 % des flux de BS1 sont
  des doublons exacts. Nous retirons donc les doublons exacts et utilisons un **découpage
  stratifié** (chaque flux Argus est un enregistrement complet, non scindé). BS2 reste
  intacte jusqu'à l'évaluation finale. Les résultats de H1 obtenus avec l'ancien découpage
  (invalides) sont conservés dans l'historique.
- **A2 (plan de contrôle, détecteur)** — 29 décembre 2026. Le protocole mentionnait un
  autoencodeur. Le testbed ne fournit que ~120 fenêtres bénignes : un **détecteur PCA
  robuste** (plus adapté aux petits échantillons) est utilisé sur le plan de contrôle.
  L'autoencodeur reste employé sur le plan utilisateur (H3), où les données sont abondantes.
