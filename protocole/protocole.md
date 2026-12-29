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
  flux, 27,7 % malveillants [erreur de lecture, voir A3 : 85,5 %]). Huit familles d'attaque plus le trafic bénin : HTTPFlood,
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

- **5G-NIDD** : 31 variables [27 depuis A7] numériques de comportement de flux (durée, débits, tailles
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
   BS1** ; **BS2 n'est pas touchée** avant l'évaluation finale [non respecté, voir section 10]. On rapporte BS1→BS1 (par blocs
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

## 10. Amendements datés (après le gel, 29 décembre 2026)

Aucun réglage n'a été choisi d'après BS2, mais BS2 **a été évaluée trois fois** avant la
version finale, à cause des erreurs décrites ici. Elle n'est donc plus un test « jamais vu »
au sens strict.

- **A1 — découpage de H1.** `StartTime` est au format `mm:ss`, sans horloge commune : le tri
  temporel prévu ne triait rien, et l'entraînement et le test ne contenaient pas les mêmes
  attaques. Découpage remplacé par un tirage stratifié 70/30 après retrait des flux identiques.
  H1 mesure donc une situation facile, et sert seulement de point de comparaison.
- **A2 — détecteur du plan de contrôle.** Trop peu de fenêtres normales pour un autoencodeur :
  remplacé par un détecteur PCA. Une seconde capture normale, plus longue, a été faite après un
  premier résultat (FPR de 0,09 sur 11 fenêtres). Le résultat retenu est celui de la seconde.
- **A3 — étiquettes de 5G-NIDD (écrit avant de lancer l'évaluation corrigée).**
  (a) Dans `UDPFlood2.csv`, « Label » vaut « UDPFlood » et non « Malicious » : notre premier
  chargement comptait 281 529 attaques comme normales. Étiquette désormais tirée de
  « Attack Type », totaux vérifiés contre ceux publiés.
  (b) `UDPFlood1.csv` (BS1) contient les 286 197 enregistrements de `UDPFlood2.csv` (BS2), et
  les 281 529 flux d'attaque y sont étiquetés « Benign ». Ces copies sont retirées de BS1. H1,
  H2 et H3 sont rapportées avec les étiquettes publiées ET corrigées ; critères inchangés.
  (c) Ajouts : variante sans TTL ni nombre de sauts ; référence simple calculée aussi sur BS2 ;
  autoencodeur répété sur 5 graines ; intervalles par blocs de 1 000 flux consécutifs.
- **A4 — plan de contrôle, analyse exploratoire.** Ajout, après avoir vu les données, d'une
  règle simple : la part de requêtes de session restées sans réponse favorable. Non
  pré-enregistrée, elle est présentée comme telle.
- **A5 — testbed.** La tempête d'enregistrements et l'inondation UDP ont été jouées mais
  capturées sur la mauvaise interface : aucune mesure exploitable. H4 ne porte donc que sur
  les trois variantes d'inondation PFCP.

- **A6 — agent et fausses alertes de H3.** Une première version de l'agent avait dans ses
  consignes une alerte identique à celle du test : résultat écarté, agent réévalué sur 24 alertes
  réelles, sans le nom de l'attaque. Pour H3, les fausses alertes sont données par type de flux
  (chiffre comparé au critère) et en comptant chaque flux répété.

### Second gel, après l'évaluation critique du projet (29 décembre 2026)

Écrit **avant** les nouvelles captures et les nouveaux calculs.

- **A7 — variables.** `IdleTime` contenait un horodatage Unix, constant par session : retiré. Le jeu de
  variables **principal** exclut aussi le TTL et le nombre de sauts (27 variables). Quatre variantes :
  étiquettes publiées ; corrigées (principale) ; corrigées avec TTL ; corrigées avec horodatage.
  Ajouts : transfert dans les deux sens (BS1 vers BS2 et BS2 vers BS1) ; score sur les seuls flux dont
  le profil exact n'existe pas dans l'entraînement. Critères H1, H2 et H3 inchangés.
- **A8 — changements non déclarés jusqu'ici.** La transformation `log1p` de l'autoencodeur a été ajoutée
  après un premier résultat de 0/8 (mesuré sur BS1). Les forêts sont passées de 200 à 120 arbres et
  XGBoost de 300 à 250, pour la vitesse, alors que des scores sur BS2 avaient déjà été vus.
- **A9 — plan de contrôle, nouvelle évaluation.** Quatre sessions légitimes enregistrées séparément :
  `normal_app` (apprentissage du PCA), `normal_reg` (seuil, 95e centile), `normal_test` et `affluence`
  (test). Les inondations PFCP déjà captées servent au rappel. Intervalles de Wilson à 95 %.
  Les anciennes captures normales ne servent plus à l'évaluation.
- **A10 — la règle simple devient une hypothèse, H6.** Règle inchangée : au moins 3 requêtes de session
  d'une même seconde sans réponse favorable. H6 : au plus 5 % de fausses alertes sur `normal_test` et sur
  `affluence`, et rappel d'au moins 0,90 à partir de 10 requêtes d'attaque par seconde.
- **A11 — tempête d'enregistrements (N2) et inondation UDP (N3), H7.** Même principe, fixé d'avance.
  N2 : alerte si, sur 10 s, au moins 3 demandes d'enregistrement n'aboutissent pas (messages
  InitialUEMessage moins InitialContextSetup). N3 : alerte si le débit montant dépasse deux fois le
  maximum vu dans `normal_app` et `normal_reg` et si le trafic descendant est inférieur à 20 % du montant.
  H7 : chaque attaque est détectée en 10 s au plus, avec au plus 5 % de fausses alertes sur
  `normal_test` et `affluence`.
- **A12 — agent.** Les 12 alertes d'attaque précédentes étaient toutes identiques. Nouvelle évaluation sur
  des alertes distinctes venant des trois interfaces. Bonne réponse fixée d'avance : bloquer la source
  pour un faux SMF ou un abonné qui inonde ; limiter le débit pour une tempête passant par la station de
  base, car la bloquer couperait tous ses abonnés ; ne rien faire pour le trafic légitime.

- **A13 — amélioration exploratoire, trouvée APRÈS avoir vu les résultats sur BS2.** Le balayage TCP
  Connect restait invisible. Ajouter seulement le protocole de transport n'y change rien ; peser seulement
  chaque profil par sa fréquence non plus ; les deux ensemble le rendent détectable. Rapporté à part
  (variante `ameliore`), sans modifier le verdict de H2.

- **A14 — panne pendant l'évaluation de l'agent.** Une première exécution de A12 donnait 39/39 au modèle
  de langage. C'était faux : une mise à jour d'Ollama avait effacé le modèle, et la règle de secours
  répondait à sa place. Résultat écarté ; l'évaluation s'arrête désormais si le modèle ne répond pas.

### Troisième gel, avant la campagne de confirmation (29 décembre 2026)

- **A15 — des volumes aux proportions, hypothèse H8.** Constat fait APRÈS avoir vu `normal_test` et
  `affluence`, donc exploratoire : les détecteurs appris confondent affluence et attaque quand on leur donne
  des volumes, et presque plus quand on leur donne des proportions. À confirmer sur des sessions nouvelles.
  Variables figées : `ratio_req_rsp`, `part_hb`, `part_echecs`, `part_seid_neufs`. Détecteur principal figé :
  One-Class SVM (nu = 0,05, noyau RBF, variables centrées et réduites), appris sur `normal_app`, seuil au
  95e centile de `normal_reg`. **H8** : au plus 5 % de fausses alertes sur `normal_test2` et sur `affluence2`, et
  rappel d'au moins 0,90 dès 2 requêtes d'attaque par seconde (inondations diluées dans `normal_test2`).
  PCA, Isolation Forest et Local Outlier Factor sont rapportés à titre de comparaison, sans critère.
- **A16 — confirmation des règles.** Les règles de H6 et H7 sont réappliquées sans changement à
  `normal_test2` et `affluence2`. La tempête et l'inondation UDP sont rejouées trois fois chacune.
  Session ajoutée, `echecs2` : activité normale avec deux téléphones inconnus du réseau, donc refusés
  légitimement. Aucun critère : on mesure combien de fausses alertes la règle N2 produit alors.
- **A17 — plan utilisateur.** Référence supplémentaire : un arbre de décision de profondeur 3. Random Forest et
  XGBoost sont répétés sur 5 graines ; on rapporte la moyenne et l'étendue. Verdict de H2 rendu sur la
  plus mauvaise des graines.

- **A18 — constats faits pendant la confirmation.** (a) Les deux fausses alertes de la règle N2 viennent de
  demandes arrivées 10 à 40 ms avant la fin d'une tranche de 10 s et abouties dans la suivante. La règle n'a
  pas été modifiée : H7 est déclarée vérifiée en partie. (b) Une mesure du blocage (24 022 paquets) a été
  écartée et refaite : une première attaque tournait encore, le script n'arrêtait pas le bon processus.

### Résultats invalides, conservés pour mémoire (F1 macro)

| Version | H1 RF / XGB | H2 RF / XGB | H3 | Défaut |
|---|---|---|---|---|
| v1 | 0,354 / 0,354 | 0,922 / 0,678 | 0/8 | A1 et A3a |
| v2 | 1,000 / 1,000 | 0,974 / 0,678 | 6/8 | A3a |
| v3 | 1,000 / 1,000 | 0,394 / 0,632 | 7/8 | A3b (étiquettes publiées) |
| v4 | 1,000 / 1,000 | 0,961 / 0,932 | 6/8 | A7 (horodatage caché et TTL) |
