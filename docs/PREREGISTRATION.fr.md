# Préenregistrement v1

🇬🇧 [English](PREREGISTRATION.md) | 🇫🇷 Français


Engagé avant qu'aucun résultat d'expérience n'existe. Les changements après l'obtention de résultats ne sont autorisés que sous forme d'amendements datés (section 8) ; les seuils d'origine restent visibles.

## 1. Hypothèses

- H1 : le scoring au niveau de l'entité surpasse la détection basée sur l'IP sur les scénarios centrés sur le jeton, à budget d'alerte égal.
- H2 : le scoring cumulatif multi-signaux surpasse la meilleure baseline simple par entité. Si ce n'est pas le cas, la complexité ajoutée n'est pas justifiée.
- H3 : un utilisateur qui découvre l'outil atteint une alerte utile en 15 minutes ou moins.

## 2. Pic d'exploration CrowdSec (temps imparti : 1 jour)

Question : CrowdSec peut-il exprimer les détections centrales avec des scénarios groupés par jeton ?

- Q1 : « un jeton utilisé depuis N IP distinctes dans une fenêtre » (distinct + groupby sur le jeton)
- Q2 : « un jeton énumérant de nombreux chemins normalisés distincts » (distinct sur le chemin)
- Q3 : signaux faibles cumulatifs par jeton (bayésien ou compartiment conditionnel)
- Q4 : une décision peut-elle cibler une portée non-IP (jeton/identité) ?
- Q5 : un bouncer peut-il agir sur cette portée (révoquer ou restreindre un jeton) ?

Résultats attendus :
- Q1-Q3 tous reproductibles : le plan B devient le défaut (collection CrowdSec MCP + bouncer conscient du jeton + le benchmark). Le moteur n'est construit que si le benchmark montre ensuite un écart mesuré.
- Q3 non reproductible (scoring cumulatif avec décroissance sur des signaux hétérogènes) : le moteur est justifié sur ce delta précis.
- Q4/Q5 négatifs : un exécuteur au niveau du jeton est une contribution distincte indépendamment de la détection.

Consigner le résultat dans spike/RESULT.md avec les scénarios exacts utilisés.

## 3. Protocole d'évaluation

- Unité : l'acteur, pas l'événement. Un acteur hostile est détecté si une alerte se déclenche sur l'une de ses entités pendant sa phase d'attaque. Un acteur bénin est un faux positif si une alerte se déclenche sur l'une de ses entités.
- Budget d'alerte : au plus 5 alertes pour 10 000 acteurs actifs par jour, mesuré sur un rejeu bénin qui inclut les faux négatifs difficiles (CGNAT, crawlers vérifiés, intégrations à fort volume, tempêtes de réessai après expiration de jeton, agents LLM légitimes).
- Métriques à budget égal : rappel au niveau de l'acteur, précision, temps médian de détection, acteurs légitimes qu'un mode d'application (enforce) aurait bloqués.
- Incertitude : intervalles de confiance à 95 % par bootstrap en grappes sur les gabarits de scénarios, et non sur les événements. Rapporter la taille d'échantillon effective.

Baselines :
- B0 : seuils sur l'IP seule
- B1 : scénarios CrowdSec groupés par jeton (issus du pic d'exploration)
- B2 : EWMA / z-score par jeton
- B3 : Navil, uniquement si le trafic peut être rejoué contre lui (optionnel)

## 4. Découpage des jeux de données (figé maintenant)

- Familles de développement (utilisées pour le réglage) : credential_stuffing, endpoint_enumeration, scraping, token_abuse.
- Familles de test (jamais utilisées pour le réglage) : distributed, low_and_slow, agent_impersonation, mcp_read_then_export.
- Rapportées séparément : prompt_injection (signal externe), attack_on_defender (test de sécurité du défenseur), unique_key_flood (robustesse).
- Le jeu de test est généré une seule fois ; son SHA-256 est consigné ici au moment du gel : TODO.
- Une partie du trafic bénin provient d'agents réels appelant des serveurs MCP simulés.
- Un attaquant adaptatif en boîte blanche (qui connaît les règles) est évalué séparément ; rapporter le coût d'évasion.

## 5. Seuils go / no-go

Sur les familles de test, au budget d'alerte ci-dessus, contre la meilleure de B0-B3 :

- G1 : rappel d'au moins +15 points absolus, avec la borne inférieure de l'IC à 95 % d'au moins +5 points.
- G2 : temps médian de détection pas pire que la meilleure baseline.
- G3 : au plus 1 acteur légitime sur 10 000 serait bloqué en simulation d'application (enforce).
- G4 : au moins 3 testeurs externes (hors du cercle de l'auteur) ; temps médian depuis le git clone jusqu'à la première alerte nommant l'identité hostile injectée : 15 minutes ou moins, et aucun testeur ne dépasse 30 minutes.

Décision :
- GO moteur : G1-G4 tous atteints.
- GO plan B : pic Q1-Q3 positif et G1 non atteint contre B1/B2.
- NO-GO moteur : publier uniquement le benchmark et les baselines.

## 6. Règles anti-circularité

- Découper par famille de scénarios, jamais par graine aléatoire.
- Le jeu de test n'est pas inspecté pendant le développement.
- Aucune règle, aucun seuil ni prompt n'est modifié après consultation des résultats de test sans un amendement.
- Les résultats synthétiques sont rapportés comme couverture de scénarios, pas comme performance en production.

## 7. Échéance

Date de décision go/no-go : YYYY-MM-DD (fixée à environ 6 semaines après le premier commit ; tout glissement exige un amendement).

## 8. Amendements

### Amendement 1 (2026-12-13, avant tout résultat de benchmark)

Motif : taille d'échantillon. Avec zéro fausse alerte parmi N acteurs bénins, la
borne supérieure unilatérale à 95 % du taux de fausses alertes est d'environ 3/N
(une fausse alerte : 4,7/N). Les jeux mixtes dev/test contiennent environ 200
acteurs bénins, ils ne peuvent donc pas soutenir un budget de 5 pour 10 000.

Modification de la section 3 (budget d'alerte) :
- Le budget est mesuré sur un rejeu séparé bénin uniquement d'au moins 10 000
  acteurs bénins (générateur : --no-hostile --benign-counts ...), sur la fenêtre
  standard de 8 heures.
- Unité : alertes pour 10 000 acteurs bénins par fenêtre de 8 heures (pas
  d'extrapolation à la journée).
- Le critère utilise la borne supérieure de Poisson unilatérale exacte à 95 % de
  ce taux : elle doit être <= 5.
- Le seuil d'alerte est calibré sur le rejeu bénin dev uniquement et appliqué
  inchangé aux familles de test.

Note : 5 pour 8 heures est environ 3 fois plus indulgent par heure que le
« 5 par jour » d'origine. L'alternative plus stricte (2 par fenêtre)
nécessiterait environ 25 000 acteurs bénins.

### Amendement 3 (2026-12-14, avant tout résultat sur le découpage test)

Protocole du candidat.
1. Candidat v0 (tag candidate-v0) sur dev : rappel de 0,56 contre 0,52 pour la meilleure baseline B_union,
   gain apparié de +4,7 points (bootstrap en grappes à 95 % : -4,7 à +15,6). Conservé comme historique.
2. Au plus deux autres itérations du candidat sur dev, en utilisant uniquement des signaux définis sur les champs
   du schéma et indépendants de toute famille de scénarios (déviation par rapport à la ligne de base d'identité,
   régularité du rythme, nouveauté des routes).
3. Puis gel : consigner ici le hash du commit git et le SHA-256 des événements test, générer
   une seule fois le découpage test, lancer evaluate une fois et rapporter le résultat quel qu'il soit.
4. Aucun changement des seuils, poids ou demi-vie après consultation des résultats test.
5. Divulgation : le même auteur a écrit les familles de test et les champs du schéma utilisés par le candidat
   (état de vérification, sondage -32602, deltas d'identifiants). Une réussite sur test en dépend en partie
   et doit être rapportée avec cette réserve.

### Amendement 4 (2026-12-20, avant tout résultat sur le découpage test)

1. Règle de calibration (identique pour tous les détecteurs) : le seuil est le plus petit seuil
   produisant zéro fausse alerte sur les rejeux bénins dev uniquement regroupés (2 graines x 10 162 acteurs, fenêtre de 8 h).
   Justification : calibrer à la limite du budget puis tenter de démontrer cette même limite sur une population
   de taille similaire échoue par construction (observé : le candidat a eu 2 fausses alertes, borne supérieure 95 %
   de 6,20 pour 10 000, sur une nouvelle population dev).
2. Démonstration du budget : sur un rejeu bénin uniquement exclu de la calibration (graine dev 1003
   pour la répétition ; rejeu bénin avec les paramètres test pour l'exécution officielle), la borne supérieure
   exacte de Poisson unilatérale à 95 % du nombre de fausses alertes pour 10 000 acteurs bénins doit être <= 5
   (au plus 1 fausse alerte pour environ 10 000 acteurs).
3. Convention de comptage : une alerte est comptée par entité alertée (token, client, ip, ua_fp), ce qui est
   conservateur pour les détecteurs qui notent plusieurs clés. Un acteur bénin est considéré comme « bloqué »
   s'il possède une entité alertée.
4. G3 est mesuré sur ce rejeu bénin exclu de la calibration (acteurs bénins bloqués <= 1 pour 10 000).
   G4 (test d'installation externe) n'est pas couvert par le harnais et reste en attente.
5. État gelé : le hash du commit git du candidat et le SHA-256 des événements test sont consignés ici AVANT
   le lancement de l'évaluation test (voir docs/CANDIDATE_LOG.md).

### Amendement 5 (2026-12-21, après l'unique évaluation du découpage test du candidat v2)

Résultat de l'exécution préenregistrée (candidat v2 gelé, seuils calibrés sur dev) :
- G1 : RÉUSSI. 48/64 contre 16/64 (meilleure baseline B0a) : +50,0 points, bootstrap en grappes à 95 % +25,0 à +75,0.
- G2 : non atteint (temps médian de détection 17,5 s contre 13,4 s pour B0a ; les médianes portent sur des ensembles détectés différents).
- G3 / budget : non atteint. 3 acteurs bénins bloqués sur 10 162 (6 alertes ; borne sup. 95 % 11,65 pour 10 000
  par alertes, 7,63 par acteur). Les quatre baselines : 0 fausse alerte.
- G4 : non évalué.
- Décision : pas de GO pour le moteur. La règle de décision ne couvrait pas « G1 atteint, G3 non atteint » ;
  cet oubli est consigné ici comme une lacune du préenregistrement.

Écart de protocole : le commit gelé du candidat et le SHA-256 du rejeu bénin test uniquement ont été consignés
avant l'évaluation, mais pas le SHA-256 final des événements test. L'empreinte des événements test a été
consignée après l'évaluation. Les deux empreintes sont
d83fad1ab75fd1c7cca4da7f6a5099971f832bfb5a8802beb830f56745535bef (test) et
f7c1ca8116e2f4c4f86e37ee9604548983264ec92e42b01c047476eca92700b5 (test bénin uniquement), consignées après coup
et reproduites indépendamment depuis le générateur.

Le découpage test utilisé ici est consommé pour cette lignée du candidat. Toute version ultérieure du candidat
nécessite un nouveau découpage test préenregistré (nouvelles graines, nouveau tirage des paramètres bénins).
Post-mortem exploratoire (non utilisé pour modifier le candidat gelé) : les fausses alertes proviennent de
3 intégrations de synchronisation bénignes dont les cycles sont plus courts que la plage dev (12 à 20 s) ;
les alertes collatérales du jeu mixte viennent d'identifiants d'application partagés entre agents hostiles et bénins.
