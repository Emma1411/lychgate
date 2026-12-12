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

(aucun pour l'instant)