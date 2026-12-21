# lychgate

🇬🇧 [English](README.md) | 🇫🇷 Français

Un benchmark ouvert et reproductible pour détecter le trafic abusif d'agents IA sur les API et les serveurs MCP,
avec des baselines, un protocole d'évaluation préenregistré et un détecteur expérimental.

**Statut : recherche en pré-alpha. Le projet ne contient pas de moteur prêt pour la production.** Les résultats ci-dessous
proviennent d'une exécution préenregistrée sur des données synthétiques. Le détecteur expérimental a satisfait un critère
et en a manqué deux.

## Pourquoi

Le trafic des agents ne se rattache pas simplement aux adresses IP : IP cloud tournantes ou partagées, en-têtes de navigateur
usurpés, longues sessions et séquences d'appels d'outils. La plupart des outils s'appuient sur l'IP. lychgate pose une
question mesurable : une détection fondée sur les identités (jeton, client, agent utilisateur) et sur des signaux propres
aux agents et à MCP surpasse-t-elle des baselines simples au même budget de fausses alertes, et résiste-t-elle à un changement
de forme du trafic bénin ?

## Résultats de l'exécution préenregistrée (candidat v2, gelé avant la génération du découpage test)

Fenêtre de 8 h. Calibration : plus petit seuil produisant zéro fausse alerte sur deux rejeux bénins regroupés
(2 x 10 162 acteurs). Test : 64 acteurs hostiles répartis dans 16 grappes tenues à l'écart, plus un rejeu bénin distinct
de 10 162 acteurs généré avec une plage de paramètres bénins plus large.

| Détecteur | Rappel (64 hostiles) | IC à 95 % | Acteurs bénins bloqués (10 162) |
|---|---|---|---|
| B0a : débit de requêtes par IP | 0,25 | 0,06 - 0,50 | 0 |
| B0b : échecs d'authentification par IP | 0,12 | 0,00 - 0,31 | 0 |
| B2 : EWMA par jeton | 0,00 | - | 0 |
| B_union : B0b ou B2 | 0,12 | 0,00 - 0,31 | 0 |
| Candidat lychgate v2 | **0,75** | 0,50 - 0,94 | **3** |

| Critère | Résultat |
|---|---|
| G1 : gain d'au moins 15 points sur la meilleure baseline (apparié, borne inférieure d'au moins 5) | **Atteint** : +50,0 points (IC 95 % +25,0 à +75,0) |
| G2 : temps médian de détection au plus égal à celui de la meilleure baseline | Non atteint (17,5 s contre 13,4 s) |
| G3 : budget de fausses alertes (au plus 5 pour 10 000 acteurs, borne sup. à 95 %) et au plus 1 acteur bénin bloqué pour 10 000 | **Non atteint** : 3 acteurs bénins signalés, borne sup. 11,65 pour 10 000 |
| G4 : test d'installation par des utilisateurs externes | Non évalué |

Ce que ces résultats montrent, et ce qu'ils ne montrent pas :
- Le candidat détecte tous les acteurs dans trois des quatre familles d'attaque tenues à l'écart (usurpation d'agent,
  abus distribué derrière une identité, lecture puis export via MCP). B0a détecte aussi l'usurpation d'agent ; les baselines
  ratent entièrement les familles distribuée et MCP.
- Il ne détecte pas les abus lents et discrets (« low and slow »), comme toutes les baselines.
- Sa calibration n'a pas résisté au changement du trafic bénin : trois intégrations bénignes de synchronisation, dont les cycles
  étaient plus courts que ceux vus lors de la calibration, ont été signalées. Les baselines ne l'ont pas fait.
- L'auteur a écrit les familles d'attaque tenues à l'écart et les champs de schéma utilisés par le candidat.
  Ses scores parfaits sur trois familles en dépendent en partie. Le trafic bénin est un modèle, pas du trafic réel.
  Ces résultats ne prouvent aucune performance en production.

Détails, écarts au protocole et post-mortem : [docs/RESULTS_v0.md](docs/RESULTS_v0.md),
[docs/PREREGISTRATION.fr.md](docs/PREREGISTRATION.fr.md) (amendements 1 à 5) et [docs/CANDIDATE_LOG.md](docs/CANDIDATE_LOG.md).

## Contenu du dépôt

    docs/                 préenregistrement, schéma d'événement (aligné sur OpenTelemetry), résultats, journal du candidat
    dataset/gen/          générateur de trafic synthétique (en flux, déterministe), tests unitaires
    eval/                 harnais d'évaluation : baselines, candidat, calibration, comparaison appariée, tests
    spike/                test de faisabilité : scénarios CrowdSec groupés par jeton (Linux/WSL)
    tools/                validateur JSON Schema pour les événements

## Reproduire

Python 3.9+ (testé avec 3.12). Le générateur et le harnais n'ont pas de dépendances ; le validateur nécessite
`pip install "jsonschema[format]"`.

    cd dataset/gen
    python -m unittest discover -s tests
    python -m lychgate_gen.cli --split dev --preset small --out ../out/dev-small
    cd ../../eval
    python -m unittest discover -s tests

Exécution à l'échelle officielle (environ 2 millions d'événements par rejeu bénin, environ 1 Go de disque et 1,3 Go de RAM chacun) :

    cd dataset/gen
    python -m lychgate_gen.cli --split dev --preset default --no-hostile --seed 1001 --benign-counts human=8500,integration=200,retry=130,crawler=12,agent=1200,dev=120 --out ../out/dev-benign-8h-s1001
    python -m lychgate_gen.cli --split dev --preset default --no-hostile --seed 1002 --benign-counts human=8500,integration=200,retry=130,crawler=12,agent=1200,dev=120 --out ../out/dev-benign-8h-s1002
    cd ../../eval
    python -m lychgate_eval.cli calibrate --mode zero --detectors b0a,b0b,b2,lg --benign ../dataset/out/dev-benign-8h-s1001,../dataset/out/dev-benign-8h-s1002 --out ../dataset/out/thresholds-final.json

Le découpage test v0 est consommé (voir ci-dessous). Ses empreintes SHA-256 sont consignées dans docs/CANDIDATE_LOG.md
pour que chacun puisse le régénérer et vérifier les résultats rapportés.

## Méthode en bref

- Les événements suivent un schéma aligné sur OpenTelemetry (docs/EVENT_SCHEMA.fr.md). Pas de contenu de charge utile ni d'identifiants bruts.
- Le score de détection est calculé par entité (jeton, client, IP, agent utilisateur). Un acteur hostile est détecté si une alerte
  se déclenche sur l'une de ses entités pendant sa fenêtre d'attaque ; un acteur bénin qui possède une entité alertée est considéré comme bloqué.
- Chaque détecteur est calibré selon la même règle et évalué au même budget de fausses alertes préenregistré.
- Les intervalles de confiance rééchantillonnent les grappes de scénarios (famille x variante), pas les événements. La comparaison clé est appariée.

## Limites connues

- Données synthétiques écrites par une seule personne. La longue traîne du trafic bénin réel n'a pas été mesurée ici.
- Le découpage test v0 est consommé. Un nouveau candidat nécessite un nouveau découpage préenregistré.
- Pas encore couverts : détection des abus lents et discrets, familles injection de prompt et attaque du défenseur,
  baseline CrowdSec et rejeu sur du trafic réel.

## Contribuer

Les contributions les plus utiles actuellement sont des **scénarios écrits par des personnes qui n'ont pas vu le candidat**,
pour le prochain découpage tenu à l'écart. Voir [CONTRIBUTING.fr.md](CONTRIBUTING.fr.md).

## Licence

Apache-2.0
