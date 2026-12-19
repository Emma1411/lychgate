# Jeu de données lychgate (v0)

🇬🇧 [English](README.md) | 🇫🇷 Français

Trafic API et MCP synthétique et étiqueté. Les métriques calculées dessus mesurent la couverture de nos scénarios, pas la performance en production.

## Générer

    cd dataset/gen
    python -m unittest discover -s tests          # 10 tests
    python -m lychgate_gen.cli --split dev  --preset default --out ../out/dev
    python -m lychgate_gen.cli --split test --preset default --out ../out/test

Préréglages : tiny (1 h, environ 9,5 k événements, jeu de référence), small (2 h), default (8 h, environ 170 k événements, 244 acteurs).

Rejeu bénin uniquement pour le budget d'alerte (voir PREREGISTRATION, Amendement 1) :

    python -m lychgate_gen.cli --split dev --preset default --no-hostile \
      --benign-counts human=8500,integration=200,retry=130,crawler=12,agent=1200,dev=120 \
      --out ../out/dev-benign-large

## Fichiers par exécution

- events.jsonl : événements au schéma v2 (docs/schemas/event.v2.schema.json), le seul fichier qu'un détecteur peut lire
- labels.jsonl : un label par événement (event_id, actor_id, phase), tenu hors du flux
- actors.json : vérité au niveau de l'acteur (classe, scénario, famille, fenêtre d'attaque, clés d'entité)
- manifest.json : graine, préréglage, comptes, SHA-256 de events.jsonl

## Découpages (figés par le préenregistrement)

- familles de développement (réglage) : credential_stuffing, endpoint_enumeration, scraping, token_abuse
- familles de test (jamais utilisées pour le réglage) : distributed, low_and_slow, agent_impersonation, mcp_read_then_export
- absentes de la v0, rapportées séparément plus tard : prompt_injection, attack_on_defender, unique_key_flood

Ne pas consigner le SHA-256 du jeu de test dans docs/PREREGISTRATION.md tant que le harnais n'est pas validé sur le dev uniquement.

## Faux négatifs difficiles inclus

CGNAT (nombreux utilisateurs derrière quelques IP), intégrations parcourant les ids séquentiellement à un rythme régulier, tempêtes de réessai 401 après expiration de jeton, un crawler vérifié au rythme séquentiel régulier, des agents LLM légitimes appelant des outils via MCP, un développeur déboguant avec des 401/403/404.

## Limites connues

- Un seul auteur a écrit à la fois le générateur et les règles à venir : risque de circularité. Les contributions externes de scénarios sont la principale atténuation.
- Le trafic bénin de test réutilise les profils dev avec des plages élargies et une autre graine ; il n'est pas indépendant.
- Adresses synthétiques (10.x.x.x) : pas d'ASN ni de géographie. Pas de cycle journalier.
- Les jeux mixtes contiennent environ 16 % d'acteurs hostiles, bien au-dessus des taux de base réels. Les utiliser pour le rappel et le temps de détection, jamais pour les taux de fausses alertes.
- Le générateur garde tout en mémoire (environ 2,4 Go pour 7 760 acteurs sur 2 h). Un écrivain en flux reste à faire.