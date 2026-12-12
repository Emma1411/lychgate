# lychgate

🇬🇧 [English](README.md) | 🇫🇷 Français

Benchmark open source de détection comportementale et d'évaluation pour le trafic API et MCP des agents IA.

**Statut : pré-alpha. L'hypothèse centrale n'est pas encore validée.** Rien ici n'est prêt pour la production. Le plan et les critères de succès sont publics dans  [docs/PREREGISTRATION.fr.md](docs/PREREGISTRATION.fr.md).

## Pourquoi

Le trafic des agents ne se rattache pas proprement à des adresses IP : IP cloud tournantes ou partagées, en-têtes de navigateur usurpés, sessions longues, séquences d'appels d'outils. La plupart des outils open source se basent sur l'IP. lychgate explore une détection basée sur l'**identité** (client, utilisateur délégant, session, jeton) à la place, et mesure si cela aide réellement.

## Approche

- Score de risque au niveau de l'entité avec décroissance temporelle ; les alertes sont explicables (événements, règle, score, fenêtre).
- Hors bande par défaut (consomme les logs/télémétrie, fail-open). Les événements suivent les conventions OpenTelemetry, y compris celles de MCP (version épinglée, encore en développement).
- Complémentaire à CrowdSec et aux WAF, pas un remplacement.
- Les agents défensifs (triage, investigation) peuvent proposer des actions, jamais les exécuter. Leur propre sécurité est testée dans le benchmark.

## Livrables, dans l'ordre

1. Un benchmark public et étiqueté de trafic agent / humain / attaque, avec des faux négatifs difficiles (hard negatives), et un harnais d'évaluation.
2. Des baselines : IP seule, CrowdSec groupé par jeton, EWMA par jeton.
3. Une implémentation de référence, uniquement si elle dépasse les baselines (voir la préenregistrement).
4. Des adaptateurs et un tableau de bord.

## Non-objectifs

- Pas d'inspection de contenu. L'injection de prompt est traitée comme un signal externe, non calculée ici.
- Pas de blocage en ligne dans la v1.
- Pas de LLM dans le chemin de détection.
- Pas de mode multi-tenant dans la v1.

## Note d'honnêteté

Les métriques sur données synthétiques mesurent la couverture de nos scénarios, pas la performance en production. Le rejeu sur vos propres logs en dry-run est la validation prévue.

## Contribuer

Les contributions les plus utiles en ce moment : des scénarios d'attaque, des profils de trafic légitime (hard negatives), des baselines, et des tentatives de casser l'évaluation. Lisez d'abord la préenregistrement.

## Licence

Apache-2.0