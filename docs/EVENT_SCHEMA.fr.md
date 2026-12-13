# Schéma d'événement v2 (brouillon 2.0)

🇬🇧 [English](EVENT_SCHEMA.md) | 🇫🇷 Français

Un événement = une requête ou une opération observée **côté serveur**.

## Principes

1. Noms d'attributs OpenTelemetry lorsqu'une convention existe, `lychgate.*` sinon. Objectif : mapper la télémétrie OTel existante vers des événements au lieu d'écrire un adaptateur sur mesure par stack.
2. L'identité d'abord. L'IP est une clé d'entité parmi d'autres, pas l'unité de détection.
3. Pas de secrets, pas de contenu. Les jetons sont pseudonymisés ; les arguments d'outils sont réduits à des caractéristiques de forme.
4. Ingestion robuste. Les champs inconnus sont ignorés et comptés. Les champs requis manquants rejettent l'événement et sont comptés. Ni l'un ni l'autre n'est jamais fatal.

## Conventions épinglées

- Attributs MCP : conventions sémantiques OpenTelemetry GenAI, `docs/gen-ai/mcp.md`. Statut : Development (lu le 2026-12-07). Il référence les conventions sémantiques de base v1.45.0.
- Les noms HTTP, réseau, client, serveur et erreur proviennent des conventions de base.
- Avant de figer la v2.0 : régénérer la liste des noms OTel utilisés dans ce document depuis le registre et la comparer au tableau ci-dessous (quelques noms de taille de corps HTTP sont écrits de mémoire). Tout renommage amont entraîne un incrément de version du schéma.

## Types d'événements

- Événement HTTP : possède `http.request.method`, `url.path`, `http.response.status_code`.
- Événement MCP : possède `mcp.method.name`. Un `tools/call` exige aussi `gen_ai.tool.name`.
- Un appel MCP transporté sur HTTP peut avoir les deux.
- Toujours requis : `lychgate.schema_version`, `timestamp`, `client.address`.

## Champs

| Champ | Origine | Notes |
|---|---|---|
| `lychgate.schema_version` | lychgate | `"2.x"` |
| `timestamp` | lychgate | RFC 3339, heure observée par le producteur |
| `lychgate.event_id` | lychgate | requis dans les jeux de données (clé de jointure avec les labels), optionnel en production |
| `lychgate.source` | lychgate | id du producteur (nginx, mcp-middleware-node, ...) |
| `client.address`, `client.port` | OTel | adresse de l'appelant telle que vue derrière les proxys de confiance |
| `http.request.method`, `url.path`, `url.query`, `http.response.status_code` | OTel | `url.query` est déconseillé (peut contenir des secrets) |
| `http.request.body.size`, `http.response.body.size` | OTel | signaux de volume / exfiltration |
| `lychgate.route` | lychgate | route templatisée, ex. `/api/v1/orders/{id}` |
| `user_agent.original` | OTel | plafonné à 512 caractères |
| `network.transport`, `network.protocol.name`, `network.protocol.version` | OTel | |
| `mcp.method.name`, `mcp.session.id`, `mcp.protocol.version`, `mcp.resource.uri` | OTel MCP | les URI de ressources sont à forte cardinalité : normaliser avant de les utiliser comme clé |
| `gen_ai.operation.name`, `gen_ai.tool.name` | OTel GenAI | `execute_tool` pour les appels d'outils |
| `jsonrpc.request.id` | OTel | par requête, PAS une identité |
| `rpc.status_code`, `error.type` | OTel | voir les notes de détection |
| `lychgate.identity.token_id` | lychgate | id pseudonyme de l'identifiant |
| `lychgate.identity.client_id` | lychgate | application ou agent (ex. OAuth client_id) |
| `lychgate.identity.subject` | lychgate | utilisateur délégant, pseudonymisé |
| `lychgate.identity.session_id` | lychgate | session applicative si distincte de `mcp.session.id` |
| `lychgate.agent.declared_name` | lychgate | ce que l'appelant prétend être |
| `lychgate.agent.verification` | lychgate | none, signature_valid, signature_invalid, rdns_confirmed, rdns_failed, ip_range_match, ip_range_mismatch |
| `lychgate.args.shape` | lychgate | voir ci-dessous |
| `lychgate.transient.numeric_ids` | lychgate | en mémoire uniquement, voir ci-dessous |
| `lychgate.signal.injection` | lychgate | signal externe (score 0-1), voir ci-dessous |

## Modèle d'identité

Clés d'entité que le moteur note indépendamment et relie dans les alertes : `token`, `client`, `subject`, `session`, `ip`, et un `ua_fp` dérivé (hash de l'user agent normalisé).

Pourquoi plusieurs niveaux : un jeton volé, un agent détourné et un utilisateur compromis ont des signatures différentes. Un jeton volé apparaît depuis de nouvelles IP avec le même `client_id` ; un agent détourné garde son jeton et son IP mais change sa séquence d'outils ; un utilisateur compromis garde son identité mais le `client_id` est inattendu.

Règles :
- `token_id` est produit comme un HMAC tronqué de l'identifiant avec un secret détenu par le producteur. Les identifiants bruts n'entrent jamais dans lychgate.
- Les nouvelles identités sont notées dès le premier jour mais commencent en probation (politique, pas schéma) : leurs alertes ne déclenchent pas l'application seules.
- Relier les identités (ASN partagé, empreinte TLS, rythme) est un travail futur, pas dans la v2.0.

## Arguments : la forme, pas les valeurs

Un hash des arguments est aveugle à l'énumération : `get_invoice(1001)`, `get_invoice(1002)` donnent des hashs sans rapport. Les producteurs émettent donc `lychgate.args.shape` à la place : noms d'arguments triés, un type par argument, une classe de longueur (`0`, `1-8`, `9-32`, `33-128`, `129-512`, `513+`) et une classe de valeur (`numeric_id`, `uuid`, `email_like`, `path_like`, `url`, `free_text`, `enum_like`, `empty`). Aucune valeur.

Les caractéristiques de séquence (identique / +1 / monotone / aléatoire) nécessitent des valeurs. `lychgate.transient.numeric_ids` permet à un producteur de confiance co-localisé de transmettre des ids numériques ; le moteur dérive la classe de delta par (identité, outil, argument) et abandonne immédiatement les valeurs. Elles ne sont jamais persistées, journalisées, mises dans les alertes ni dans les jeux de données.

Les champs bruts `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result` et `gen_ai.prompt.variables` sont marqués sensibles et opt-in par OpenTelemetry. lychgate les supprime à l'ingestion et les compte.

## Notes de détection issues de la spec OTel MCP

- Sur les spans serveur, la spec indique que les codes JSON-RPC `-32700`, `-32600`, `-32601`, `-32602` (aussi renvoyés pour un outil inconnu) et `-32002` ne doivent pas être traités comme des erreurs. Le statut du span masque donc le sondage et l'énumération des noms d'outils. Les détecteurs doivent lire `rpc.status_code` directement.
- `mcp.session.id` est une clé de regroupement, pas une preuve d'identité : un appelant peut ouvrir de nouvelles sessions à volonté.
- Le transport stdio (`network.transport = pipe`) n'a pas d'appelant réseau : hors périmètre pour la v1.
- Le contexte de trace peut voyager dans `params._meta` (`traceparent`). Il est optionnel, mais permet aux alertes de renvoyer aux traces.

## Signaux externes

Le scoring d'injection de prompt n'est pas calculé par lychgate. Un garde-fou ou un WAF peut attacher `lychgate.signal.injection` (`source`, `score`, `label` optionnel) ; le moteur le traite comme un signal pondéré parmi d'autres.

## Limites

- Les limites de champs sont dans `docs/schemas/event.v2.schema.json` (par exemple `url.path` 2048, `user_agent.original` 512, `gen_ai.tool.name` 128).
- Les événements de plus de 16 Ko sont rejetés (limite d'ingestion, non appliquée par le schéma).
- Les rejets et champs inconnus sont comptés par source et exposés comme métriques.

## Versionnage et héritage

- SemVer. La 2.x n'ajoute que des champs optionnels. Renommer ou supprimer un champ incrémente la version majeure.
- Le format de log du pic d'exploration est hérité (pic uniquement) : `ts` -> `timestamp`, `src_ip` -> `client.address`, `token_id` -> `lychgate.identity.token_id`, `method` -> `http.request.method`, `path` -> `url.path`, `status` -> `http.response.status_code`.

## Labels (benchmark uniquement)

Les labels n'apparaissent jamais dans les événements. Ils vivent dans `labels.jsonl`, joints sur `lychgate.event_id`. Le schéma des labels est mis à jour en même temps que le jeu de données v0 (les clés d'entité deviennent token, client, subject, session, ip, ua_fp).

## Questions ouvertes

1. Deltas d'ids numériques : côté moteur (producteur de confiance co-localisé) ou côté SDK producteur ?
2. Accepter OTLP directement en v1, ou JSONL d'abord avec un mapping documenté ?
3. Énumération des noms d'outils : apprendre l'ensemble valide depuis les événements `tools/list`, ou demander à l'opérateur de le déclarer ?
4. Quelles caractéristiques de liaison (ASN, empreinte TLS, rythme) valent le coût en vie privée ?