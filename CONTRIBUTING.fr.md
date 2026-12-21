# Contribuer

La principale faiblesse du projet est qu'une seule personne a écrit les attaques, le trafic bénin et le détecteur.
Les contributions les plus utiles réduisent cette circularité.

## 1. Proposer des scénarios d'attaque pour le prochain découpage tenu à l'écart (contributions à l'aveugle)

Règles :
- Écrivez le scénario **avant de lire** `eval/lychgate_eval/candidate.py` ou un quelconque seuil. Les scénarios à l'aveugle
  rendent le prochain test significatif. Les mainteneurs figent la composition du découpage avant qu'un détecteur ne la voie.
- Décrivez le comportement sous forme de métadonnées de trafic (événements définis dans `docs/EVENT_SCHEMA.fr.md`). Pas de code
  d'exploitation, pas de charge utile et aucune donnée réelle.
- Ouvrez une issue avec le modèle « Proposition de scénario » : histoire de menace, identité utilisée par l'attaquant,
  comportement par événement (débits, codes d'état, séquences, appels d'outils), quatre variantes, ce qu'observe une règle
  simple par IP et le comportement légitime ressemblant qui ne doit PAS déclencher d'alerte.

## 2. Faux négatifs difficiles

Le trafic bénin qui semble suspect met les détecteurs à l'épreuve. Exemples qui nous manquent : traitements par lots aux
pointes irrégulières, applications mobiles derrière un NAT opérateur avec de vrais cycles journaliers, tempêtes de nouvelles
formes, sondes de surveillance. Décrivez-les avec le même modèle (en indiquant « bénin »).

## 3. Baselines et adaptateurs

- Une baseline CrowdSec regroupée par jeton (le dossier `spike/` présente les éléments de base).
- Des baselines issues d'autres outils, calibrées selon la même règle.
- Des adaptateurs de journaux réels (nginx, Caddy, OpenTelemetry) vers le schéma d'événement, avec le mapping des champs documenté.

## 4. Examiner le protocole

Lisez `docs/PREREGISTRATION.fr.md` et essayez de le mettre en défaut : baselines inéquitables, fuites, faiblesses statistiques.
Les amendements sont datés et ajoutés à la suite ; tout changement après les résultats doit le préciser.

## 5. Rejeux sur du trafic réel

Rejouez localement le harnais sur vos propres journaux. Ne partagez jamais les journaux. Vous pouvez partager des agrégats
(alertes pour 10 000 acteurs, types d'entités signalées).

## Développement

    cd dataset/gen && python -m unittest discover -s tests
    cd ../../eval && python -m unittest discover -s tests

Gardez les changements petits et testés. Ne modifiez pas les artefacts gelés (texte du préenregistrement, empreintes enregistrées) ;
ajoutez des amendements. Restez respectueux dans les issues et les revues.
