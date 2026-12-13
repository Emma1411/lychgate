# Résultat du pic d'exploration CrowdSec

🇬🇧 [English](RESULT.md) | 🇫🇷 Français

- Date : 2026-12-12
- Version de CrowdSec : v1.8.3
- Machine / OS : (à compléter : ta machine et ton OS ou WSL)
- Commande : spike/run_spike.sh

## Sortie

    tok_benign_A     hostile=False flagged_by=-                            PASS
    tok_benign_B     hostile=False flagged_by=-                            PASS
    tok_benign_C     hostile=False flagged_by=-                            PASS
    tok_hostile_H1   hostile=True  flagged_by=q1-token-multi-ip            PASS
    tok_hostile_H2   hostile=True  flagged_by=q2-token-enumeration         PASS
    tok_hostile_H3   hostile=True  flagged_by=q3-token-weak-signals        PASS

    Q1 reproducible: PASS
    Q2 reproducible: PASS
    Q3 reproducible: PASS
    Q4 decision with non-IP scope 'token': PASS
    Q5 bouncer API serves token decisions (/v1/decisions + stream): PASS

## Résultat préenregistré (docs/PREREGISTRATION.fr.md, section 2)

- Q1 jeton utilisé depuis N IP : reproductible oui
- Q2 jeton énumérant des chemins : reproductible oui
- Q3 signaux faibles cumulatifs par jeton : reproductible oui (compartiment bayésien)
- Q4 décision sur une portée non-IP : oui (portée « token », type « revoke »)
- Q5 le bouncer peut lire les décisions par jeton : oui via l'API locale ; un script
  de bouncer conscient du jeton (révoquer ou restreindre un jeton sur la passerelle)
  n'est pas encore écrit

## Décision appliquée

Q1-Q3 tous reproductibles : le plan B est le défaut (collection CrowdSec MCP +
bouncer conscient du jeton + le benchmark). Le moteur autonome n'est construit que
si le benchmark montre ensuite un écart mesuré contre la baseline B1 (CrowdSec
groupé par jeton) et B2 (EWMA par jeton).

## Limites observées

- Jeu de données minuscule et fabriqué à la main (6 acteurs) ; les scénarios ont
  été écrits contre lui. Cela montre la faisabilité, pas la qualité de détection.
- Le compartiment bayésien est une fenêtre glissante (leakspeed) : pas de
  décroissance exponentielle, pas de pondération entre règles hétérogènes. Savoir
  si cela compte est une question de benchmark, pas une question de pic.
- Le rejeu utilise le temps de l'événement, donc les décisions ont besoin d'une
  longue durée dans le profil pour rester visibles (pic uniquement).
- Le script nécessite Linux x86-64 (binaires de release) ; la variante Docker
  n'a pas été testée.