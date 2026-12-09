# Licences d'Amthego (protocole Amthe)

Depuis le 2026-11-29, ce dépôt est sous **deux licences**.

## Business Source License 1.1 (`LICENSE`) : le serveur et ses composants

Tout ce qui n'est pas listé plus bas : le serveur Rust (`src/`), ses tests et
exemples, les bancs, les scripts, et les composants Python qui font le
travail. Ces composants sont la passerelle `amthe-gate`, les proxys MCP et
A2A, les serveurs MCP local et distant, la commande `amthe`, la délibération,
`amthe_shield` (injection, contamination, contraintes), le témoin,
l'approbation, la démonstration, et le convertisseur Amthe compact et
arbre indenté (`amthe_compact`, `amthe_formes`).

**Gratuit :**
- lire, copier, modifier et redistribuer le code ;
- tout usage hors production : développement, tests, évaluation,
  démonstrations ;
- la production avec **au plus 3 agents** enregistrés, au total, pour une
  organisation et ses filiales. Les comptes qui servent seulement d'auteurs
  de règles ou d'approbateurs humains ne comptent pas ;
- la production, sans limite d'agents, pour un particulier qui ne travaille
  pas pour une organisation, l'enseignement et la recherche dans un
  établissement d'enseignement, la recherche non commerciale, et un projet
  sous licence open source qui n'est pas vendu.

**Payant** (licence commerciale, à demander à l'auteur) :
- la production au-delà de 3 agents ;
- offrir Amthe, ou un travail dérivé, à des tiers comme produit, service
  hébergé ou géré, ou intégré à une offre payante.

**Après 4 ans,** chaque version passe sous Apache 2.0.

Le nom « Amthe » n'est accordé par aucune des deux licences (voir `NOTICE`).

## Apache License 2.0 (`LICENSE-APACHE`) : de quoi s'intégrer librement

- le SDK TypeScript (`sdk/typescript/`) ;
- les SDK Go (`sdk/go/`) et Java (`sdk/java/`), depuis le 2026-12-08 ;
- le client Python de base : `amthe_client`, `amthe_llm_agent`, `amthe_signing`,
  `amthe_signing_python`, `amthe_guard` (vérification des jetons),
  `amthe_receipt` et `amthe_connect` (`@guarded`, `A2AGuard`). Chacun porte
  l'en-tête `SPDX-License-Identifier: Apache-2.0` ;
- les tests de conformité (`conformance/`) et la spécification du contrôle
  (`docs/AMTHE_CONTROLE_SPEC_v1.md`).

Un agent, un outil ou un système qui exécute peut donc parler à un serveur
Amthe et vérifier ses jetons sans contrainte de licence.

## Versions antérieures

Les versions publiées avant le 2026-11-29 étaient sous Apache 2.0 seule, et
le restent.

## Contact

Pour une licence commerciale : https://github.com/oliviergoyette30-commits

Ce document résume les licences. En cas de doute, le texte de `LICENSE` et
de `LICENSE-APACHE` fait foi.
