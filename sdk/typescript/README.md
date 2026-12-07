# voidguard (TypeScript)

Client du serveur Voidguard pour Node.js (20 et plus), **sans aucune dépendance** :
Ed25519, TCP et HTTP viennent de Node. Il implémente la spécification
`docs/VOIDGUARD_CONTROLE_SPEC_v1.md` et donne exactement ses vecteurs de
conformité, comme les SDK Python et Rust.

```ts
import { VoidguardAgent, VoidguardGuard, ActionDenied } from "voidguard";

const bot = new VoidguardAgent("agent_support", { port: 5050 });   // cle dans ~/.voidguard/agent_agent_support.key
await bot.register();

// Demander AVANT d'agir : jeton signe par le serveur, ou ActionDenied.
const token = await bot.authorize("refund_order", 80);

// Dans le systeme qui execute : il ne croit que la cle publique du serveur.
const guard = new VoidguardGuard(serverPublicKeyHex);          // <base>.server_key.pub, hors bande
await guard.run(token, "refund_order", () => refund(80), { agent: "agent_support", amount: 80 });
```

- `VoidguardAgent` : `register()`, `authorize(action, amount?)`, `act(action, fn)`,
  `requestAction()`, `sendRelations()`, `policy()`, et
  `publishPolicy(relations, cleServeur)`. Cette dernière envoie avec
  `policy_seq`, vérifie le reçu signé par le serveur pour ce message exact,
  et lève `PolicyNotConfirmed` sans reçu valide (spécification, section 6.4).
- `VoidguardGuard.run` refuse :
  - un jeton absent ou falsifié ;
  - un jeton pour une autre action, un autre agent ou un autre montant ;
  - un jeton expiré, ou déjà utilisé.
- **Contrôle (2026-11-25) :**
  - `revokeKey`, `enrollKey` : révocation d'une clé volée (section 5.5) ;
  - `emergencyStop(scope, on)` : arrêt d'urgence (section 7.4) ;
  - `authorize(action, amount, { approvalId, waitMs })`, `pendingApprovals`,
    `approve`, `reject` : accord humain (section 7.5), avec `ApprovalRequired` ;
  - `new VoidguardGuard(cle, { online: { host, port } })` : vérifie en direct que
    le jeton vaut encore, ni révoqué ni arrêté (section 7.6).
- **Données :**
  - `sendTree`, `fetchTree`, `commitTree` : arbres JSON imbriqués, avec les
    mêmes relations et la même empreinte que le SDK Python (vecteurs dans
    `test/tree_vectors.json`) ;
  - `policyText("symboles" | "compact")`, `sendCompact(dest, texte)` et
    `encode`, `encodeSymbols`, `decode` : le Voidguard compact, identique au
    Python sur 900 encodages (`test/compact_vectors.json`) ;
  - `encodeTreeIndented`, `decodeTreeIndented` (2026-11-29) : l'arbre
    indenté, avec le mode tolérant, les en-têtes attendus (`headers`) et
    `treeHeaders`. Il donne le même texte et la même lecture que le SDK
    Python, sur 25 documents, dont de vraies réponses d'API et des valeurs
    pièges (`test/tree_indented_vectors.json`, produit par
    `scripts/make_tree_indented_vectors.py`). Deux différences de texte
    seulement, jamais de valeur : un nombre comme 1e-7 s'écrit à la façon
    de JavaScript, et une clé qui ressemble à un entier passe en premier.
    Les formes de documents ne sont qu'en Python.
- Même fichier de clé que le SDK Python (`~/.voidguard/agent_<nom>.key`, 32
  octets) : un agent garde la même identité dans les deux langages.

Tests : `npm test`. Il construit le SDK, vérifie les vecteurs de
conformité, puis lance les tests en direct contre `target/debug/voidguard_parser`
(`cargo build --bin voidguard_parser`).
