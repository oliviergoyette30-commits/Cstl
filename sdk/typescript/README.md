# amthego (TypeScript)

`npm install amthego` (0.2.0). Le produit s'appelle Amthego ; son protocole,
Amthe.

Client du serveur Amthe pour Node.js (20 et plus), **sans aucune dépendance** :
Ed25519, TCP et HTTP viennent de Node. Il implémente la spécification
`docs/AMTHE_CONTROLE_SPEC_v1.md` et donne exactement ses vecteurs de
conformité, comme les SDK Python, Rust, Go et Java.

```ts
import { AmtheAgent, AmtheGuard, ActionDenied } from "amthego";

const bot = new AmtheAgent("agent_support", { port: 5050 });   // cle dans ~/.amthe/agent_agent_support.key
await bot.register();

// Demander AVANT d'agir : jeton signe par le serveur, lie a la cle de l'agent
// et aux arguments exacts, ou ActionDenied.
const args = { order_id: 42, amount: 80 };
const token = await bot.authorize("refund_order", 80, { bindKey: true, args });
const body = JSON.stringify(args);                          // le corps de la requete envoyee

// Dans le systeme qui execute : il ne croit que la cle publique du serveur.
const guard = new AmtheGuard(serverPublicKeyHex);          // <base>.server_key.pub, hors bande
await guard.run(token, "refund_order", () => refund(80),
  { agent: "agent_support", amount: 80, proof: bot.prove(token, body), body, args });
```

Depuis 0.2.0, le garde est **fermé par défaut** : un jeton non lié à la clé
de l'agent (`unbound_token`) ou sans arguments fixés (`unbound_args`) est
refusé. Pour désactiver une vérification, il faut le dire :
`{ requireProof: false }`, `{ requireArgs: false }`, ou
`AMTHE_REQUIRE_PROOF=0` / `AMTHE_REQUIRE_ARGS=0`.

- `AmtheAgent` : `register()`, `authorize(action, amount?)`, `act(action, fn)`,
  `requestAction()`, `sendRelations()`, `policy()`, et
  `publishPolicy(relations, cleServeur)`. Cette dernière envoie avec
  `policy_seq`, vérifie le reçu signé par le serveur pour ce message exact,
  et lève `PolicyNotConfirmed` sans reçu valide (spécification, section 6.4).
- `AmtheGuard.run` refuse :
  - un jeton absent ou falsifié ;
  - un jeton pour une autre action, un autre agent ou un autre montant ;
  - un jeton non lié à la clé de l'agent, ou sans preuve valide pour ce
    corps de requête ;
  - un jeton sans arguments fixés, ou pour d'autres arguments ;
  - un jeton expiré, ou déjà utilisé.
- **Contrôle (2026-11-25) :**
  - `revokeKey`, `enrollKey` : révocation d'une clé volée (section 5.5) ;
  - `emergencyStop(scope, on)` : arrêt d'urgence (section 7.4) ;
  - `authorize(action, amount, { approvalId, waitMs })`, `pendingApprovals`,
    `approve`, `reject` : accord humain (section 7.5), avec `ApprovalRequired` ;
  - `new AmtheGuard(cle, { online: { host, port } })` : vérifie en direct que
    le jeton vaut encore, ni révoqué ni arrêté (section 7.6).
- **Données :**
  - `sendTree`, `fetchTree`, `commitTree` : arbres JSON imbriqués, avec les
    mêmes relations et la même empreinte que le SDK Python (vecteurs dans
    `test/tree_vectors.json`) ;
  - `policyText("symboles" | "compact")`, `sendCompact(dest, texte)` et
    `encode`, `encodeSymbols`, `decode` : le Amthe compact, identique au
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
- **Politique (2026-12-05) :** `verifyPolicy`, `simulatePolicy`,
  `policyBundle`, et le moteur local `LocalPolicy`, qui décide en environ
  1 µs à partir d'un paquet signé par le serveur (mêmes décisions que le
  serveur ; voir `AGENTS.md`, « Embedded mode »).
- Pas encore en TypeScript : les reçus d'exécution, le pont OAuth et les
  gardes pour LangChain ou l'OpenAI Agents SDK (en Python seulement).
- Même fichier de clé que le SDK Python (`~/.amthe/agent_<nom>.key`, en
  clair ou chiffré avec `AMTHE_KEY_PASSPHRASE`) : un agent garde la même
  identité dans les deux langages.

Tests : `npm test`. Il construit le SDK, vérifie les vecteurs de
conformité, puis lance les tests en direct contre `target/debug/amthe_parser`
(`cargo build --bin amthe_parser`).
