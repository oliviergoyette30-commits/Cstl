# Amthe contrôle — spécification v1 (figée le 2026-11-25)

> Le protocole a pris le nom Amthe le 2026-12-07. Le renommage touche aussi
> le fil : l'en-tête `#!AMTHE` et les chaînes signées (`amthe-authz-v1`,
> `amthe-audit-v2`...) remplacent celles de l'ancien nom. Une implémentation
> antérieure n'est donc pas compatible ; les vecteurs de
> `conformance/vectors.json` ont été régénérés.

> Licence de ce document : Apache License 2.0 (voir `LICENSING.md`), pour qu'on puisse écrire librement un client ou un serveur compatible.

Ce document fixe ce qu'il faut pour **écrire un client ou un serveur
compatible** avec la couche de contrôle de Amthe : identité, signature,
autorisation avant d'agir, jeton signé, politique, audit. Il ne couvre pas
les formats de données (arbre indenté, Amthe strict…) : voir
`docs/AMTHE_ARBRE_INDENTE_SPEC.md` et `AGENTS.md`.

Les mots **DOIT**, **NE DOIT PAS** et **PEUT** ont leur sens normatif.

Preuves que ce texte suffit :
- `conformance/vectors.json` : entrées et sorties exactes. Python
  (`sdk/python/test_conformance.py`) et Rust
  (`tests/conformance_vectors_test.rs`) trouvent les mêmes octets et les
  mêmes verdicts, comme les SDK TypeScript, Go et Java (leurs suites de tests).
- `conformance/run_server_conformance.py` : un testeur de serveur écrit à
  partir de ce texte seul, sans le SDK. Le serveur de ce dépôt passe 23/23.

En cas de désaccord entre ce texte et ces tests, c'est un bug à signaler.

## 1. Transport

- **TCP.** Le client envoie un message ; le serveur répond par un message.
  Chaque message se termine par une ligne `---END---`. Une connexion PEUT
  porter plusieurs messages à la suite.
- **JSON (facultatif).** `POST /v1/message` sur le port REST : le même
  message en JSON (section 3.4), la réponse en JSON. Le traitement est le
  même qu'en TCP.
- Le texte est en UTF-8.
- **TLS (2026-12-02).** Un serveur qui écoute ailleurs que sur la machine
  locale DOIT parler TLS. Sans certificat fourni (`AMTHE_TLS_CERT_PATH`,
  `AMTHE_TLS_KEY_PATH`), il crée une autorité et un certificat
  (`<base>.tls_ca.crt`, `<base>.tls.crt`, `<base>.tls.key` en 0600). Il les
  réutilise ensuite. Le client épingle `<base>.tls_ca.crt`, obtenu hors bande.
  `AMTHE_ALLOW_PLAINTEXT=1` garde le TCP brut, explicitement.

## 2. Message

```
#!AMTHE v5.0.0 MODE=A
META [encoder=a1, produced_by=a1, public_key=<64 hex>]
INTENT_PAYLOAD [purpose=action_request, sender=a1, receiver=server, action=wipe_db, request_id=r1, signature=<128 hex>]
RELATION [type=PERFORM, subject=a1, object=x, modality=MUST_NOT]
---END---
```

- **Première ligne :** `#!AMTHE v<chiffres>.<chiffres>[.<chiffres>] MODE=A`.
  Les modes `B` et `C` sont réservés.
- **Ensuite, un bloc par ligne :** `NOM [cle=valeur, cle=valeur, ...]`.
  - `META` : exactement un. Champs obligatoires : `encoder`, `produced_by`.
  - `INTENT_PAYLOAD` : exactement un. Champs obligatoires : `purpose`,
    `sender`, `receiver`.
  - `RELATION` : zéro ou plus.
- **Fin :** une ligne `---END---`.

Un message sans un champ obligatoire est refusé : `META [status=error]`,
`purpose=validation_error`, et rien n'est audité.

## 3. Clés et valeurs

### 3.1 Clé

Non vide, sans espace, sans `=` `,` `[` `]` `"`.

### 3.2 Valeur

- Une valeur est une chaîne.
- Elle NE DOIT PAS contenir de `"`, de retour à la ligne, ni la suite
  `---END---`.
- Elle NE DOIT PAS commencer ni finir par un espace : le lecteur les retire.
- Elle DOIT être écrite entre guillemets si elle contient `,`, `[` ou `]`.
  Exemple : `reason="production, jamais"`. Les guillemets ne font pas partie
  de la valeur.

### 3.3 Lecture

- Couper le contenu entre crochets aux virgules hors guillemets.
- Couper chaque morceau au premier `=`.
- Retirer les espaces autour de la clé et de la valeur, puis les guillemets
  autour de la valeur.

### 3.4 Forme JSON

```json
{"version": "v5.0.0", "mode": "A",
 "meta": {"encoder": "a1", "produced_by": "a1", "public_key": "..."},
 "intent": {"purpose": "...", "sender": "a1", "receiver": "server", "signature": "..."},
 "relations": [{"type": "PERFORM", "subject": "a1", "object": "x"}]}
```

- Toutes les valeurs DOIVENT être des chaînes JSON.
- Une valeur que la section 3.2 interdit DOIT être refusée (HTTP 400), pas
  modifiée.
- Un champ de premier niveau inconnu DOIT être refusé.

## 4. Signature des messages

- **Algorithme :** Ed25519.
- **Clé publique :** `META.public_key`, 32 octets en hexadécimal minuscule
  (64 caractères).
- **Signature :** `INTENT_PAYLOAD.signature`, 64 octets en hexadécimal
  (128 caractères).

La signature porte sur les **octets canoniques** du message lu, pas sur
son texte. Le même message en texte ou en JSON a donc la même signature.

Construction, en UTF-8, chaque chaîne normalisée en **NFC** :

```
VERSION|<version>
MODE|<mode>
META|k1=v1|k2=v2...          (clés triées, sans PARENT_HASH)
INTENT|k1=v1|k2=v2...        (clés triées, sans signature ni rotation_signature)
RELATIONS|r1|r2...           (voir ci-dessous)
```

- Les lignes sont séparées par `\n`, sans `\n` final.
- Le tri se fait par point de code.
- Chaque relation s'écrit `k1=v1,k2=v2`, clés triées. Les relations ainsi
  écrites sont triées entre elles, puis jointes par `|`.
- Sans relation, la dernière ligne est `RELATIONS`.
- **Échappement (amendement du 2026-12-02).** Après la normalisation NFC,
  dans chaque clé et chaque valeur (version et mode compris), `\`, `|`,
  `,` et `=` sont précédés de `\`, et une fin de ligne s'écrit `\n`
  (`\r` pour un retour chariot). Les relations sont triées après cet
  échappement.

  Sans lui, la construction n'était pas injective : la valeur
  `reason="ok,role=false"` donnait les mêmes octets que deux attributs
  `reason=ok` et `role=false`. Une signature valide couvrait donc deux
  messages différents. Un attaquant placé sur le lien pouvait changer le don
  d'un rôle en retrait, et lever une interdiction (reproduit en direct, revue
  d'attaque du 2026-12-02).

  Une valeur sans ces caractères donne les mêmes octets qu'avant. Un message
  dont une valeur en contient doit être signé par un client à jour.

Vecteurs : `conformance/vectors.json`, section `signing` (base, relations
triées, NFC, exclusions, séparateurs).

## 5. Identité

### 5.1 Enregistrement

```
INTENT_PAYLOAD [purpose=agent_register, sender=<nom>, receiver=server, name=<nom>, capabilities=communication, signature=...]
```

- Le message est signé avec la clé de l'agent (auto-signature).
- Réponse : `INTENT_PAYLOAD [purpose=agent_register_ack, name=<nom>]`.

### 5.2 Après l'enregistrement

Tout message dont le `sender` est cet agent DOIT être signé par **sa** clé
enregistrée. Sinon le serveur répond `purpose=signature_rejected`, avec une
`reason` et un `detail`, dont :

| `reason` | Cas |
|---|---|
| `missing_signature_for_registered_agent` | message non signé |
| `public_key_mismatch` | autre clé |
| `signature_invalid` | signature fausse ou message modifié après la signature (`detail=verification_failed`) |
| `sender_not_registered_strict_mode` | clé valide mais agent jamais enregistré (`AMTHE_REQUIRE_SIGNATURES` strict) |

### 5.3 Valeurs par défaut

- Les signatures sont obligatoires par défaut.
- Le mode développement (`AMTHE_DEV_MODE=1`, écoute locale seulement) admet
  des agents de démonstration sans clé.

### 5.4 Changement de clé

Un nouvel `agent_register` avec une autre clé DOIT porter en plus
`rotation_signature`, faite par l'**ancienne** clé sur les mêmes octets
canoniques. Sinon il est refusé.

### 5.5 Révocation d'une clé (ajouté le 2026-11-25)

```
INTENT_PAYLOAD [purpose=key_revoke, sender=<qui>, receiver=server, agent=<nom>, public_key=<hex>, reason=..., policy_seq=<n>, signature=...]
```

- `agent` vaut par défaut l'expéditeur ; `public_key` vaut par défaut la
  clé enregistrée de `agent`.
- Accepté si l'expéditeur prouve son identité (section 5.2), porte
  `policy_seq` (section 6.4), et :
  - c'est l'agent lui-même, et `public_key` est sa clé actuelle ;
  - ou c'est un auteur de politique (`AMTHE_POLICY_AUTHORS`), pour n'importe
    quel agent.
- **Effet, définitif :** un message dont `META.public_key` est révoquée, ou
  dont l'expéditeur a une clé enregistrée révoquée, est refusé
  (`signature_rejected`, `reason=key_revoked`), y compris `agent_register`.
  Une règle, un fait, un rôle, un schéma ou un engagement d'arbre signé par
  cette clé ne compte plus, **même s'il a été écrit avant la révocation** :
  on ne sait pas depuis quand la clé est compromise.
- **Retour de l'agent :** la preuve de rotation (section 5.4) par une clé
  révoquée ne vaut rien, puisqu'un voleur l'a aussi. Un auteur de
  politique inscrit la nouvelle clé :
  `INTENT_PAYLOAD [purpose=key_enroll, agent=<nom>, public_key=<nouvelle>, policy_seq=<n>, ...]`.
  Le prochain `agent_register` de ce nom avec exactement cette clé passe,
  une seule fois. Sinon `agent_register_rejected`,
  `reason=key_revoked_enrollment_required`. Une clé révoquée ne peut pas
  être inscrite.
- **Réponse :** `purpose=key_revoked` (avec `agent`, `public_key`,
  `already_revoked`) ou `purpose=key_enrolled`, suivie d'un bloc `AUDIT`.
  Un refus : `purpose=control_denied, request=<purpose>, reason=...`
  (`signature_required`, `policy_seq_required`, `not_authorized`,
  `unknown_agent`, `invalid_agent`, `invalid_public_key`, `key_revoked`).
- **Limite :** un jeton déjà délivré à la clé révoquée reste valable
  jusqu'à son expiration (`AMTHE_AUTHZ_TTL_SECS`, 60 s par défaut), sauf si
  le garde utilise la vérification en direct (section 7.6), qui répond
  `revoked`.

### 5.6 Identité d'entreprise OIDC (ajouté le 2026-11-25)

Avec `AMTHE_OIDC_ISSUER`, `agent_register` DOIT porter `oidc_token=<JWT>`.
Le serveur vérifie, dans cet ordre :
- la signature RS256 ou ES256 (P-256), par la clé `kid` du JWKS
  (`AMTHE_OIDC_JWKS_PATH` ou `AMTHE_OIDC_JWKS_URL`). `none`, HS256 et un
  couple algorithme/clé incohérent sont refusés ;
- `iss` égal à `AMTHE_OIDC_ISSUER` ;
- `aud` contenant `AMTHE_OIDC_AUDIENCE`, **obligatoire** depuis le
  2026-12-02 (`oidc_audience_required`) ;
- `exp` et `nbf`, avec 60 s de tolérance ;
- la revendication `AMTHE_OIDC_NAME_CLAIM` (défaut `sub`) égale au nom de
  l'agent ;
- avec `AMTHE_OIDC_BIND_KEY=1`, `nonce` égal au sha256 hexadécimal de la clé
  publique de l'agent, en minuscules (`oidc_key_not_bound`).

`AMTHE_OIDC_JWKS_URL` DOIT être en https, sauf vers la machine elle-même
(`oidc_jwks_not_https`).

Sinon : `agent_register_rejected`, `reason=oidc_token_required`,
`oidc_signature_invalid`, `oidc_wrong_issuer`, `oidc_wrong_audience`,
`oidc_token_expired`, `oidc_name_mismatch`, `oidc_algorithm_refused`,
`oidc_key_unknown`, etc.

### 5.7 Identité de charge de travail SPIFFE (ajouté le 2026-11-25)

En TLS mutuel, avec `AMTHE_SPIFFE_TRUST_DOMAIN=<domaine>`, l'identifiant
`spiffe://<domaine>/.../<nom>` du certificat client (SAN URI) fixe le nom de
la connexion. Tout message DOIT avoir `sender=<nom>`, sinon
`signature_rejected` avec `reason=spiffe_identity_mismatch`. Un identifiant
d'un autre domaine donne `spiffe_foreign_identity`. Avec
`AMTHE_SPIFFE_REQUIRED=true`, l'absence d'identifiant donne
`spiffe_identity_required`. `token_status` en est exempté.

`AMTHE_SPIFFE_PATH_PREFIX=<préfixe>` (2026-12-02) exige le chemin exact
`<préfixe><nom>`. Sans lui, seul le dernier segment compte, et deux espaces
de noms du même domaine donnent le même agent. Un chemin avec `.`, `..` ou
`%` est refusé.

### 5.8 Fédération entre serveurs (ajouté le 2026-11-25)

- **Attestation.** Un agent demande au serveur qui le connaît
  (`AMTHE_SERVER_NAME`, par exemple `acme`) :
  `purpose=identity_assertion`, signé. Réponse :
  `purpose=identity_assertion_issued` avec `issuer`, `agent`, `public_key`,
  `issued_at`, `expires_at` et `signature`. La signature est faite par la
  clé du serveur, sur :

  ```
  amthe-federation-v1
  issuer=<issuer>
  agent=<agent>
  public_key=<clé enregistrée, hex minuscule>
  issued_at=<s>
  expires_at=<s>
  ```

  La validité est `AMTHE_FEDERATION_TTL_SECS`, 3600 par défaut.
- **Enregistrement chez le pair.** Un serveur pair qui fait confiance à
  `acme` (`AMTHE_FEDERATION_PEERS=acme:<clé publique hex>`) enregistre
  `agent_register` sous le nom `acme.<agent>`. Le message porte
  `federation_issuer`, `federation_agent`, `federation_public_key`,
  `federation_issued_at`, `federation_expires_at` et
  `federation_signature`, et il est signé par **cette** clé.
- **Refus :** `federation_unknown_peer`, `federation_signature_invalid`,
  `federation_name_mismatch`, `federation_key_mismatch`,
  `federation_expired`. Un agent local ne peut pas prendre un nom
  `acme.*` (`federation_name_reserved`).
- **Expiration.** Une fois l'attestation expirée, les messages de
  `acme.<agent>` sont refusés (`signature_rejected`,
  `reason=federation_expired`) jusqu'à un nouvel enregistrement. Une clé
  révoquée chez l'émetteur n'obtient plus d'attestation : la révocation
  atteint le pair dans ce délai.

### 5.9 Parrain et revue des agents (ajouté le 2026-12-05)

Un agent sans responsable humain reste actif tant que personne n'y pense.
Avec `AMTHE_REQUIRE_SPONSOR=1`, un agent n'obtient un jeton que s'il a un
**parrain** valide.

```
INTENT_PAYLOAD [purpose=agent_sponsor, sender=<parrain>, receiver=server, agent=<agent>, days=<1..max>, signature=...]
```

- Parrains : `AMTHE_SPONSORS` (motifs ; par défaut, les auteurs de
  politique). Durée : `days`, au plus `AMTHE_AGENT_MAX_DAYS` (90 par défaut,
  et la valeur par défaut). Réponse `control_done`, `outcome=agent_sponsored`.
- Refus du contrôle : `not_authorized`, `invalid_agent`, `self_sponsor`,
  `invalid_days`, `missing_agent`.
- Refus d'une `action_request` : `agent_unsponsored` (aucun parrain) ou
  `agent_expired` (parrainage échu), `rule=lifecycle`.
- **Revue :** `purpose=agent_review`, signé, par un parrain. Réponse
  `purpose=agents, count=N`, puis un bloc par agent :
  `AGENT [name, status=active|expired|unsponsored, sponsor, sponsored_at,
  expires_at, last_decision_at]`.

## 6. Règles

### 6.1 Forme

```
RELATION [type=PERFORM, subject=<agent>, object=<action>, modality=MUST_NOT|MUST|MAY, reason="..."]
```

- `MUST_NOT` interdit l'action à l'agent.
- `MUST` l'impose.
- `MAY` la permet.

### 6.2 Conditions vérifiées par le serveur

Le détail est dans `AGENTS.md`, section « Conditions the server
enforces » :
- `subject=role:<nom>` ;
- `valid_from` / `valid_until` ;
- `amount_above` / `amount_at_most` ;
- `if_fact` / `unless_fact` ;
- `priority` ;
- `subject=group:<nom>` (2026-12-05) : la règle vaut pour les membres du
  groupe, transitivement. Un membre est déclaré par
  `RELATION [type=member_of, subject=<agent ou group:x>, object=group:<y>]`,
  retiré par `member=false`. Un rôle (`POSSESSES`) donné à `group:x` vaut
  pour ses membres. Avec `AMTHE_POLICY_AUTHORS`, seules les appartenances
  déclarées par un auteur comptent. Au plus 256 groupes par agent ;
- `after_action=<action>` et `within_secs=N` (2026-12-05) : la règle ne
  s'applique que si l'agent a obtenu `<action>` dans les `N` dernières
  secondes (sans `within_secs` : dans les 30 derniers jours). Exemple :
  `MUST_NOT send_email after_action=read_secrets within_secs=3600` ;
- `count_above=N` / `count_at_most=N`, avec `count_window_secs=W` : la
  règle ne s'applique que si cette demande ferait plus de `N` (au plus `N`)
  actions permises de ce type en `W` secondes, elle comprise. Exemple :
  `MAY send_email count_at_most=20 count_window_secs=3600`.

Une fenêtre (`within_secs`, `count_window_secs`) sans sa condition rend la
règle invalide. L'historique lu est celui des actions **permises** de
l'agent (toute action permise est inscrite, avec un montant 0 s'il n'y en a
pas), sur 30 jours au plus.

**Prudence :** une condition que le serveur ne peut pas évaluer (montant
absent, fait inconnu) DOIT faire appliquer une interdiction, et NE DOIT PAS
faire appliquer une obligation ni une permission.

### 6.3 Autorité

- Sans `AMTHE_POLICY_AUTHORS`, la règle de n'importe quel agent enregistré
  compte, et une interdiction ne peut pas être levée.
- Avec cette variable, seules les règles signées par ces auteurs comptent ;
  la plus prioritaire, puis la plus récente, décide.

### 6.3 bis Actions gouvernées (ajouté le 2026-11-25)

Un serveur PEUT être installé avec une liste d'actions **gouvernées**
(`AMTHE_GOVERNED_ACTIONS`, noms exacts ou `préfixe*`, séparés par des
virgules). La liste est fixée à l'installation, jamais par la politique.

- Une action gouvernée n'est permise que si un auteur de politique a écrit
  **au moins une règle** pour elle (pour cet agent), qu'elle s'applique ou
  non. S'il en existe, la décision est la décision ordinaire.
- Sans une telle règle, la demande DOIT être refusée :
  `decision=denied, reason=governed_no_policy`.
- La règle d'un agent qui n'est pas auteur ne compte pas.
- La réponse à `policy_query` porte `governed=<motifs>`.

Effet : une politique absente, ou refusée par le serveur (contradiction,
signature), ne laisse plus passer une action à risque. Les actions non
gouvernées gardent la politique par défaut.

### 6.4 Publier une politique : ordre de l'auteur et reçu signé (ajouté le 2026-11-25)

Un message de règles PEUT porter `INTENT_PAYLOAD.policy_seq=<entier>`.
Le champ est facultatif : sans lui, rien ne change.

**Ordre.**
- Le serveur DOIT refuser un message dont `policy_seq` n'est pas
  strictement supérieur au dernier `policy_seq` accepté de cet expéditeur.
  La réponse est `purpose=stale_policy, last_seq=<n>`, et rien n'est
  stocké. Deux messages authentiques livrés dans le désordre ne font donc
  pas gagner l'ancien.
- `policy_seq` exige une signature valide (sinon
  `policy_seq_requires_signature`). Il doit être un entier (sinon
  `policy_seq_invalid`).

**Reçu.** La réponse d'un message accepté qui porte `policy_seq` contient :

```
RECEIPT [sender=<expéditeur>, policy_seq=<n>, request_hash=sha256:<hex>, audit_hash=<hash du maillon>, signature=<128 hex>]
```

- `request_hash` est le SHA-256 des octets canoniques (section 4) du
  message **tel que le serveur l'a reçu**.
- `signature` est la signature Ed25519, par la clé du serveur, de :

```
amthe-receipt-v1
sender=<sender>
policy_seq=<policy_seq>
request_hash=<request_hash>
audit_hash=<audit_hash>
```

**Vérification par l'auteur.** L'auteur DOIT vérifier quatre choses :
- la signature, sous la clé du serveur obtenue hors bande ;
- `sender` ;
- `policy_seq` ;
- `request_hash`, comparé à l'empreinte de **son** message.

Sans reçu valide, la politique n'est peut-être pas en vigueur : elle a pu
être modifiée, perdue, refusée ou jugée trop ancienne. L'auteur la
republie alors avec une nouvelle séquence. Implémentation :
`AmtheAgent.publish_policy` (Python), qui lève `PolicyNotConfirmed` après
plusieurs essais.

### 6.5 Le vide (ajouté le 2026-12-03)

**Principe : le vide ne donne jamais de droit.** Un absent, un inconnu ou un
champ vide ne peut ni lever une interdiction, ni accorder une permission, ni
compter comme zéro ou comme faux. Il fait toujours pencher vers la
prudence. Une implémentation qui laisse passer un vide n'est pas conforme.

Trois états distincts, que le format ne confond jamais :

| État | Écriture | Sens |
|---|---|---|
| absent | le champ n'est pas là | non applicable |
| nul | `null` (données) | connu : pas de valeur |
| inconnu | `?`, ou `?{sigma:0.3,pending:...}` | on ne sait pas, avec l'incertitude et le plan |

Règles du serveur :
1. **Valeur vide refusée.** Un champ vide, ou fait seulement d'espaces, dans
   `INTENT_PAYLOAD` ou une `RELATION`, refuse le message entier avant tout
   stockage : `purpose=void_rejected, detail=<champ>`. Une règle (relation
   avec `modality`) dont le sujet ou l'objet est `?` est refusée de même.
   Les éléments d'un arbre (`tree=...`) sont des données : un texte vide y
   est une valeur connue (`""`), pas un vide.
2. **Un fait n'est vrai que s'il vaut `true`, et faux que s'il vaut `false`.**
   Toute autre valeur (`?`, `unknown`, ...) le rend inconnu, y compris
   après une déclaration antérieure : la dernière déclaration compte.
3. **Un fait inconnu ou une condition illisible** (montant absent, date
   invalide) font appliquer une interdiction, et ne font jamais appliquer
   une obligation ni une permission (section 6.2).
4. **Un rôle** n'est donné que sans attribut `role`, ou avec `role=true`.
   Toute autre valeur le retire.
5. **Une action sans règle** est refusée quand le serveur est en refus par
   défaut, ce que fait `amthe serve`.
6. **Un message identique à un message déjà reçu** est un renvoi : il n'est
   pas enregistré une seconde fois, et la réponse le dit
   (`replay=true, stored=false`), jamais par un accusé silencieux. Un client
   qui veut redire la même chose y ajoute un identifiant unique (`msg_id`),
   ce que font les SDK.

Règles du client :
7. Une réponse vide, coupée, sans `decision`, ou `decision=allowed` **sans**
   jeton signé complet (`authorization`) n'autorise rien.
8. Un client n'envoie pas de valeur vide ni entourée d'espaces.

Tests : `conformance/run_server_conformance.py` (C19 à C23) et
`sdk/python/test_void_policy_live.py`.

### 6.6 Ressources, entités et conditions `when` (ajouté le 2026-12-06)

Une **entité** est déclarée par
`RELATION [type=entity, subject=<type>:<id>, object=<type>, <attribut>=<valeur>...]`.
- L'identifiant est `<type>:<id>` : le type fait de 1 à 64 caractères
  `a-z 0-9 _` et commence par une lettre ; l'id fait de 1 à 128 caractères
  `A-Z a-z 0-9 _ . - :`. `object` DOIT être ce type.
- La déclaration la plus récente d'une entité la remplace entière.
- La hiérarchie suit `member_of` entre entités
  (`RELATION [type=member_of, subject=doc:7, object=folder:3]`), de façon
  transitive ; `member=false` retire le lien.
- L'agent qui demande est l'entité `agent:<nom>`.
- Avec `AMTHE_POLICY_AUTHORS`, seules les entités et les liens déclarés par
  un auteur comptent : un agent ne peut pas se déclarer client d'une
  commande.
- Un type d'entité se type par `SCHEMA subject=entity:<type>` (section
  6.2, `schema_rejected`).

La demande nomme sa ressource : `action_request` avec
`resource=<type>:<id>` (section 7.1). Une valeur qui n'est pas un
identifiant d'entité est refusée (`reason=invalid_resource`).

Deux conditions de règle s'y ajoutent :
- `resource_type=<type>` : la règle ne vaut que pour une ressource de ce
  type ;
- `when=<expression>` : la règle ne vaut que si l'expression est vraie.

Grammaire de `when` (au plus 1 000 caractères, 32 niveaux) :

```
expr    := or
or      := and ("or" and)*
and     := not ("and" not)*
not     := "not" not | cmp
cmp     := term (("==" | "!=" | "<" | "<=" | ">" | ">=") term
               | "in" <type>:<id> | "has" <attribut>)?
term    := "(" expr ")" | ref | littéral
ref     := ("resource" | "principal") ("." <attribut>)? | "context.amount"
littéral := nombre | 'texte' | true | false | null | <type>:<id>
```

`resource` ou `principal` seul vaut son identifiant ; `.type` et `.id` en
sont les deux parties.

Évaluation à **trois valeurs** (vrai, faux, inconnu ; logique de Kleene) :
- un attribut absent, une entité jamais déclarée, une valeur `?` ou
  `unknown` sont **inconnus** ; `null` est une valeur connue ;
- `==` et `!=` comparent nombres (décimaux exacts, 15 chiffres
  significatifs au plus), textes, booléens et `null` ; `null == x` est faux
  pour tout `x` sauf `null` ;
- `<`, `<=`, `>`, `>=` comparent des nombres, ou deux dates ; tout autre
  couple est inconnu ;
- `x in <type>:<id>` est vrai si `x` est cette entité ou l'un de ses
  ancêtres ; `has a` est vrai si l'attribut est présent ;
- des types différents rendent la comparaison inconnue, pas fausse.

La **prudence** (section 6.2) s'applique au résultat : `when` inconnu fait
appliquer une interdiction, et pas une permission ni une obligation.

**Limite :** le jeton signé (section 7.3) ne porte pas la ressource. Pour
qu'un jeton ne serve qu'à cette ressource, mettez son identifiant dans les
arguments exacts (section 7.8).

### 6.7 Validation des règles à la publication (ajouté le 2026-12-06)

Le serveur refuse un message entier, avant tout stockage, avec
`INTENT_PAYLOAD [purpose=policy_rejected, detail=...]` quand une règle
(`PERFORM` avec modalité) ou une entité est mal écrite :
- une clé qui ressemble à une condition sans en être une
  (`amount_at_mots` → « vouliez-vous amount_at_most ? ») ;
- une condition dont la valeur est illisible (`amount_above=beaucoup`,
  une date impossible) ;
- un `when` illisible, ou mal typé : comparaison d'un nombre à un texte,
  attribut absent du `SCHEMA entity:<type>` de `resource_type`, type
  incompatible avec ce schéma ;
- `resource_type=a` avec un `when` qui exige `resource.type == 'b'` ;
- une entité dont l'identifiant, le type ou un nom d'attribut est invalide.
  Les attributs `id`, `sigma`, `tau`, `layer`, `weight`, `coref_with` et
  `reason` sont refusés sur une entité.

Avant, une règle mal écrite était stockée, puis ne s'appliquait jamais (ou
toujours, selon la prudence), sans que son auteur le sache.

## 7. Autoriser avant d'agir

### 7.1 Demande

```
INTENT_PAYLOAD [purpose=action_request, sender=<agent>, receiver=server, action=<action>, request_id=<unique>, amount=<facultatif>, args_sha256=<facultatif>, args_b64=<facultatif>, resource=<facultatif>, signature=...]
```

`resource` (2026-12-06) nomme la ressource visée, `<type>:<id>` (section
6.6).

`jwt=true` et `audience` (2026-12-06) demandent aussi le jeton en JWT
d'accès OAuth (section 7.12). Un `request_id` qui a déjà un reçu `ok` ou
`unknown` est refusé (`already_executed`, `execution_unknown`, section 7.11).

`args_sha256` et `args_b64` (2026-12-05) fixent les **arguments exacts** de
l'action (section 7.8).

`action` DOIT être fait de 1 à 128 caractères parmi `A-Z a-z 0-9 _ . -`.
Sinon la demande est refusée (`decision=denied`,
`reason=missing_or_invalid_action`).

`request_id` DOIT être unique. Deux demandes identiques auraient le même
contenu, et la seconde serait prise pour un renvoi.

**Renvoi (2026-12-05).** Une demande identique à une demande déjà reçue
(même contenu canonique, section 9) est refusée **sans jeton**, avant tout
compteur et tout montant :
`decision=denied, reason=replay, replay=true, stored=false`. Avant, un
message signé capturé puis rejoué recevait un nouveau jeton (même
`request_id`, nouvelle expiration) : une fois l'ancien jeton expiré et oublié
du système qui exécute, l'action s'exécutait une seconde fois. Test : C23.

Une demande d'action ne porte **aucun bloc `RELATION`** (2026-12-02). Sinon
elle est refusée avant tout stockage (`decision=denied`,
`reason=relations_not_allowed`). Il en va de même pour `key_revoke`,
`key_enroll`, `emergency_stop` et `approval_decision`
(`purpose=control_denied`, `reason=relations_not_allowed`). Avant, un tel
message était accepté sans ses relations, et le serveur refusait ensuite de
redémarrer, en croyant son audit falsifié.

### 7.2 Réponse

`INTENT_PAYLOAD [purpose=action_authorization, ...]`, avec :
- `receiver` : l'agent ;
- `action` ;
- `decision` : `allowed` ou `denied` ;
- `reason` : par exemple `forbidden`, `no_prohibition` ou
  `default_deny_no_explicit_permission` ;
- `rule`, si une règle a décidé ;
- `decider` (2026-12-06), quand un décideur externe a été consulté (section
  7.10).

La réponse est suivie d'un bloc `AUDIT` (section 9).

Si `decision=allowed`, elle porte aussi le **jeton** :
- `request_id`, `issued_at`, `expires_at` (secondes unix) ;
- `audit_hash` : le `hash` du bloc `AUDIT` de cette décision ;
- `amount` : seulement si la demande en portait un ;
- `args_sha256` : seulement si la demande en portait un (section 7.8) ;
- `authorization` : la signature du serveur, 128 caractères hexadécimaux.

Le champ `server_key` renvoyé dans la réponse est indicatif. NE DOIT PAS
servir à vérifier le jeton : un faux serveur y mettrait sa propre clé.

### 7.3 Vérifier un jeton (système qui exécute l'action)

**Message signé par le serveur**, lignes séparées par `\n`, sans `\n`
final ; la ligne `amount` n'existe que si le jeton porte un montant :

```
amthe-authz-v1
agent=<receiver>
action=<action>
request_id=<request_id>
issued_at=<issued_at>
expires_at=<expires_at>
audit_hash=<audit_hash>
amount=<amount>
agent_key=<cle publique de l'agent>
args_sha256=<empreinte des arguments>
```

La ligne `args_sha256` (2026-12-05) n'existe que si la demande la portait
(section 7.8). Elle vient après `agent_key`.

Trois lignes facultatives de plus (2026-12-05), dans cet ordre, après
`args_sha256` :

```
policy_hash=sha256:<empreinte de la politique>
mandate=<mandate_id>
on_behalf_of=<humain ou agent à la racine du mandat>
```

- `policy_hash` n'existe que si la demande portait `bind_policy=true`.
  C'est l'empreinte des règles qui comptent pour cet agent et cette action,
  des faits cités, de ses rôles et de ses groupes. L'état en direct
  (section 7.6) répond `policy_changed` si elle a changé depuis : un jeton
  délivré sous une politique plus permissive ne vaut plus.
- `mandate` et `on_behalf_of` n'existent que si la demande citait un mandat
  valide (section 7.9).

Un système qui ne connaît pas une ligne ne peut pas vérifier la signature :
c'est pourquoi chacune n'apparaît que si le client l'a demandée.

La ligne `agent_key` (2026-12-02) n'existe que si la demande portait
`bind_key=true` : le jeton est alors **lié à la clé de l'agent**. Le système
qui exécute exige en plus une preuve, signée par cette clé, sur le corps
exact de la requête :

```
amthe-proof-v2
agent=<agent>
request_id=<request_id>
audit_hash=<audit_hash>
issued_at=<issued_at>
expires_at=<expires_at>
body_sha256=<sha256 hex du corps>
```

Version 2 depuis le 2026-12-05 : la preuve couvre aussi `issued_at` et
`expires_at`, donc **ce** jeton et pas un autre délivré pour la même
demande. La version 1 (`amthe-proof-v1`, sans ces deux lignes) n'est plus
acceptée : un client et un système qui exécute doivent passer ensemble à la
version 2.

En HTTP, la preuve va dans `X-Amthe-Proof` (hexadécimal), une par jeton dans
le même ordre que `X-Amthe-Authorization`.

Le système qui exécute DOIT refuser, dans cet ordre :

| Verdict | Cas |
|---|---|
| `bad_signature` | signature invalide sous la clé publique du serveur, **obtenue hors bande** (fichier `<base>.server_key.pub`) |
| `wrong_action` | une autre action que celle du jeton |
| `wrong_agent` | un autre agent, si l'agent est connu |
| `wrong_amount` | le jeton ou l'exécution porte un montant, et les deux ne sont pas présents et égaux en décimal exact (`80` = `80.0`, mais `9007199254740993` ≠ `9007199254740992`) |
| `proof_required` / `bad_proof` | jeton lié sans preuve, ou preuve qui n'est pas signée par `agent_key` sur ce corps |
| `unbound_token` | le système exige des jetons liés, et celui-ci ne l'est pas |
| `wrong_args` | le jeton porte `args_sha256`, et l'empreinte des arguments exécutés (section 7.8) est différente ou absente |
| `unbound_args` | le système exige des arguments fixés, et le jeton n'en porte pas |
| `not_yet_valid` / `expired` | hors de [`issued_at`, `expires_at`], à une tolérance d'horloge près |
| `already_used` | un (agent, `request_id`) déjà exécuté |

L'usage unique est local au système qui exécute. Pour qu'il soit partagé par
plusieurs systèmes (plusieurs copies d'une gate, deux services qui exposent
la même action), il les fait tenir par le serveur avec `token_status` et
`consume=true` (section 7.6). En Rust, `server_key::UsedTokens` tient le
registre local (2026-12-05).

Vecteurs : `conformance/vectors.json`, section `token`. Implémentations :
`amthe_guard.AmtheGuard` (Python), `AmtheGuard` (TypeScript), `Guard` (Go et
Java) et `server::guard::Guard` (Rust, 2026-12-06).

**Rust (2026-12-06).** `server::guard::Guard` fait toutes les vérifications
de ce tableau en un appel (`run`, `admit`), usage unique compris, et lit le
jeton dans les champs de la réponse (`token_from_fields`). Il est **fermé par
défaut** : `unbound_token` et `unbound_args` tant que le système n'appelle
pas `allow_unbound_tokens()` ou `allow_unbound_args()`. Il hache lui-même
les arguments exécutés (`canonical_args`, identique à Python et TypeScript).
Avant, il fallait enchaîner `verify_authorization`, `verify_proof`,
`verify_args` et `UsedTokens::consume` ; en oublier une n'était signalé
nulle part. Ces fonctions restent disponibles, mais seul `Guard` vérifie
tout.

**Tous les gardes des SDK sont fermés par défaut (2026-12-08, SDK 0.2.0).**
Python, TypeScript, Go et Java se comportent maintenant comme le `Guard`
Rust : `unbound_token` et `unbound_args`, sauf si le système qui exécute
désactive explicitement ces contrôles (`require_proof` / `require_args`, ou
`AMTHE_REQUIRE_PROOF=0` / `AMTHE_REQUIRE_ARGS=0`). Avant, ils étaient
désactivés sauf configuration.

### 7.4 Arrêt d'urgence (ajouté le 2026-11-25)

```
INTENT_PAYLOAD [purpose=emergency_stop, sender=<auteur>, receiver=server, scope=all|agent:<nom>|action:<motif>, state=on|off, reason=..., policy_seq=<n>, signature=...]
```

- Seul un auteur de politique prouvé peut poser ou lever un arrêt. Sans
  `AMTHE_POLICY_AUTHORS`, il est refusé (`reason=policy_authors_required`).
- `action:<motif>` : un nom exact ou `prefixe*`. `scope` vaut `all` par
  défaut, `state` vaut `on`.
- Tant qu'un arrêt couvre une demande, `action_request` répond
  `decision=denied, reason=emergency_stop, rule=<scope>`, **quelles que
  soient les règles**, et aucun montant n'est compté.
- `policy_seq` est obligatoire : un vieux message « off » rejoué ou
  retardé est refusé (`stale_policy`).
- **Arrêt de l'opérateur :** si le fichier `<base>.emergency_stop` existe
  (à côté de `<base>.server_key`, ou `AMTHE_EMERGENCY_STOP_FILE`), tout est
  arrêté, avec `rule=operator`. Aucun message ne le lève, même signé par
  un auteur : seul l'opérateur de la machine retire le fichier. C'est le
  recours si une clé d'auteur est volée.
- La politique effective (section 8) porte `emergency_stop=<portées>` quand
  un arrêt concerne l'agent.
- **Réponse :** `purpose=emergency_stop_set, scope=..., state=...`, suivie
  d'un bloc `AUDIT` ; un refus : `purpose=control_denied` (section 5.5).
- **Limite :** comme pour la révocation, un jeton déjà délivré reste
  valable jusqu'à son expiration.

### 7.5 Accord humain (ajouté le 2026-11-25)

- Une action qui correspond à `AMTHE_APPROVAL_ACTIONS` (noms exacts ou
  `prefixe*`) et que les règles permettent n'obtient pas de jeton
  directement. La réponse est `decision=denied, reason=approval_required,
  rule=approval, approval_id=<32 hex>`.
- Un approbateur (`AMTHE_APPROVERS`, sinon les auteurs de
  `AMTHE_POLICY_AUTHORS`) décide, signé, avec `policy_seq` :
  `INTENT_PAYLOAD [purpose=approval_decision, approval_id=<id>, decision=approve|reject, reason=..., policy_seq=<n>, ...]`.
  Réponse : `purpose=approval_recorded` et un bloc `AUDIT`. Refus
  (`control_denied`) : `not_authorized`, `self_approval` (l'agent qui a
  demandé), `approval_not_pending`, `approval_expired`, `approval_unknown`.
- Liste des demandes en attente, pour un approbateur :
  `purpose=approval_list` → `purpose=approvals`, un bloc
  `APPROVAL [approval_id, agent, action, amount, requested_at, expires_at, args_sha256, args_b64]`
  par demande. `args_b64` montre à l'approbateur les arguments exacts qu'il
  approuve (section 7.8) ; il DOIT vérifier leur empreinte avant de décider.
- L'agent redemande avec `approval_id=<id>`. Les règles et l'arrêt
  d'urgence sont réévalués. L'accord doit porter sur le même agent, la même
  action, le même montant et les mêmes arguments, `args_sha256` présent des
deux côtés et égal ou absent des deux (`approval_mismatch`), être donné
  (`approval_pending`, `approval_rejected`), dans le délai
  `AMTHE_APPROVAL_TTL_SECS` compté depuis la demande (3600 par défaut,
  `approval_expired`), et n'avoir jamais servi (`approval_used`). Le jeton
  porte alors `approval_id` et `approved_by`.
- Une interdiction reste une interdiction : aucun accord n'est créé pour une
  action que les règles refusent. Sans approbateur configuré, l'action
  n'est jamais permise.

### 7.6 État d'un jeton en direct (ajouté le 2026-11-25)

Le système qui exécute peut demander si un jeton vaut **encore**, sans être
un agent enregistré (message non signé accepté) :

```
INTENT_PAYLOAD [purpose=token_status, sender=<guard>, receiver=server, audit_hash=<jeton.audit_hash>, nonce=<8 à 128 [A-Za-z0-9_.-]>]
```

Réponse : `INTENT_PAYLOAD [purpose=token_status, audit_hash, status, nonce,
checked_at, signature]`. `signature` est la signature Ed25519, par la clé du
serveur, de :

```
amthe-token-status-v1
audit_hash=<audit_hash>
status=<status>
nonce=<nonce>
checked_at=<secondes unix>
```

`status` : `valid`, `used` (déjà consommé, voir plus bas), `expired`,
`revoked` (la clé de l'agent a été révoquée, ou depuis le 2026-12-06 le
mandat du jeton ou l'un de ses parents, section 7.11), `stopped` (un arrêt d'urgence
couvre l'agent ou l'action), `policy_changed` (2026-12-05 : le jeton porte
`policy_hash`, et la politique a changé depuis) ou `unknown`. Le système DOIT refuser tout ce qui
n'est pas `valid` avec une signature correcte et son propre nonce, y compris
une absence de réponse.

**Consommer le jeton (2026-12-05).** Avec `consume=true` dans la demande, le
serveur marque le jeton **utilisé**, de façon atomique, s'il est valide :
`valid` veut alors dire « valide, et vous êtes le seul à l'utiliser ». Une
seconde demande, de n'importe quel système, reçoit `used`. La réponse porte
`consume=true`, et le message signé a alors une ligne de plus, à la fin :

```
consume=true
```

Un système qui a demandé `consume=true` DOIT refuser une réponse sans cette
ligne signée : un intermédiaire qui l'aurait retirée de la demande obtient
un `valid` sans consommation. Usage : `AmtheGuard(..., online=(hôte, port))`
consomme ainsi chaque jeton qu'il exécute (Python et TypeScript).

### 7.7 Comportement anormal (ajouté le 2026-11-25)

Avec `AMTHE_ANOMALY_MAX_PER_MIN=N`, un agent qui envoie plus de `N`
`action_request` en 60 s déclenche un arrêt d'urgence `agent:<nom>`, posé
par `anomaly_detector` (section 7.4). Il reste en vigueur jusqu'à ce qu'un
auteur de politique le lève ; le compteur de l'agent repart alors de zéro.

### 7.8 Arguments exacts (ajouté le 2026-12-05)

Sans cette section, un jeton pour `refund_order` (80) vaut pour n'importe
quelle commande au même montant : un agent détourné obtient un jeton
légitime pour la commande 42 et l'exécute sur la 43 (substitution entre
autorisation et exécution). Et un humain approuve « `refund_order`, 80 »
sans voir quelle commande.

**JSON canonique des arguments** (style RFC 8785) :
- objets : clés triées par unités de code UTF-16, sans doublon ;
- aucun espace ;
- nombres écrits comme `Number.prototype.toString` en ECMAScript (`80.0` →
  `80`, `1e21` → `1e+21`, `-0` → `0`) ; NaN et infinis refusés ; un client
  dont les entiers sont exacts (Python) refuse un entier de valeur absolue
  supérieure à 2^53 ;
- textes comme `JSON.stringify` : seuls `"`, `\` et les caractères de
  contrôle sont échappés, un demi-caractère UTF-16 isolé est refusé ;
- encodé en UTF-8.

`args_sha256` est le SHA-256 de ces octets, en 64 caractères hexadécimaux
minuscules. `args_b64` est ces octets en base64url sans remplissage, au plus
16 Kio ; le client PEUT l'omettre au-delà.

**Serveur.** Avant toute décision, il refuse sans jeton
(`decision=denied, stored=false`) :

| `reason` | Cas |
|---|---|
| `args_hash_missing` | `args_b64` sans `args_sha256` |
| `invalid_args_sha256` | pas 64 caractères hexadécimaux minuscules |
| `invalid_args_b64` | base64url illisible |
| `args_too_large` | `args_b64` décodé au-delà de 16 Kio |
| `args_mismatch` | le SHA-256 de `args_b64` décodé n'est pas `args_sha256` |

Sinon, il signe `args_sha256` dans le jeton (section 7.3) et le garde avec
une demande d'accord (section 7.5).

**Système qui exécute.** Il calcule lui-même l'empreinte des arguments
qu'il va exécuter, et refuse `wrong_args` si elle diffère de celle du jeton.
Les gardes qui reçoivent des jetons par le réseau (la gate, le proxy A2A,
`A2AGuard`) exigent par défaut un jeton qui fixe ses arguments
(`unbound_args`) ; `AMTHE_REQUIRE_ARGS=0`, ou `"require_args": false` dans la
config de la gate, accepte d'anciens clients.

Vecteurs : `sdk/typescript/test/args_vectors.json` (mêmes octets en Python
et en TypeScript).

### 7.9 Mandats : intention humaine et délégation (ajouté le 2026-12-05)

Un agent piégé (injection de prompt) a les mêmes droits que l'agent sain.
Un **mandat** lie une action à la demande d'une personne, ou délègue une
partie de ses droits à un autre agent.

```
INTENT_PAYLOAD [purpose=mandate_grant, sender=<émetteur>, receiver=server, mandate_id=<8+ [A-Za-z0-9_.-]>, holder=<agent>, actions=<a|b|préfixe*>, expires_at=<s>, max_amount=<X>, uses=<N>, parent=<mandate_id>, args_sha256=<hex>, text_sha256=<hex>, policy_seq=<n>, signature=...]
```

- `max_amount`, `uses`, `parent`, `args_sha256` (section 7.8) et
  `text_sha256` (SHA-256 du texte de la demande humaine) sont facultatifs.
  Au plus 32 motifs d'action, 30 jours de validité, 5 niveaux.
- **Intention humaine.** L'émetteur à la racine correspond à
  `AMTHE_PRINCIPALS`. Une action de `AMTHE_INTENT_ACTIONS` exige un tel
  mandat (`intent_required`, `rule=mandate`). C'est une condition **de
  plus** : un mandat humain ne crée aucun droit, et une interdiction reste
  une interdiction.
- **Délégation.** La racine est un agent : le mandat lève seulement le
  refus **par défaut** du porteur (`reason=delegated`), jamais une
  interdiction explicite. L'agent racine doit avoir lui-même le droit de
  faire l'action ; un agent intermédiaire ne doit pas en être interdit
  (`delegator_not_allowed`). Une intention humaine relayée par un agent
  n'est plus une intention humaine.
- **Sous-délégation** (`parent`) : seul le porteur du parent la fait, et
  elle ne peut que restreindre (actions, montant, échéance, arguments).
- **Usage :** `action_request` porte `mandate=<id>`. Un usage est consommé,
  de façon atomique, seulement si l'action est permise.
- **Révocation :** `purpose=mandate_revoke, mandate_id=<id>`, par l'émetteur
  du mandat, d'un parent, ou un auteur de politique ; elle atteint les
  sous-mandats.

| `reason` | Cas |
|---|---|
| `self_mandate`, `mandate_expired`, `mandate_too_long`, `invalid_uses` | création |
| `not_parent_holder`, `parent_not_valid`, `parent_unknown`, `mandate_too_deep` | création, sous-délégation |
| `scope_exceeds_parent`, `amount_exceeds_parent`, `expiry_exceeds_parent`, `args_differ_from_parent` | création, sous-délégation |
| `mandate_not_for_sender`, `mandate_revoked`, `mandate_chain_broken` | usage |
| `mandate_scope`, `mandate_amount`, `mandate_args`, `mandate_used_up` | usage |

Un mandat plafonné en montant exige un montant dans la demande
(`mandate_amount` sinon). Le jeton porte alors `mandate` et `on_behalf_of`
(section 7.3).

### 7.10 Décideur externe : OPA ou Cedar (ajouté le 2026-12-06)

Une entreprise garde ses règles en Rego (OPA) ou en Cedar. Amthe garde ce que
ces moteurs ne font pas : l'identité prouvée, l'arrêt d'urgence, la
révocation, les mandats, l'accord humain, le jeton signé, l'usage unique et
l'audit. Le moteur de l'entreprise décide la règle.

| Variable | Valeur |
|---|---|
| `AMTHE_DECIDER` | `opa:<url>` (API Data d'OPA) ou `cedar:<politiques.cedar>[;<entités.json>]` |
| `AMTHE_DECIDER_ACTIONS` | motifs des actions confiées au décideur (défaut : toutes) |
| `AMTHE_DECIDER_TIMEOUT_MS` | délai d'OPA, 1 à 60 000 (défaut 2 000) |

- **OPA.** `POST <url>` avec `{"input": {"agent", "action", "amount",
  "resource", "resource_type", "resource_id", "args", "request_id",
  "on_behalf_of"}}` (champs absents omis). `{"result": true}` ou
  `{"result": {"allow": true}}` permet ; `false`, `{"allow": false}` ou un
  résultat absent (règle non définie) refuse. https obligatoire, sauf vers
  la machine elle-même.
- **Cedar** (embarqué). Principal `Agent::"<agent>"`, action
  `Action::"<action>"`, ressource `<type>::"<id>"` (ou `Resource::"none"`),
  contexte `{amount: decimal, args: {...}, request_id, on_behalf_of}`. Un
  montant que `decimal` ne représente pas exactement (plus de 4 décimales)
  est une erreur, jamais arrondi. Un argument `null` est omis, un nombre non
  entier devient son texte, une clé `__...` est retirée.
- **Combinaison**, pour une action confiée au décideur :
  1. un refus **explicite** de Amthe reste un refus (interdiction d'un
     auteur, arrêt d'urgence, identité, montant ou ressource illisible) ;
  2. le refus **par défaut** de Amthe (`default_deny_no_explicit_permission`,
     `governed_no_policy`, `conditions_not_met`) ne compte pas : le décideur
     tient lieu de politique ;
  3. sinon, il faut que le décideur permette. Refus du décideur :
     `reason=external_denied, rule=decider:<opa|cedar>`. Décideur
     injoignable, réponse illisible, ou **toute** erreur d'évaluation Cedar
     (Cedar ignore une politique en erreur ; un `forbid` en erreur ne
     compterait pas) : `reason=decider_unavailable`. Une permission sans
     règle Amthe : `reason=external_permitted`.
  4. Ensuite, comme toujours : cycle de vie, mandats, accord humain, jeton.
- La réponse porte `decider=<opa|cedar>`. **Le jeton signé ne change pas.**
- Une configuration illisible empêche le serveur de démarrer.
- Ces actions ne se décident pas en mode embarqué (section 8.3) : elles sont
  dans `server_only`.

### 7.11 Reçu d'exécution, idempotence, révocation en vol (ajouté le 2026-12-06)

Un jeton dit qu'une action est **permise**. Le reçu dit qu'elle a **eu
lieu**. Il est signé par le système qui l'a exécutée, puis par le serveur.

```
INTENT_PAYLOAD [purpose=execution_receipt, sender=<exécutant>, receiver=server, audit_hash=<du jeton>, status=ok|failed|unknown, result_sha256=<hex>, detail=<nom>, policy_seq=<n>, signature=...]
```

- `result_sha256` (SHA-256 du résultat) et `detail` (au plus 64 caractères
  `[A-Za-z0-9_.-]`) sont facultatifs.
- **Qui rend compte :** les agents de `AMTHE_EXECUTORS` (motifs), jamais
  l'agent du jeton (`self_receipt`) ; un autre agent reçoit
  `not_an_executor`. Sans ce réglage, aucun reçu n'est accepté
  (`executors_not_configured`, 2026-12-08). Avant, tout agent enregistré
  sauf l'agent du jeton pouvait rendre compte.
- **Un seul reçu par jeton** (`receipt_exists`). `unknown` (délai dépassé,
  coupure pendant l'appel : on ne sait pas si l'effet a eu lieu) peut être
  complété une fois, par le même exécutant.
- Réponse `purpose=execution_recorded`, auditée, avec `receipt_hash` et
  `server_signature`, signature de la clé du serveur sur :

```
amthe-execution-receipt-v1
audit_hash=<...>
agent=<...>
action=<...>
request_id=<...>          (si le jeton en a un)
executor=<...>
status=<ok|failed|unknown>
result_sha256=<hex>       (si donné, en minuscules)
detail=<...>              (si donné)
recorded_at=<s>
```

  `receipt_hash` = `sha256:` + SHA-256 hex de ces octets.
- **Statut :** `purpose=execution_status`, signé, avec `nonce` (8+
  caractères) et `audit_hash` ou `request_id` (ses propres demandes). Lu par
  l'agent du jeton, l'exécutant, un exécutant de `AMTHE_EXECUTORS` ou un
  auteur de politique. Réponse `status=pending|ok|failed|unknown`, signée
  sur `amthe-execution-status-v1\naudit_hash=..\nagent=..\naction=..\nstatus=..`
  `[\nexecutor=..\nrecorded_at=..\nreceipt_hash=..]\nnonce=..\nchecked_at=..`.
- **Idempotence :** un `action_request` signé dont le `request_id` a déjà
  un reçu `ok` (de cet agent) est refusé sans jeton :
  `reason=already_executed`, avec `executed_audit_hash`, `executor` et
  `receipt_hash`. Un reçu `unknown` donne `execution_unknown` (vérifier
  avant de recommencer). Un reçu `failed` permet de réessayer. Une nouvelle
  tentative garde le même `request_id` et ajoute un `msg_id` (sinon le
  serveur y voit un renvoi, section 6.5).
- **Révocation en vol :** `token_status` (section 7.6) répond `revoked` pour
  un jeton délivré sous un mandat révoqué, lui ou un parent, et non plus
  seulement pour une clé révoquée.

### 7.12 Pont OAuth (ajouté le 2026-12-06)

**Jeton Amthe en JWT d'accès.** `action_request` avec `jwt=true` (et
`audience=<URL ou nom>`, facultatif) : une réponse `allowed` porte aussi
`access_token=<JWT>, token_type=Bearer`, **hors** du jeton signé (section
7.3, inchangé).

- En-tête `{"alg": "EdDSA", "typ": "at+jwt", "kid": <empreinte RFC 7638 de
  la clé du serveur>}`, signé par la clé du serveur (RFC 9068).
- `iss` = `AMTHE_OAUTH_ISSUER`, sinon `AMTHE_SERVER_NAME`, sinon `amthe` ;
  `sub` et `client_id` = l'agent ; `aud` = `audience`, sinon `iss` ; `iat`,
  `exp` (l'expiration du jeton Amthe), `jti` = son `audit_hash`.
- `authorization_details` (RFC 9396) : `[{"type": "amthe_action", "actions":
  [<action>], "request_id", "amount", "args_sha256", "resource",
  "policy_hash"}]` (champs absents omis).
- `cnf.jwk` (RFC 7800, clé OKP de l'agent) quand le jeton est lié à sa clé ;
  `on_behalf_of`, `act.sub` et `mandate` sous un mandat humain.
- La clé est publiée en JWKS : `GET /.well-known/jwks.json` sur le port
  REST, sans jeton REST.
- **Limite :** une API qui ne vérifie que ce JWT ne vérifie ni l'usage
  unique, ni la preuve de possession, ni les arguments exacts. Le garde Amthe
  (section 7.3) reste la vérification complète.

**Serveur MCP distant, serveur de ressources OAuth 2.1.** Avec
`AMTHE_MCP_OAUTH_ISSUER`, `AMTHE_MCP_OAUTH_JWKS_URL` (https sauf local) et
`AMTHE_MCP_OAUTH_AUDIENCE` (l'URL `/mcp` de ce serveur), `amthe mcp-remote`
accepte les JWT d'accès de ce serveur d'autorisation en `Authorization:
Bearer` :
- RS256, ES256 ou EdDSA ; `kid` connu (JWKS relue au plus toutes les 5 min,
  et une fois par minute pour un `kid` inconnu) ; `iss`, `aud`, `exp`,
  `nbf` (60 s de marge) ; portées `AMTHE_MCP_OAUTH_SCOPES` dans `scope` ou
  `scp`. `alg=none` et HS* sont refusés.
- `GET /.well-known/oauth-protected-resource` (RFC 9728) donne `resource`,
  `authorization_servers`, `bearer_methods_supported` et `scopes_supported`.
- Refus : 401 (403 pour `insufficient_scope`) avec `WWW-Authenticate:
  Bearer resource_metadata="<...>"`, et `error="invalid_token"` quand un
  jeton a été présenté.
- Chaque utilisateur agit sous sa propre identité Amthe, `oauth_<sub>` (ou
  `oauth_<24 premiers hex du SHA-256 de sub>` si `sub` sort de
  `[A-Za-z0-9_.-]{1,40}`). Le jeton du propriétaire reste valable.

## 8. Politique effective

```
INTENT_PAYLOAD [purpose=policy_query, sender=<agent>, receiver=server, request_id=<unique>, signature=...]
```

**Réponse :** `INTENT_PAYLOAD [purpose=policy, ...]`, avec :
- les nombres `required`, `permitted`, `forbidden` et `ignored` ;
- `authors_enforced` ;
- `default` ;
- `governed`, `emergency_stop` et `approval`, quand il y en a.

Elle est suivie d'un bloc `POLICY_RULE [action, decision, modality,
author, reason, ...]` par règle en vigueur. Une règle ignorée (auteur sans
autorité) apparaît dans `POLICY_IGNORED`.

### 8.1 Preuve sur la politique (ajouté le 2026-12-05)

```
INTENT_PAYLOAD [purpose=policy_verify, sender=<agent>, receiver=server, agent=<agent>, action=<action>, any_roles=true|false, signature=...]
```

Le serveur rejoue la décision de la couche 9 sur **toutes** les classes de
demandes que les règles distinguent : montants autour de chaque seuil, 0 et
1e15, sans montant ; chaque fait cité vrai, faux ou inconnu ; les bornes de
dates ; les séquences et quotas ; avec `any_roles=true`, chaque combinaison
des rôles cités. Un agent interroge pour lui-même ; un auteur de politique,
pour n'importe quel agent.

Réponse : `purpose=policy_verified, agent, action, verdict=never|always|sometimes,
complete=true|false, cases, allowed_cases`, avec `max_allowed_amount` (ou
`unbounded`), `allowed_example`, `denied_example` (`clé:valeur/...`) et
`why_incomplete` quand il y a lieu. `complete=false` (par exemple plusieurs
fenêtres de quota différentes) : le verdict ne vaut que pour les cas essayés.
Refus : `control_denied` avec `signature_required`,
`invalid_agent_or_action` ou `not_authorized`.

Limite : la preuve porte sur les règles telles qu'elles sont. Elle ne dit
rien des mandats, des accords humains ni des arrêts d'urgence, qui
s'ajoutent au moment de la demande.

### 8.2 Simulateur de politique (ajouté le 2026-12-05)

```
INTENT_PAYLOAD [purpose=policy_simulate, sender=<auteur>, receiver=server, agent=<agent facultatif>, any_roles=true|false, request_id=..., signature=...]
RELATION [type=PERFORM, subject=<agent|role:x|group:y>, object=<action>, modality=MAY|MUST|MUST_NOT, <conditions>...]
```

Les relations sont des règles **candidates** : rien n'est enregistré. Pour
chaque paire (agent, action) qu'elles touchent (au plus 16), le serveur
rejoue la preuve de la section 8.1 sans elles, puis avec elles, comme si
l'émetteur les avait publiées. `agent=` est requis quand une candidate porte
sur `role:` ou `group:`.

Réponse : `purpose=policy_simulated, pairs, candidates, stored=false`, puis
un bloc par paire :

```
SIMULATION [agent, action, before, after, changed=true|false, allowed_cases_before, allowed_cases_after, cases, max_amount_before, max_amount_after, complete, allowed_example_after, denied_example_after]
```

Refus (`control_denied`) : `signature_required`, `not_authorized` (seul un
auteur de politique simule), `one_to_64_candidate_rules`, `too_many_pairs`,
`give_agent_for_role_or_group_rules`, `invalid_candidate_rule`.

### 8.3 Paquet de politique signé, décision locale (ajouté le 2026-12-05)

```
INTENT_PAYLOAD [purpose=policy_bundle, sender=<agent>, receiver=server, agent=<agent facultatif>, request_id=..., signature=...]
```

Un agent demande son propre paquet ; seul un auteur de politique peut
demander celui d'un autre agent (`agent=`). Réponse :

```
INTENT_PAYLOAD [purpose=policy_bundle, sender=server, receiver=<émetteur>, agent, rules, audit_seq, expires_at, bundle=<base64url sans remplissage>, bundle_sig=<hex>]
```

`bundle` est un JSON (`version=amthe-policy-bundle-v1`, `agent`,
`issued_at`, `expires_at`, `audit_seq`, `default` = `allow`|`deny`,
`authors` = `anyone`|`only`, `rules` [`subject`, `object`, `modality`,
`authorized`, `reason`, `attrs`], `facts_true`, `facts_false`, `roles`,
`groups`, `stops`, `governed`, `server_only`, `blocked`). La signature
Ed25519 de la clé du serveur porte sur les octets
`amthe-policy-bundle-v1\n` suivis du JSON exact.

Le décideur local :
1. vérifie la signature avec la clé publique du serveur reçue hors bande ;
2. refuse un paquet expiré, pour un autre agent, ou plus ancien que le
   précédent (`audit_seq`, puis `issued_at`) ;
3. décide comme la couche 9 : arrêts d'urgence, puis actions réservées au
   serveur (`server_only`, `blocked`) et règles qui dépendent de
   l'historique (cumuls, séquences, quotas) → `server_required` ; puis
   `decide` et `govern` (section 7).

Une décision locale n'a ni jeton signé ni maillon d'audit. Un système qui
exécute une action sensible exige toujours le jeton de la section 7.3.

Depuis le 2026-12-06, le paquet porte aussi `principal_attrs` et
`principal_ancestors` (l'entité `agent:<nom>`, section 6.6), absents quand
ils sont vides. Le décideur local reçoit la ressource de l'appelant
(identifiant, attributs, ancêtres) et évalue `when` et `resource_type`
comme le serveur.

**Pourquoi l'historique reste au serveur.** Cumuls, séquences et quotas
dépendent de toutes les décisions de l'agent, y compris celles prises
ailleurs pendant la vie du paquet. Un décideur local qui les compterait
lui-même laisserait deux copies dépenser le même quota, ou ne verrait pas
une action sensible faite par une autre copie. Ces règles donnent donc
toujours `server_required`.

### 8.4 Analyse symbolique d'une politique (ajouté le 2026-12-06)

`amthe_analyze` (SDK Python, `pip install 'amthego[analyze]'`, Z3)
traduit les règles d'un (agent, action) en formules sur une demande
symbolique : montant, date, faits, rôles, groupes, historique, ressource et
agent avec leurs attributs et ancêtres. Il répond, **pour toutes les
demandes** et pas seulement pour des échantillons :
- `analyze` : `never`, `always` ou `sometimes`, avec un exemple permis et un
  exemple refusé ;
- `diff(ancienne, nouvelle)` : `equivalent`, ou un exemple de demande que
  la nouvelle politique permet en plus (`widened`) ou refuse en plus
  (`narrowed`) ;
- `dead_rules` : les règles qui ne s'appliquent jamais (`never_applies`) ou
  qu'on peut retirer sans changer aucune décision (`redundant`).

En ligne de commande : `amthe policy analyze nouvelle.json --agent bot
[--against ancienne.json] [--fail-on-widen]` (code 3 si la politique permet
plus).

Hors analyse (exception `Unsupported`, ou sans effet) : arrêts d'urgence,
actions gouvernées, accords humains et mandats. Montants à 6 décimales au
plus. L'historique est libre : un exemple peut supposer un historique
qu'aucun agent n'aurait produit, mais `never` et `equivalent` restent sûrs.
Chaque exemple est rejoué dans `decide` du serveur par les tests.

### 8.5 Modèle formel de la décision (ajouté le 2026-12-06)

`formal/AmtheDecide.lean` modélise `decide` (les deux modes d'autorité) et
`govern`, sur des règles réduites à leur modalité, leur auteur, leur
priorité et l'état à trois valeurs de leurs conditions. Le noyau de Lean 4
vérifie, en CI (`.github/workflows/formal.yml`) :
- sans auteurs, une interdiction applicable l'emporte toujours ;
- sans règle applicable, la politique par défaut décide (deux modes) ;
- avec auteurs, seules les règles d'un auteur comptent ; une règle qui ne
  s'applique pas ne change rien (deux modes) ;
- sans auteurs, ajouter une interdiction ne permet jamais plus ;
- `govern` ne permet jamais ce que `decide` refuse ;
- les opérateurs de Kleene sont monotones, et la prudence tient sans
  auteurs : ce qui est permis quand une condition est inconnue reste permis
  une fois qu'elle est connue.

Z3 vérifie les mêmes énoncés, plus la prudence et la monotonie en mode
auteurs, sur **toutes** les politiques jusqu'à 8 règles
(`formal/test_formal.py`). Le moteur Rust du serveur
(`amthe_parser --decide-context`), l'exécutable Lean et le modèle Python
rendent les mêmes décisions sur des milliers de cas tirés au hasard.

**Limite :** le modèle part de l'état des conditions. Que le serveur évalue
chaque condition (montants, dates, `when`) comme le modèle le suppose est
vérifié par des tests différentiels (Rust, Python, TypeScript), pas prouvé.

Refus (`control_denied`) : `signature_required`, `invalid_agent`,
`not_authorized`.

## 9. Audit

- Chaque message traité et chaque décision d'autorisation DOIT produire un
  bloc `AUDIT [hash=sha256:<64 hex>, parent_hash=<hash précédent ou root>,
  seq=<n>]`.
- `seq` croît de 1 à chaque maillon ; `parent_hash` est le `hash` du
  maillon précédent.
- Un message refusé avant traitement (`status=error`) N'EST PAS audité.

Le serveur signe chaque maillon avec sa clé. Il DOIT refuser de démarrer
dans ces cas :
- un maillon a été modifié ;
- un maillon a été supprimé ;
- une signature est absente ;
- la chaîne est plus courte que son marqueur signé ;
- elle est plus ancienne que le témoin externe, quand il est configuré.

**Hash d'audit version 2 (2026-12-02).** Le hash d'un nouveau maillon est
le sha256 de la forme canonique précédée de `CANON|v2`, avec l'échappement
de la section 4. Le maillon est signé avec le message `amthe-audit-v2`. Un
maillon signé `amthe-audit-v1` garde le hash version 1. La version d'un
maillon est donc celle de sa signature, qu'on ne peut pas changer sans la
clé du serveur. En version 1, deux messages différents pouvaient avoir le
même hash.

**Routes REST de lecture (2026-12-02).** Le tableau de bord, le graphe,
l'audit et la calibration exigent `Authorization: Bearer <jeton>`. Depuis le 2026-12-03, le jeton
n'est plus accepté dans la requête (`?token=`) : dans un navigateur, on
ouvre `/v1/dashboard#token=<jeton>`. Le fragment ne part jamais vers le
serveur ; la page l'efface et l'échange contre un cookie HttpOnly, dérivé
du jeton, qui n'ouvre que le tableau de bord. Le jeton vient de `AMTHE_REST_TOKEN`, sinon du fichier
`amthe_adn.db.rest_token`, créé en mode 0600. `/v1/message` reste ouvert,
puisque chaque message y est signé.

Le détail est dans `AGENTS.md`, sections « The same server key also signs
every link » et « Rollback ».

### 9.1 Réplique de secours (ajouté le 2026-12-05)

`GET /v1/replica/snapshot` (port REST, jeton REST) renvoie une copie
cohérente de la base (`VACUUM INTO`) ; les en-têtes `X-Amthe-Audit-Marker`
et `X-Amthe-Key-Rotations` portent, en base64, le marqueur signé de la
chaîne et les passages de relais de clé, lus sous le même verrou.

Une réplique vérifie la copie avec la seule clé publique du serveur, reçue
hors bande : liens, contenus, signature de chaque maillon, marqueur. Elle
exige que chaque copie contienne, à l'identique, le dernier maillon de la
copie précédente ; sinon la copie est refusée (retour en arrière ou
historique divergent). Implémentation : `amthe_parser --verify-replica`.

## 10. Erreurs

Toutes ces réponses portent `META [status=error]`, et aucune n'est auditée :

| `purpose` | Cause |
|---|---|
| `validation_error` | champ obligatoire absent ; `errors=` liste les codes `E3xx` |
| `parse_error` | message illisible. `details=` donne la catégorie : `missing_hashbang`, `malformed_header`, `missing_end_marker`, `malformed_block`, `invalid_format`, `unrecognized_line` (une ligne hors bloc qui n'est ni un bloc `NOM [...]`, ni `(RULE) ...`, ni `DECISION: ...` : de la prose, par exemple) ou `invalid_sigma` (`sigma` n'est pas un nombre entre 0 et 1) |
| `security_rejected` | caractères ou structure dangereux |
| `signature_rejected` | section 5.2 |
| `schema_rejected` | relation mal typée, quand un `SCHEMA` existe |
| `policy_rejected` | règle ou entité mal écrite (section 6.7) |
| `tree_rejected` | arbre incomplet ou engagement de source non respecté |
| `connection_timeout` | rien de complet reçu à temps |
| `stale_policy` | `policy_seq` pas plus récent que le dernier accepté (section 6.4) |
| `policy_seq_invalid` / `policy_seq_requires_signature` | section 6.4 |
| `control_denied` | révocation, inscription de clé, arrêt d'urgence ou décision d'accord refusé (sections 5.5, 7.4 et 7.5) |
| `token_status_rejected` | `audit_hash` ou `nonce` illisible (section 7.6) |
| `control_denied` (`request=execution_receipt` / `execution_status`) | reçu ou statut refusé (section 7.11) |

## 11. Ce qui est figé en v1

Ne changeront pas sans une v2 :
- la syntaxe des sections 2 et 3 ;
- les octets canoniques (section 4). Seule exception, pour une faille de
  sécurité : l'échappement des séparateurs (2026-12-02), qui ne change rien
  pour une valeur sans `\ | , =` ni fin de ligne ;
- les champs et l'ordre du message de jeton (`amthe-authz-v1`) ;
- les valeurs de `purpose`, `decision` et des verdicts de jeton ;
- le message du reçu (`amthe-receipt-v1`).

Un serveur PEUT ajouter des blocs et des champs. Un client DOIT ignorer
ceux qu'il ne connaît pas.

## 12. Tester une implémentation

```bash
python3 conformance/run_server_conformance.py --port 5050 --server-key amthe_adn.db.server_key.pub
```

- Lancer le serveur sans `AMTHE_DEV_MODE` et sans `AMTHE_POLICY_AUTHORS`.
- Le testeur vérifie d'abord sa propre implémentation sur les vecteurs,
  puis exécute 23 contrôles :
  - C1 à C5 : identité et règles ;
  - C6 à C9 : décisions, jetons et plafonds ;
  - C10 et C11 : audit ;
  - C12 : politique ;
  - C13 : message incomplet ;
  - C14 : nom d'action invalide ;
  - C15 et C16 : ordre de l'auteur et reçu signé.
  - C17 : révocation de sa propre clé ;
  - C18 : arrêt d'urgence sans auteurs de politique ;
  - C19 à C22 : le vide (section 6.5) ;
  - C23 : demande d'action rejouée, sans jeton.
