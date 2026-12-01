# CSTL — signature hybride Ed25519 + ML-DSA-65

Extension du 2026-12-01 à `CSTL_CONTROLE_SPEC_v1.md` (spécification gelée,
inchangée). Un message qui ne porte aucun des champs ci-dessous est traité
exactement comme avant.

## Pourquoi

Ed25519 est une signature à courbe elliptique. Un ordinateur quantique assez
grand la casserait avec l'algorithme de Shor, et pourrait alors forger
n'importe quel message d'agent. ML-DSA (FIPS 204, autrefois Dilithium) repose
sur les réseaux euclidiens, contre lesquels aucune attaque quantique pratique
n'est connue.

Le 30 novembre 2026, Anthropic a publié une attaque quantique améliorée contre
les réseaux structurés (ML-KEM, ML-DSA). Elle reste plus lente que les attaques
connues aux tailles de clé réelles. C'est pourquoi la signature est **hybride** : un
faussaire doit casser **les deux** schémas. ML-DSA-65 (catégorie NIST 3) a
été choisi plutôt que 44, puisque le groupe d'experts (CIRG) recommande le
niveau le plus élevé que l'application supporte. La catégorie 5 (ML-DSA-87)
coûterait 40 % de taille en plus.

## Champs

| Champ | Contenu |
|---|---|
| `META.pq_public_key` | clé publique ML-DSA-65, hex, 3904 caractères (1952 octets) |
| `INTENT_PAYLOAD.pq_signature` | signature ML-DSA-65, hex, 6618 caractères (3309 octets) |
| `INTENT_PAYLOAD.pq_rotation_signature` | rotation : signature par l'**ancienne** clé ML-DSA |

## Ce qui est signé

- Les mêmes octets canoniques que la signature Ed25519 (spec v1, section 3),
  avec deux exclusions de plus dans INTENT : `pq_signature` et
  `pq_rotation_signature`.
- `META.pq_public_key` reste dans le message. La signature Ed25519 couvre
  donc la clé ML-DSA : on ne peut pas la remplacer sans casser Ed25519.
- ML-DSA.Sign de FIPS 204 (pas HashML-DSA), avec le **contexte**
  `CSTL-v5 ML-DSA-65` (17 octets ASCII). Une signature CSTL ne vaut donc dans
  aucun autre protocole.
- La variante aléatoire ("hedged") et la variante déterministe sont toutes
  deux acceptées : la vérification est la même.
- La clé privée est la graine de 32 octets de FIPS 204 (`KeyGen_internal`).
  La même graine donne la même clé en Python (OpenSSL) et en Rust
  (RustCrypto `ml-dsa`).

Vecteurs : `conformance/pq_vectors.json` (`make_pq_vectors.py`), vérifiés par
`sdk/python/test_pq_signing.py` et `tests/pq_vectors_test.rs`.

## Règles du serveur

**Lien.** Un `agent_register` valide qui porte `pq_public_key` et
`pq_signature` **lie** cette clé ML-DSA à la clé Ed25519 de l'agent (table
`pq_keys`). Le lien est écrit avant l'accusé de réception. Il n'est jamais
remplacé ni retiré.

**Messages.** Pour un expéditeur dont la clé Ed25519 enregistrée est liée :

| Situation | Refus (`signature_rejected`, `reason=`) |
|---|---|
| pas de `pq_signature` | `pq_signature_required` |
| une autre `pq_public_key` que celle liée | `pq_public_key_mismatch` |
| signature ML-DSA invalide (pour tout expéditeur) | `pq_signature_invalid` |
| base illisible | `pq_store_unreadable` |

**Enregistrement** (`agent_register_rejected`, `reason=`) :

| Situation | Refus |
|---|---|
| signature ML-DSA invalide | `pq_signature_invalid` |
| clé Ed25519 déjà liée, et message sans ML-DSA ou avec une autre clé | `pq_downgrade_refused` |
| rotation depuis une clé liée, sans nouvelle clé ML-DSA | `pq_downgrade_refused` |
| rotation depuis une clé liée, sans `pq_rotation_signature` | `pq_rotation_proof_required` |
| `pq_rotation_signature` qui n'est pas de l'ancienne clé ML-DSA | `pq_rotation_proof_invalid` |

Une rotation depuis une clé liée exige donc **quatre** signatures sur le même
message : nouvelle Ed25519, nouvelle ML-DSA, ancienne Ed25519
(`rotation_signature`) et ancienne ML-DSA (`pq_rotation_signature`).
Sans la quatrième, un attaquant qui forge l'ancienne signature Ed25519
prendrait le nom.

Deux exceptions n'ont pas de preuve ML-DSA à fournir :
- une rotation fédérée, puisque le serveur pair fait autorité ;
- une clé ré-inscrite après révocation (`key_enroll`), puisqu'un auteur de
  politique fait autorité.

**`CSTL_REQUIRE_PQ=1`** : tout `agent_register` doit porter une clé ML-DSA
(`pq_signature_required`). Tout message d'un agent enregistré dont la clé n'est
pas liée est refusé (`pq_key_not_registered`).

## SDK Python

```python
bot = CstlAgent("agent_support", "none", pq=True)   # ou CSTL_PQ=1
bot.register()                                       # lie la cle ML-DSA
bot.authorize("refund_order", 80)                    # chaque message : Ed25519 + ML-DSA
```

- La graine est dans `~/.cstl/agent_<nom>.mldsa65` (32 octets, mode 0600).
  Avec `pq=None` (le défaut), elle est utilisée dès qu'elle existe.
- **Ne perdez pas ce fichier.** Une fois lié, le serveur refuse tout message
  de l'agent sans lui. Le seul retour possible : un auteur de politique
  révoque la clé et en inscrit une nouvelle (`revoke_key`, `enroll_key`).
- Il faut une version de `cryptography` avec ML-DSA (OpenSSL 3.5 ou plus ;
  testée : 50). `cstl_signing.pq_available()` le dit.

## Limites

- **Le serveur signe encore en Ed25519 seul** : jetons d'autorisation, reçus,
  chaîne d'audit, réponses `token_status`, attestations de fédération. Un
  faussaire quantique pourrait forger un jeton. C'est la prochaine étape :
  signer ces objets en hybride, et que `CstlGuard` exige les deux signatures.
- Le SDK TypeScript exclut déjà les nouveaux champs des octets signés, mais
  ne signe pas en ML-DSA : Node 22 n'a pas ML-DSA.
- Taille : environ 10,5 ko de plus par message (clé et signature en hex).
- L'implémentation Rust `ml-dsa` n'a pas d'audit indépendant (RustCrypto le
  dit). Côté Python, c'est celle d'OpenSSL.
- Les liens créés avant une révocation restent en base : ils ne servent
  qu'à la clé Ed25519 révoquée, qui ne signe plus rien.

Tests : `src/signing.rs` (unitaires), `tests/pq_vectors_test.rs`,
`sdk/python/test_pq_signing.py`, `sdk/python/test_pq_live.py` (vrai serveur :
un voleur qui n'a que la clé Ed25519 est refusé partout).
