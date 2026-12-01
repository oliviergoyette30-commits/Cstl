//! src/signing.rs — signature Ed25519 des messages (Couche 2/sécurité, v1,
//! 2026-09-04).
//!
//! Avant ce module, `sender`/`receiver` dans le wire format CSTL étaient de
//! simples chaînes de texte sans AUCUNE vérification cryptographique —
//! n'importe qui pouvait se prétendre n'importe quel agent sur le TCP en
//! clair. Ça ferme exactement ce que le marché nomme en premier (OWASP Top
//! 10 for Agentic Applications 2026: ASI03 Identity & Privilege Abuse,
//! ASI07 Insecure Inter-Agent Communication), sans réinventer OAuth (trop
//! lourd pour ce format texte déterministe) — une signature Ed25519 par
//! message, vérifiée contre la clé que le message lui-même revendique dans
//! `META.public_key`, suffit à empêcher qu'un tiers forge un message au nom
//! d'une identité déjà connue.
//!
//! Portée v1, décision explicite: **optionnelle globalement, obligatoire
//! seulement pour un expéditeur déjà enregistré dans l'`AgentRegistry` avec
//! une `public_key`**. Sinon les payloads non signés existants (les 148
//! tests, les smoke-tests, alice/bob legacy) casseraient tous pour fermer un
//! risque qui ne concerne, dans les faits, que les identités déjà établies.
//!
//! Champs de wire format:
//! - `META.public_key=<hex, 64 caractères>` — clé publique Ed25519 (32 octets)
//! - `INTENT_PAYLOAD.signature=<hex, 128 caractères>` — signature (64 octets)
//!
//! Ce qui est signé: `super::server::audit::signing_bytes(payload)` — une
//! canonicalisation dupliquée (délibérément, pas un refactor) de
//! `canonical_hash`, qui exclut le champ `signature` lui-même (un message ne
//! peut pas se signer) et `PARENT_HASH`, et inclut `public_key` (lie la
//! signature à la clé revendiquée).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use crate::server::parser::CstlPayload;
use crate::server::audit::signing_bytes;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureCheck {
    /// Ni `META.public_key` ni `INTENT_PAYLOAD.signature` ne sont présents.
    NotPresent,
    Valid,
    Invalid(String),
}

fn decode_hex_fixed<const N: usize>(hex_str: &str) -> Result<[u8; N], &'static str> {
    let bytes = hex::decode(hex_str).map_err(|_| "invalid_hex")?;
    bytes.try_into().map_err(|_| "bad_length")
}

/// Coeur partage de la verification: un message brut, une cle publique hex,
/// une signature hex -- sans savoir d'ou l'appelant a tire la cle (le
/// message lui-meme via META.public_key pour `check_signature`, ou le
/// registre pour `check_rotation_signature` ci-dessous). Extrait le
/// 2026-09-04 (Couche 7, item #1 de la liste des choses a faire) pour que
/// les deux appelants partagent EXACTEMENT la meme logique de decodage/
/// verification plutot que de la dupliquer avec un risque de divergence.
/// `pub(crate)` depuis 2026-09-22: `arbitrage::verify_ruling_signatures`
/// signe un message qui n'est PAS un `CstlPayload` (juste
/// `ruling_id||decision||justification`), donc `check_signature` ne
/// s'applique pas directement -- mais le decodage hex + la verification
/// Ed25519 elle-meme sont identiques, pas de raison d'en ecrire une
/// troisieme implementation (la premiere etait `quorum.rs`, deja
/// independante de celle-ci et jamais appelee en production).
pub(crate) fn verify_raw(message: &[u8], public_key_hex: &str, signature_hex: &str) -> SignatureCheck {
    let public_key_bytes: [u8; 32] = match decode_hex_fixed(public_key_hex) {
        Ok(b) => b,
        Err("invalid_hex") => return SignatureCheck::Invalid("invalid_hex".to_string()),
        Err(_) => return SignatureCheck::Invalid("bad_public_key_length".to_string()),
    };
    let signature_bytes: [u8; 64] = match decode_hex_fixed(signature_hex) {
        Ok(b) => b,
        Err("invalid_hex") => return SignatureCheck::Invalid("invalid_hex".to_string()),
        Err(_) => return SignatureCheck::Invalid("bad_signature_length".to_string()),
    };

    let verifying_key = match VerifyingKey::from_bytes(&public_key_bytes) {
        Ok(k) => k,
        Err(_) => return SignatureCheck::Invalid("bad_public_key_length".to_string()),
    };
    let signature = Signature::from_bytes(&signature_bytes);

    match verifying_key.verify(message, &signature) {
        Ok(()) => SignatureCheck::Valid,
        Err(_) => SignatureCheck::Invalid("verification_failed".to_string()),
    }
}

/// Vérifie la signature d'un payload. Ne regarde JAMAIS le registre
/// d'agents — la correction cryptographique ne dépend que du message
/// lui-même ; c'est à l'appelant (handler.rs) de décider, séparément, si
/// une signature était OBLIGATOIRE pour cet expéditeur.
pub fn check_signature(payload: &CstlPayload) -> SignatureCheck {
    let public_key_hex = payload.meta.get("public_key");
    let signature_hex = payload.intent.get("signature");

    let (public_key_hex, signature_hex) = match (public_key_hex, signature_hex) {
        (Some(pk), Some(sig)) => (pk, sig),
        (None, None) => return SignatureCheck::NotPresent,
        _ => {
            // Un seul des deux champs présent: ni "absent" (on ne peut pas
            // vérifier sans les deux) ni silencieusement ignoré -- signalé
            // comme invalide plutôt que traité comme NotPresent, pour ne
            // pas laisser passer un message qui ESSAIE de se signer mais
            // oublie un champ.
            return SignatureCheck::Invalid("incomplete_signature_fields".to_string());
        }
    };

    verify_raw(&signing_bytes(payload), public_key_hex, signature_hex)
}

/// Preuve de rotation de clé (Couche 7, 2026-09-04, item #1 de la liste des
/// choses à faire). Trouvaille: `purpose=agent_register` acceptait un
/// ré-enregistrement avec une NOUVELLE clé publique sur simple auto-
/// signature -- celle-ci prouve seulement "je possède cette nouvelle clé",
/// jamais "je suis le même agent que celui déjà enregistré sous ce nom".
/// N'importe qui connaissant juste le NOM d'un agent déjà enregistré
/// pouvait donc lui voler son identité en soumettant un nouvel
/// `agent_register` avec sa propre paire de clés.
///
/// Corrigé: quand la clé publique embarquée diffère de celle déjà
/// enregistrée pour ce nom, le message doit AUSSI porter
/// `INTENT_PAYLOAD.rotation_signature=<hex 128 car.>` — une signature du
/// MÊME message (`signing_bytes`, qui exclut `signature` ET
/// `rotation_signature`) mais faite avec l'ANCIENNE clé privée. Ça prouve
/// la possession simultanée de l'ancienne ET de la nouvelle clé -- une
/// vraie rotation, pas juste une revendication. `old_public_key_hex` vient
/// TOUJOURS du registre (jamais du message lui-même, qui pourrait mentir).
pub fn check_rotation_signature(payload: &CstlPayload, old_public_key_hex: &str) -> SignatureCheck {
    let rotation_signature_hex = match payload.intent.get("rotation_signature") {
        Some(sig) => sig,
        None => return SignatureCheck::NotPresent,
    };
    verify_raw(&signing_bytes(payload), old_public_key_hex, rotation_signature_hex)
}

// ── Signature post-quantique ML-DSA-65 (FIPS 204), 2026-12-01 ──────────────
//
// Ed25519 tombe devant un ordinateur quantique assez grand (algorithme de
// Shor). Un agent peut donc AJOUTER une signature ML-DSA-65 a chaque message :
//
// - `META.pq_public_key=<hex, 3904 car.>` : cle publique ML-DSA-65 (1952 o.) ;
// - `INTENT_PAYLOAD.pq_signature=<hex, 6618 car.>` : signature (3309 o.).
//
// Les deux signatures portent sur les MEMES `signing_bytes` : la cle ML-DSA
// est dans META, donc couverte par la signature Ed25519, et `pq_signature`
// est exclue comme `signature`. Signature hybride : un faussaire doit casser
// LES DEUX schemas. Contexte FIPS 204 fixe (`PQ_CONTEXT`), pour qu'une
// signature CSTL ne soit valable dans aucun autre protocole.
//
// Ce module ne verifie que la coherence du message avec la cle qu'il
// revendique. Le lien cle Ed25519 -> cle ML-DSA (une fois lie, plus de retour
// a Ed25519 seul) est tenu par le handler et `AdnStore::pq_key_for`.

/// Contexte FIPS 204 de toutes les signatures ML-DSA des messages CSTL.
pub const PQ_CONTEXT: &[u8] = b"CSTL-v5 ML-DSA-65";
/// Longueurs ML-DSA-65 en hexadecimal.
pub const PQ_PUBLIC_KEY_HEX_LEN: usize = 1952 * 2;
pub const PQ_SIGNATURE_HEX_LEN: usize = 3309 * 2;

/// Cle publique ML-DSA-65 bien formee (hex, bonne longueur) ?
pub fn valid_pq_public_key(hex_str: &str) -> bool {
    hex_str.len() == PQ_PUBLIC_KEY_HEX_LEN && hex_str.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verification ML-DSA-65 d'un message brut, contexte `PQ_CONTEXT`.
pub(crate) fn verify_pq_raw(message: &[u8], public_key_hex: &str, signature_hex: &str) -> SignatureCheck {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as PqSignature, VerifyingKey as PqVerifyingKey};
    let pk = match hex::decode(public_key_hex) {
        Ok(b) => b,
        Err(_) => return SignatureCheck::Invalid("pq_invalid_hex".to_string()),
    };
    let sig = match hex::decode(signature_hex) {
        Ok(b) => b,
        Err(_) => return SignatureCheck::Invalid("pq_invalid_hex".to_string()),
    };
    let encoded = match EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_slice()) {
        Ok(e) => e,
        Err(_) => return SignatureCheck::Invalid("pq_bad_public_key_length".to_string()),
    };
    let signature = match PqSignature::<MlDsa65>::try_from(sig.as_slice()) {
        Ok(s) => s,
        Err(_) => return SignatureCheck::Invalid("pq_bad_signature".to_string()),
    };
    let key = PqVerifyingKey::<MlDsa65>::decode(&encoded);
    if key.verify_with_context(message, PQ_CONTEXT, &signature) {
        SignatureCheck::Valid
    } else {
        SignatureCheck::Invalid("pq_verification_failed".to_string())
    }
}

/// Signature ML-DSA d'un payload contre la cle qu'il revendique
/// (`META.pq_public_key`). `NotPresent` si les deux champs manquent ; un seul
/// des deux est `Invalid`, comme pour Ed25519.
pub fn check_pq_signature(payload: &CstlPayload) -> SignatureCheck {
    match (payload.meta.get("pq_public_key"), payload.intent.get("pq_signature")) {
        (None, None) => SignatureCheck::NotPresent,
        (Some(pk), Some(sig)) => verify_pq_raw(&signing_bytes(payload), pk, sig),
        _ => SignatureCheck::Invalid("incomplete_pq_signature_fields".to_string()),
    }
}

/// Preuve de rotation post-quantique : quand l'ancienne cle Ed25519 d'un nom
/// etait liee a une cle ML-DSA, la rotation doit AUSSI etre signee par cette
/// ancienne cle ML-DSA (`INTENT_PAYLOAD.pq_rotation_signature`). Sinon, un
/// attaquant capable de forger l'ancienne signature Ed25519 (le cas que
/// ML-DSA doit couvrir) prendrait le nom avec ses propres cles.
pub fn check_pq_rotation_signature(payload: &CstlPayload, old_pq_public_key_hex: &str) -> SignatureCheck {
    match payload.intent.get("pq_rotation_signature") {
        None => SignatureCheck::NotPresent,
        Some(sig) => verify_pq_raw(&signing_bytes(payload), old_pq_public_key_hex, sig),
    }
}

/// `CSTL_REQUIRE_PQ=1` : tout agent doit s'enregistrer avec une cle ML-DSA,
/// et tout message signe doit porter la signature ML-DSA. Lu une fois.
pub fn require_pq_from_env() -> bool {
    static FLAG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FLAG.get_or_init(|| {
        std::env::var("CSTL_REQUIRE_PQ").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false)
    })
}

/// Nouvelle cle de signature Ed25519, tiree de l'aleatoire du systeme
/// (2026-11-29). ed25519-dalek 3 attend une autre version de `rand_core`
/// que `rand` 0.8 : on tire donc les 32 octets secrets nous-memes avec
/// `OsRng`, puis `SigningKey::from_bytes` (meme distribution que
/// `SigningKey::generate`, qui fait exactement cela).
pub fn generate_signing_key() -> ed25519_dalek::SigningKey {
    let mut secret = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
    let key = ed25519_dalek::SigningKey::from_bytes(&secret);
    secret.iter_mut().for_each(|b| *b = 0);
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::HashMap;

    fn mk_payload(extra_meta: &[(&str, &str)], extra_intent: &[(&str, &str)]) -> CstlPayload {
        let mut meta = HashMap::new();
        meta.insert("encoder".to_string(), "Agent".to_string());
        meta.insert("produced_by".to_string(), "Test".to_string());
        for (k, v) in extra_meta {
            meta.insert(k.to_string(), v.to_string());
        }
        let mut intent = HashMap::new();
        intent.insert("purpose".to_string(), "test".to_string());
        intent.insert("sender".to_string(), "signer_agent".to_string());
        intent.insert("receiver".to_string(), "server".to_string());
        for (k, v) in extra_intent {
            intent.insert(k.to_string(), v.to_string());
        }
        CstlPayload {
            version: "v5.0.0".to_string(),
            mode: "A".to_string(),
            meta,
            intent,
            relations: vec![],
            defines: vec![],
            parse_warnings: vec![],
            guardrail_reports: vec![],
            scope_lock: None,
            error_signal_request: None,
            uncertainty: vec![],
            raw: String::new(),
        }
    }

    fn signed_payload(signing_key: &SigningKey, pubkey_hex: &str) -> CstlPayload {
        // On construit d'abord le payload SANS signature pour calculer
        // signing_bytes, puis on l'ajoute -- signing_bytes exclut le champ
        // signature de toute facon, mais ca refletela sequence reelle
        // (le client ne connait pas la signature avant de l'avoir calculee).
        let unsigned = mk_payload(&[("public_key", pubkey_hex)], &[]);
        let signature = signing_key.sign(&signing_bytes(&unsigned));
        mk_payload(&[("public_key", pubkey_hex)], &[("signature", &hex::encode(signature.to_bytes()))])
    }

    #[test]
    fn test_no_signature_fields_is_not_present() {
        let payload = mk_payload(&[], &[]);
        assert_eq!(check_signature(&payload), SignatureCheck::NotPresent);
    }

    #[test]
    fn test_only_public_key_no_signature_is_invalid() {
        let payload = mk_payload(&[("public_key", &"aa".repeat(32))], &[]);
        assert_eq!(check_signature(&payload), SignatureCheck::Invalid("incomplete_signature_fields".to_string()));
    }

    #[test]
    fn test_only_signature_no_public_key_is_invalid() {
        let payload = mk_payload(&[], &[("signature", &"aa".repeat(64))]);
        assert_eq!(check_signature(&payload), SignatureCheck::Invalid("incomplete_signature_fields".to_string()));
    }

    #[test]
    fn test_valid_signature_verifies() {
        let signing_key = crate::signing::generate_signing_key();
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let payload = signed_payload(&signing_key, &pubkey_hex);
        assert_eq!(check_signature(&payload), SignatureCheck::Valid);
    }

    #[test]
    fn test_tampered_payload_fails_verification() {
        let signing_key = crate::signing::generate_signing_key();
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let mut payload = signed_payload(&signing_key, &pubkey_hex);
        payload.intent.insert("purpose".to_string(), "tampered".to_string());
        assert_eq!(check_signature(&payload), SignatureCheck::Invalid("verification_failed".to_string()));
    }

    #[test]
    fn test_signature_from_wrong_key_fails() {
        let real_key = crate::signing::generate_signing_key();
        let other_key = crate::signing::generate_signing_key();
        let claimed_pubkey_hex = hex::encode(real_key.verifying_key().to_bytes());
        // Signe avec other_key mais revendique la cle publique de real_key.
        let unsigned = mk_payload(&[("public_key", &claimed_pubkey_hex)], &[]);
        let bad_signature = other_key.sign(&signing_bytes(&unsigned));
        let payload = mk_payload(
            &[("public_key", &claimed_pubkey_hex)],
            &[("signature", &hex::encode(bad_signature.to_bytes()))],
        );
        assert_eq!(check_signature(&payload), SignatureCheck::Invalid("verification_failed".to_string()));
    }

    #[test]
    fn test_invalid_hex_public_key() {
        let payload = mk_payload(&[("public_key", "not_hex_zzz")], &[("signature", &"aa".repeat(64))]);
        assert_eq!(check_signature(&payload), SignatureCheck::Invalid("invalid_hex".to_string()));
    }

    #[test]
    fn test_wrong_length_public_key() {
        let payload = mk_payload(&[("public_key", "aabb")], &[("signature", &"aa".repeat(64))]);
        assert_eq!(check_signature(&payload), SignatureCheck::Invalid("bad_public_key_length".to_string()));
    }

    #[test]
    fn test_wrong_length_signature() {
        let payload = mk_payload(&[("public_key", &"aa".repeat(32))], &[("signature", "aabb")]);
        assert_eq!(check_signature(&payload), SignatureCheck::Invalid("bad_signature_length".to_string()));
    }

    // ── ML-DSA-65 (2026-12-01) ──

    /// Cle ML-DSA-65 de test, derivee d'une graine fixe (FIPS 204 KeyGen_internal).
    struct PqKey {
        sk: ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>,
        pk_hex: String,
    }

    fn pq_key(seed_byte: u8) -> PqKey {
        use ml_dsa::Keypair;
        let seed = [seed_byte; 32].into();
        let kp = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
        PqKey { sk: ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(&seed), pk_hex: hex::encode(kp.verifying_key().encode()) }
    }

    fn pq_pub_hex(k: &PqKey) -> String {
        k.pk_hex.clone()
    }

    fn pq_sign(k: &PqKey, msg: &[u8]) -> String {
        hex::encode(k.sk.sign_deterministic(msg, PQ_CONTEXT).unwrap().encode())
    }

    /// Message signe par les deux cles : Ed25519 et ML-DSA-65.
    fn hybrid_payload(ed: &SigningKey, pq: &PqKey) -> CstlPayload {
        let ed_hex = hex::encode(ed.verifying_key().to_bytes());
        let pq_hex = pq_pub_hex(pq);
        let unsigned = mk_payload(&[("public_key", &ed_hex), ("pq_public_key", &pq_hex)], &[]);
        let msg = signing_bytes(&unsigned);
        mk_payload(
            &[("public_key", &ed_hex), ("pq_public_key", &pq_hex)],
            &[("signature", &hex::encode(ed.sign(&msg).to_bytes())), ("pq_signature", &pq_sign(pq, &msg))],
        )
    }

    #[test]
    fn test_pq_sizes() {
        let k = pq_key(1);
        assert_eq!(pq_pub_hex(&k).len(), PQ_PUBLIC_KEY_HEX_LEN);
        assert_eq!(pq_sign(&k, b"x").len(), PQ_SIGNATURE_HEX_LEN);
        assert!(valid_pq_public_key(&pq_pub_hex(&k)));
        assert!(!valid_pq_public_key("abcd"));
    }

    #[test]
    fn test_hybrid_signature_both_valid() {
        let p = hybrid_payload(&crate::signing::generate_signing_key(), &pq_key(2));
        assert_eq!(check_signature(&p), SignatureCheck::Valid);
        assert_eq!(check_pq_signature(&p), SignatureCheck::Valid);
    }

    #[test]
    fn test_pq_absent_is_not_present() {
        assert_eq!(check_pq_signature(&mk_payload(&[], &[])), SignatureCheck::NotPresent);
    }

    #[test]
    fn test_pq_incomplete_fields() {
        let p = mk_payload(&[("pq_public_key", &pq_pub_hex(&pq_key(3)))], &[]);
        assert_eq!(check_pq_signature(&p), SignatureCheck::Invalid("incomplete_pq_signature_fields".to_string()));
    }

    #[test]
    fn test_pq_tampered_payload_fails_both() {
        let mut p = hybrid_payload(&crate::signing::generate_signing_key(), &pq_key(4));
        p.intent.insert("purpose".to_string(), "tampered".to_string());
        assert_eq!(check_signature(&p), SignatureCheck::Invalid("verification_failed".to_string()));
        assert_eq!(check_pq_signature(&p), SignatureCheck::Invalid("pq_verification_failed".to_string()));
    }

    #[test]
    fn test_pq_signature_from_other_key_fails() {
        let ed = crate::signing::generate_signing_key();
        let mut p = hybrid_payload(&ed, &pq_key(5));
        // Signature ML-DSA d'une autre cle sur le meme message.
        let other = pq_sign(&pq_key(6), &signing_bytes(&p));
        p.intent.insert("pq_signature".to_string(), other);
        assert_eq!(check_pq_signature(&p), SignatureCheck::Invalid("pq_verification_failed".to_string()));
        // L'Ed25519 reste valide : pq_signature est hors signing_bytes.
        assert_eq!(check_signature(&p), SignatureCheck::Valid);
    }

    #[test]
    fn test_swapping_pq_key_breaks_ed25519() {
        // La cle ML-DSA est couverte par la signature Ed25519 : la remplacer
        // (meme par une cle avec sa propre signature ML-DSA valide) casse Ed25519.
        let ed = crate::signing::generate_signing_key();
        let mut p = hybrid_payload(&ed, &pq_key(7));
        let thief = pq_key(8);
        p.meta.insert("pq_public_key".to_string(), pq_pub_hex(&thief));
        let sig = pq_sign(&thief, &signing_bytes(&p));
        p.intent.insert("pq_signature".to_string(), sig);
        assert_eq!(check_pq_signature(&p), SignatureCheck::Valid);
        assert_eq!(check_signature(&p), SignatureCheck::Invalid("verification_failed".to_string()));
    }

    #[test]
    fn test_pq_wrong_context_fails() {
        let ed = crate::signing::generate_signing_key();
        let k = pq_key(9);
        let mut p = hybrid_payload(&ed, &k);
        let msg = signing_bytes(&p);
        let sig = hex::encode(k.sk.sign_deterministic(&msg, b"other-protocol").unwrap().encode());
        p.intent.insert("pq_signature".to_string(), sig);
        assert_eq!(check_pq_signature(&p), SignatureCheck::Invalid("pq_verification_failed".to_string()));
    }

    #[test]
    fn test_pq_bad_lengths() {
        let p = mk_payload(&[("pq_public_key", "aabb")], &[("pq_signature", &"aa".repeat(3309))]);
        assert_eq!(check_pq_signature(&p), SignatureCheck::Invalid("pq_bad_public_key_length".to_string()));
        let p = mk_payload(&[("pq_public_key", &pq_pub_hex(&pq_key(1)))], &[("pq_signature", "aabb")]);
        assert_eq!(check_pq_signature(&p), SignatureCheck::Invalid("pq_bad_signature".to_string()));
        let p = mk_payload(&[("pq_public_key", "zz")], &[("pq_signature", "aabb")]);
        assert_eq!(check_pq_signature(&p), SignatureCheck::Invalid("pq_invalid_hex".to_string()));
    }

    #[test]
    fn test_pq_rotation_signature() {
        let old = pq_key(10);
        let p = hybrid_payload(&crate::signing::generate_signing_key(), &pq_key(11));
        assert_eq!(check_pq_rotation_signature(&p, &pq_pub_hex(&old)), SignatureCheck::NotPresent);
        let mut q = p.clone();
        q.intent.insert("pq_rotation_signature".to_string(), pq_sign(&old, &signing_bytes(&p)));
        assert_eq!(check_pq_rotation_signature(&q, &pq_pub_hex(&old)), SignatureCheck::Valid);
        // Toujours valides : pq_rotation_signature est hors signing_bytes.
        assert_eq!(check_signature(&q), SignatureCheck::Valid);
        assert_eq!(check_pq_signature(&q), SignatureCheck::Valid);
        // Signee par une autre cle que l'ancienne : refusee.
        q.intent.insert("pq_rotation_signature".to_string(), pq_sign(&pq_key(12), &signing_bytes(&p)));
        assert_eq!(check_pq_rotation_signature(&q, &pq_pub_hex(&old)), SignatureCheck::Invalid("pq_verification_failed".to_string()));
    }

    // ── check_rotation_signature (Couche 7, item #1) ──

    #[test]
    fn test_rotation_signature_absent_is_not_present() {
        let payload = mk_payload(&[("public_key", &"bb".repeat(32))], &[("signature", &"aa".repeat(64))]);
        let old_key = "cc".repeat(32);
        assert_eq!(check_rotation_signature(&payload, &old_key), SignatureCheck::NotPresent);
    }

    #[test]
    fn test_rotation_signature_valid_with_old_key() {
        let old_key = crate::signing::generate_signing_key();
        let new_key = crate::signing::generate_signing_key();
        let old_pubkey_hex = hex::encode(old_key.verifying_key().to_bytes());
        let new_pubkey_hex = hex::encode(new_key.verifying_key().to_bytes());

        // Le message final porte les DEUX signatures: l'auto-signature avec
        // la nouvelle cle (deja teste ailleurs) ET rotation_signature avec
        // l'ancienne -- signing_bytes exclut les deux champs, donc les deux
        // signatures portent sur EXACTEMENT le meme message.
        let unsigned = mk_payload(&[("public_key", &new_pubkey_hex)], &[]);
        let message = signing_bytes(&unsigned);
        let self_sig = new_key.sign(&message);
        let rotation_sig = old_key.sign(&message);
        let payload = mk_payload(
            &[("public_key", &new_pubkey_hex)],
            &[
                ("signature", &hex::encode(self_sig.to_bytes())),
                ("rotation_signature", &hex::encode(rotation_sig.to_bytes())),
            ],
        );

        assert_eq!(check_signature(&payload), SignatureCheck::Valid);
        assert_eq!(check_rotation_signature(&payload, &old_pubkey_hex), SignatureCheck::Valid);
    }

    #[test]
    fn test_rotation_signature_from_wrong_old_key_fails() {
        let real_old_key = crate::signing::generate_signing_key();
        let impostor_key = crate::signing::generate_signing_key();
        let new_key = crate::signing::generate_signing_key();
        let new_pubkey_hex = hex::encode(new_key.verifying_key().to_bytes());
        let real_old_pubkey_hex = hex::encode(real_old_key.verifying_key().to_bytes());

        let unsigned = mk_payload(&[("public_key", &new_pubkey_hex)], &[]);
        let message = signing_bytes(&unsigned);
        // Un attaquant qui ne possede PAS la vraie ancienne cle prive tente
        // de signer avec une cle quelconque -- ne doit jamais verifier
        // contre la VRAIE ancienne cle du registre.
        let fake_rotation_sig = impostor_key.sign(&message);
        let payload = mk_payload(
            &[("public_key", &new_pubkey_hex)],
            &[("rotation_signature", &hex::encode(fake_rotation_sig.to_bytes()))],
        );

        assert_eq!(
            check_rotation_signature(&payload, &real_old_pubkey_hex),
            SignatureCheck::Invalid("verification_failed".to_string())
        );
    }

    #[test]
    fn test_rotation_signature_tampered_payload_fails() {
        let old_key = crate::signing::generate_signing_key();
        let new_key = crate::signing::generate_signing_key();
        let old_pubkey_hex = hex::encode(old_key.verifying_key().to_bytes());
        let new_pubkey_hex = hex::encode(new_key.verifying_key().to_bytes());

        let unsigned = mk_payload(&[("public_key", &new_pubkey_hex)], &[]);
        let rotation_sig = old_key.sign(&signing_bytes(&unsigned));
        let mut payload = mk_payload(
            &[("public_key", &new_pubkey_hex)],
            &[("rotation_signature", &hex::encode(rotation_sig.to_bytes()))],
        );
        payload.intent.insert("name".to_string(), "tampered_after_signing".to_string());

        assert_eq!(
            check_rotation_signature(&payload, &old_pubkey_hex),
            SignatureCheck::Invalid("verification_failed".to_string())
        );
    }

}
