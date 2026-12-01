//! tests/pq_vectors_test.rs -- le serveur Rust (RustCrypto ml-dsa) verifie les
//! signatures ML-DSA-65 produites par Python (OpenSSL), 2026-12-01.
//!
//! Vecteurs : conformance/pq_vectors.json (make_pq_vectors.py).
//! 1. La meme graine donne la meme cle publique des deux cotes (FIPS 204
//!    KeyGen_internal) : sinon un agent n'aurait pas la meme identite.
//! 2. Le message hybride passe par l'entree JSON puis le vrai lecteur : memes
//!    octets canoniques, Ed25519 et ML-DSA acceptes.
//! 3. Chaque message altere recoit exactement le verdict attendu.

use cstl_parser::server::audit::signing_bytes;
use cstl_parser::server::json_gateway::json_to_wire;
use cstl_parser::server::parser::parse_payload;
use cstl_parser::signing::{check_pq_signature, check_signature, SignatureCheck, PQ_CONTEXT};

fn vectors() -> serde_json::Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/conformance/pq_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("conformance/pq_vectors.json")).unwrap()
}

fn verdict(c: &SignatureCheck) -> &'static str {
    match c {
        SignatureCheck::Valid => "valid",
        SignatureCheck::Invalid(_) => "invalid",
        SignatureCheck::NotPresent => "absent",
    }
}

#[test]
fn same_seed_gives_same_public_key_as_python() {
    use ml_dsa::Keypair;
    let v = vectors();
    let seed: [u8; 32] = hex::decode(v["pq_seed"].as_str().unwrap()).unwrap().try_into().unwrap();
    let key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into());
    assert_eq!(hex::encode(key.verifying_key().encode()), v["pq_public_key"].as_str().unwrap());
    assert_eq!(hex::encode(PQ_CONTEXT), v["context_hex"].as_str().unwrap());
}

#[test]
fn python_hybrid_signature_verifies_in_rust() {
    let v = vectors();
    let s = &v["signed"];
    let payload = parse_payload(&json_to_wire(&s["message"]).unwrap()).unwrap();
    assert_eq!(String::from_utf8(signing_bytes(&payload)).unwrap(), s["canonical"].as_str().unwrap());
    assert_eq!(check_signature(&payload), SignatureCheck::Valid);
    assert_eq!(check_pq_signature(&payload), SignatureCheck::Valid);
}

#[test]
fn altered_messages_get_the_expected_verdicts() {
    let v = vectors();
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let payload = parse_payload(&json_to_wire(&case["message"]).unwrap()).unwrap();
        assert_eq!(verdict(&check_signature(&payload)), case["expected"]["ed25519"].as_str().unwrap(), "Ed25519, cas {name}");
        assert_eq!(verdict(&check_pq_signature(&payload)), case["expected"]["ml_dsa"].as_str().unwrap(), "ML-DSA, cas {name}");
    }
}

#[test]
fn rust_signature_verifies_in_the_python_format() {
    // Sens inverse : une signature Rust (deterministe) sur les octets
    // canoniques du vecteur passe la meme verification que celle de Python.
    let v = vectors();
    let seed: [u8; 32] = hex::decode(v["pq_seed"].as_str().unwrap()).unwrap().try_into().unwrap();
    let sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into());
    let mut message = v["signed"]["message"].clone();
    let canon = v["signed"]["canonical"].as_str().unwrap().as_bytes().to_vec();
    message["intent"]["pq_signature"] = serde_json::Value::String(hex::encode(sk.sign_deterministic(&canon, PQ_CONTEXT).unwrap().encode()));
    let payload = parse_payload(&json_to_wire(&message).unwrap()).unwrap();
    assert_eq!(check_pq_signature(&payload), SignatureCheck::Valid);
}
