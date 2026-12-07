//! Identite d'entreprise OIDC a l'enregistrement (2026-11-25).
//!
//! Avec `VOIDGUARD_OIDC_ISSUER`, un `agent_register` doit porter
//! `oidc_token=<jeton d'identite JWT>` emis par ce fournisseur, signe (RS256
//! ou ES256) par une cle de son JWKS, pour ce public, non expire, et dont la
//! revendication `VOIDGUARD_OIDC_NAME_CLAIM` (`sub` par defaut) est le nom de
//! l'agent. La cle Ed25519 de l'agent est ainsi liee a une identite que
//! l'entreprise gere (et retire) dans son fournisseur.
//!   VOIDGUARD_OIDC_ISSUER     emetteur attendu (`iss`) ; active la verification ;
//!   VOIDGUARD_OIDC_AUDIENCE   public attendu (`aud`), recommande ;
//!   VOIDGUARD_OIDC_JWKS_PATH  fichier JWKS, ou VOIDGUARD_OIDC_JWKS_URL (lu a chaque
//!                        enregistrement) ;
//!   VOIDGUARD_OIDC_NAME_CLAIM revendication qui porte le nom (defaut `sub`) ;
//!   VOIDGUARD_OIDC_BIND_KEY   `1` : le jeton doit porter `nonce` = sha256 hex de
//!                        la cle publique Ed25519 enregistree (2026-12-02).
//!
//! Revue d'attaque du 2026-12-02 :
//! - `VOIDGUARD_OIDC_AUDIENCE` est OBLIGATOIRE. Sans lui, un jeton d'identite emis
//!   par le meme fournisseur pour N'IMPORTE QUELLE autre application de
//!   l'entreprise etait accepte.
//! - `VOIDGUARD_OIDC_JWKS_URL` doit etre en https (sauf 127.0.0.1/localhost) : un
//!   JWKS lu en clair peut etre remplace sur le reseau, et avec lui les cles
//!   qui signent les jetons.
//! - Sans `VOIDGUARD_OIDC_BIND_KEY`, le jeton n'est pas lie a la cle de l'agent :
//!   qui obtient un jeton d'identite valide peut enregistrer le nom avec SA
//!   cle (si le nom n'est pas deja enregistre). Avec, il faut aussi la cle.

use base64::Engine;
use serde_json::Value;

const SKEW: i64 = 60;

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub audience: Option<String>,
    pub jwks_path: Option<String>,
    pub jwks_url: Option<String>,
    pub name_claim: String,
    pub bind_key: bool,
}

impl OidcConfig {
    pub fn from_env() -> Option<Self> {
        let issuer = std::env::var("VOIDGUARD_OIDC_ISSUER").ok().filter(|v| !v.is_empty())?;
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        Some(OidcConfig {
            issuer,
            audience: get("VOIDGUARD_OIDC_AUDIENCE"),
            jwks_path: get("VOIDGUARD_OIDC_JWKS_PATH"),
            jwks_url: get("VOIDGUARD_OIDC_JWKS_URL"),
            name_claim: get("VOIDGUARD_OIDC_NAME_CLAIM").unwrap_or_else(|| "sub".to_string()),
            bind_key: get("VOIDGUARD_OIDC_BIND_KEY").is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
        })
    }

    /// JWKS du fournisseur (fichier, sinon URL).
    pub async fn jwks(&self) -> Result<Value, &'static str> {
        if let Some(p) = &self.jwks_path {
            let text = std::fs::read_to_string(p).map_err(|_| "oidc_jwks_unreadable")?;
            return serde_json::from_str(&text).map_err(|_| "oidc_jwks_unreadable");
        }
        let url = self.jwks_url.as_ref().ok_or("oidc_jwks_not_configured")?;
        if !jwks_url_ok(url) {
            return Err("oidc_jwks_not_https");
        }
        let resp = reqwest::Client::new().get(url).timeout(std::time::Duration::from_secs(10)).send().await
            .map_err(|_| "oidc_jwks_unreachable")?;
        resp.json::<Value>().await.map_err(|_| "oidc_jwks_unreadable")
    }
}

/// https, ou http seulement vers la machine elle-meme.
pub fn jwks_url_ok(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map(|(_, h)| h).unwrap_or(host);
    let host = if host.starts_with('[') { host.split(']').next().map(|h| &h[1..]).unwrap_or("") } else { host.split(':').next().unwrap_or("") };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// `nonce` attendu avec VOIDGUARD_OIDC_BIND_KEY : sha256 hex de la cle publique
/// Ed25519 (hex, minuscules) de l'agent qui s'enregistre.
pub fn key_nonce(public_key_hex: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(public_key_hex.to_ascii_lowercase().as_bytes()))
}

fn b64(s: &str) -> Result<Vec<u8>, &'static str> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).map_err(|_| "oidc_token_malformed")
}

/// Verifie `token` pour l'agent `name` ; Err : la raison du refus.
pub fn verify(token: &str, name: &str, public_key: &str, cfg: &OidcConfig, jwks: &Value, now: i64) -> Result<(), &'static str> {
    let Some(audience) = cfg.audience.as_deref() else {
        return Err("oidc_audience_required");
    };
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("oidc_token_malformed");
    }
    let header: Value = serde_json::from_slice(&b64(parts[0])?).map_err(|_| "oidc_token_malformed")?;
    let claims: Value = serde_json::from_slice(&b64(parts[1])?).map_err(|_| "oidc_token_malformed")?;
    let sig = b64(parts[2])?;
    let signed = format!("{}.{}", parts[0], parts[1]);
    let alg = header["alg"].as_str().unwrap_or("");
    let keys = jwks["keys"].as_array().ok_or("oidc_jwks_unreadable")?;
    let kid = header["kid"].as_str();
    let candidates: Vec<&Value> = keys.iter()
        .filter(|k| kid.is_none() || k["kid"].as_str() == kid)
        .filter(|k| k["use"].as_str().is_none_or(|u| u == "sig"))
        .collect();
    let key = match (kid, candidates.as_slice()) {
        (_, [one]) => *one,
        (None, _) => return Err("oidc_key_ambiguous"),
        (Some(_), []) => return Err("oidc_key_unknown"),
        (Some(_), _) => return Err("oidc_key_ambiguous"),
    };
    let ok = match (alg, key["kty"].as_str()) {
        ("RS256", Some("RSA")) => {
            let n = b64(key["n"].as_str().ok_or("oidc_key_unknown")?)?;
            let e = b64(key["e"].as_str().ok_or("oidc_key_unknown")?)?;
            ring::signature::RsaPublicKeyComponents { n: &n, e: &e }
                .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &sig)
                .is_ok()
        }
        ("ES256", Some("EC")) if key["crv"].as_str() == Some("P-256") => {
            let x = b64(key["x"].as_str().ok_or("oidc_key_unknown")?)?;
            let y = b64(key["y"].as_str().ok_or("oidc_key_unknown")?)?;
            if x.len() != 32 || y.len() != 32 {
                return Err("oidc_key_unknown");
            }
            let point: Vec<u8> = [&[4u8][..], &x, &y].concat();
            ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(signed.as_bytes(), &sig)
                .is_ok()
        }
        // `none`, HS256 (cle partagee), algorithme et cle qui ne vont pas ensemble.
        _ => return Err("oidc_algorithm_refused"),
    };
    if !ok {
        return Err("oidc_signature_invalid");
    }
    if claims["iss"].as_str() != Some(cfg.issuer.as_str()) {
        return Err("oidc_wrong_issuer");
    }
    let has = match &claims["aud"] {
        Value::String(s) => s == audience,
        Value::Array(a) => a.iter().any(|v| v.as_str() == Some(audience)),
        _ => false,
    };
    if !has {
        return Err("oidc_wrong_audience");
    }
    let exp = claims["exp"].as_i64().ok_or("oidc_token_malformed")?;
    if now > exp + SKEW {
        return Err("oidc_token_expired");
    }
    if claims["nbf"].as_i64().is_some_and(|nbf| nbf > now + SKEW) {
        return Err("oidc_token_not_yet_valid");
    }
    if claims[cfg.name_claim.as_str()].as_str() != Some(name) {
        return Err("oidc_name_mismatch");
    }
    if cfg.bind_key && claims["nonce"].as_str() != Some(key_nonce(public_key).as_str()) {
        return Err("oidc_key_not_bound");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    fn enc(v: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v)
    }

    fn setup() -> (EcdsaKeyPair, Value, OidcConfig) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let pk = kp.public_key().as_ref();
        let jwks = serde_json::json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig",
            "x": enc(&pk[1..33]), "y": enc(&pk[33..65])}]});
        let cfg = OidcConfig { issuer: "https://idp.acme.org".into(), audience: Some("voidguard".into()), jwks_path: None,
                               jwks_url: None, name_claim: "sub".into(), bind_key: false };
        (kp, jwks, cfg)
    }

    fn token(kp: &EcdsaKeyPair, header: Value, claims: Value) -> String {
        let signed = format!("{}.{}", enc(header.to_string().as_bytes()), enc(claims.to_string().as_bytes()));
        let sig = kp.sign(&ring::rand::SystemRandom::new(), signed.as_bytes()).unwrap();
        format!("{signed}.{}", enc(sig.as_ref()))
    }

    const KEY: &str = "ab";

    #[test]
    fn audience_is_required_jwks_must_be_https_and_the_key_can_be_bound() {
        let (kp, jwks, mut cfg) = setup();
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        let key = "cd".repeat(32);
        let good = serde_json::json!({"iss": "https://idp.acme.org", "aud": "voidguard", "sub": "agent_a", "exp": 2000,
                                      "nonce": key_nonce(&key)});
        assert_eq!(verify(&token(&kp, h.clone(), good.clone()), "agent_a", &key, &cfg, &jwks, 1000), Ok(()));
        cfg.bind_key = true;
        assert_eq!(verify(&token(&kp, h.clone(), good.clone()), "agent_a", &key, &cfg, &jwks, 1000), Ok(()));
        // Le meme jeton, presente avec une autre cle : refuse.
        assert_eq!(verify(&token(&kp, h.clone(), good.clone()), "agent_a", &"ef".repeat(32), &cfg, &jwks, 1000),
                   Err("oidc_key_not_bound"));
        cfg.audience = None;
        assert_eq!(verify(&token(&kp, h.clone(), good), "agent_a", &key, &cfg, &jwks, 1000), Err("oidc_audience_required"));
        assert!(jwks_url_ok("https://login.acme.com/jwks"));
        assert!(jwks_url_ok("http://127.0.0.1:9000/jwks") && jwks_url_ok("http://localhost/jwks") && jwks_url_ok("http://[::1]:8/j"));
        assert!(!jwks_url_ok("http://login.acme.com/jwks") && !jwks_url_ok("http://127.0.0.1.evil.com/j"));
        assert!(!jwks_url_ok("http://localhost@evil.com/j") && !jwks_url_ok("ftp://x"));
    }

    #[test]
    fn a_valid_id_token_binds_the_agent_name_and_everything_else_is_refused() {
        let (kp, jwks, cfg) = setup();
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        let good = serde_json::json!({"iss": "https://idp.acme.org", "aud": ["voidguard", "x"], "sub": "agent_a", "exp": 2000});
        assert_eq!(verify(&token(&kp, h.clone(), good.clone()), "agent_a", KEY, &cfg, &jwks, 1000), Ok(()));
        assert_eq!(verify(&token(&kp, h.clone(), good.clone()), "agent_b", KEY, &cfg, &jwks, 1000), Err("oidc_name_mismatch"));
        assert_eq!(verify(&token(&kp, h.clone(), good.clone()), "agent_a", KEY, &cfg, &jwks, 3000), Err("oidc_token_expired"));
        let mut other = good.clone();
        other["iss"] = "https://evil".into();
        assert_eq!(verify(&token(&kp, h.clone(), other), "agent_a", KEY, &cfg, &jwks, 1000), Err("oidc_wrong_issuer"));
        let mut other = good.clone();
        other["aud"] = "autre".into();
        assert_eq!(verify(&token(&kp, h.clone(), other), "agent_a", KEY, &cfg, &jwks, 1000), Err("oidc_wrong_audience"));
        // Revendications modifiees apres signature.
        let t = token(&kp, h.clone(), good.clone());
        let mut p: Vec<&str> = t.split('.').collect();
        let forged = enc(serde_json::json!({"iss": "https://idp.acme.org", "aud": "voidguard", "sub": "admin", "exp": 2000}).to_string().as_bytes());
        p[1] = &forged;
        assert_eq!(verify(&p.join("."), "admin", KEY, &cfg, &jwks, 1000), Err("oidc_signature_invalid"));
        // alg=none, HS256, cle inconnue, jeton illisible.
        assert_eq!(verify(&token(&kp, serde_json::json!({"alg": "none", "kid": "k1"}), good.clone()), "agent_a", KEY, &cfg, &jwks, 1000), Err("oidc_algorithm_refused"));
        assert_eq!(verify(&token(&kp, serde_json::json!({"alg": "HS256", "kid": "k1"}), good.clone()), "agent_a", KEY, &cfg, &jwks, 1000), Err("oidc_algorithm_refused"));
        assert_eq!(verify(&token(&kp, serde_json::json!({"alg": "ES256", "kid": "k9"}), good.clone()), "agent_a", KEY, &cfg, &jwks, 1000), Err("oidc_key_unknown"));
        assert_eq!(verify("abc", "agent_a", KEY, &cfg, &jwks, 1000), Err("oidc_token_malformed"));
    }
}
