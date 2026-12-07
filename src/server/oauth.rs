//! Pont OAuth (2026-12-06, spec 7.12) : le jeton VOIDGUARD en JWT d'acces.
//!
//! Beaucoup d'API ne savent verifier qu'un JWT OAuth. Avec `jwt=true` dans
//! `action_request`, la reponse `allowed` porte aussi `access_token=<JWT>` :
//! - en-tete `{"alg": "EdDSA", "typ": "at+jwt", "kid": <empreinte RFC 7638>}`,
//!   signe par la CLE DU SERVEUR (la meme que le jeton VOIDGUARD) ;
//! - `iss` (`VOIDGUARD_OAUTH_ISSUER`, sinon `VOIDGUARD_SERVER_NAME`, sinon `voidguard`),
//!   `sub` = l'agent, `aud` (`audience=` de la demande, sinon `iss`), `iat`,
//!   `exp` = l'expiration du jeton VOIDGUARD, `jti` = son `audit_hash` ;
//! - `authorization_details` (RFC 9396) : un objet `{"type":
//!   "voidguard_action", "actions": [action], "amount", "args_sha256",
//!   "resource", "request_id", "policy_hash"}` ;
//! - `cnf.jwk` (RFC 7800) quand le jeton est lie a la cle de l'agent, et
//!   `act`/`on_behalf_of` quand un mandat humain le porte.
//!
//! La cle publique est servie en JWKS sur le port REST :
//! `GET /.well-known/jwks.json` (public, sans jeton REST). Une API qui sait
//! verifier un JWT EdDSA accepte alors VOIDGUARD sans code VOIDGUARD. Limite : elle ne
//! verifie ni l'usage unique, ni la preuve de possession, ni les arguments,
//! sauf si elle le fait elle-meme ; le garde VOIDGUARD reste la verification
//! complete.

use base64::Engine;
use serde_json::{json, Value};
use std::sync::OnceLock;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// JWK publique (OKP, Ed25519) d'une cle hex.
pub fn jwk(public_hex: &str) -> Option<Value> {
    let raw = hex::decode(public_hex.trim()).ok().filter(|b| b.len() == 32)?;
    let x = b64(&raw);
    Some(json!({"kty": "OKP", "crv": "Ed25519", "x": x, "kid": thumbprint_x(&x), "alg": "EdDSA", "use": "sig"}))
}

/// Empreinte RFC 7638 : sha256 du JSON des membres requis, dans l'ordre.
fn thumbprint_x(x: &str) -> String {
    use sha2::{Digest, Sha256};
    b64(&Sha256::digest(format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#).as_bytes()))
}

pub fn kid(public_hex: &str) -> Option<String> {
    jwk(public_hex).and_then(|j| j["kid"].as_str().map(str::to_string))
}

pub fn issuer() -> String {
    ["VOIDGUARD_OAUTH_ISSUER", "VOIDGUARD_SERVER_NAME"].iter()
        .filter_map(|k| std::env::var(k).ok())
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty())
        .unwrap_or_else(|| "voidguard".to_string())
}

/// `audience=` d'une demande : une URL ou un nom, sans espace ni guillemet.
pub fn valid_audience(a: &str) -> bool {
    !a.is_empty() && a.len() <= 256 && a.chars().all(|c| c.is_ascii_alphanumeric() || "_.-:/".contains(c))
}

pub struct Extra<'a> {
    pub audience: Option<&'a str>,
    pub resource: Option<&'a str>,
}

/// Le JWT d'acces d'un jeton VOIDGUARD. `sign` signe les octets (cle du serveur).
pub fn access_token(auth: &super::server_key::Authorization, server_public_hex: &str, extra: &Extra<'_>,
                    sign: impl Fn(&[u8]) -> String) -> Option<String> {
    let iss = issuer();
    let mut detail = json!({"type": "voidguard_action", "actions": [auth.action], "request_id": auth.request_id});
    let d = detail.as_object_mut()?;
    if let Some(a) = &auth.amount { d.insert("amount".into(), a.clone().into()); }
    if let Some(h) = &auth.args_sha256 { d.insert("args_sha256".into(), h.clone().into()); }
    if let Some(r) = extra.resource { d.insert("resource".into(), r.into()); }
    if let Some(p) = &auth.policy_hash { d.insert("policy_hash".into(), p.clone().into()); }
    let mut claims = json!({
        "iss": iss, "sub": auth.agent, "aud": extra.audience.unwrap_or(&iss),
        "iat": auth.issued_at, "exp": auth.expires_at, "jti": auth.audit_hash,
        "client_id": auth.agent, "authorization_details": [detail],
    });
    let c = claims.as_object_mut()?;
    if let Some(k) = auth.agent_key.as_deref().and_then(jwk) {
        let mut k = k;
        if let Some(o) = k.as_object_mut() { o.remove("kid"); o.remove("alg"); o.remove("use"); }
        c.insert("cnf".into(), json!({"jwk": k}));
    }
    if let Some(h) = &auth.on_behalf_of {
        c.insert("on_behalf_of".into(), h.clone().into());
        c.insert("act".into(), json!({"sub": auth.agent}));
    }
    if let Some(m) = &auth.mandate { c.insert("mandate".into(), m.clone().into()); }
    let header = json!({"alg": "EdDSA", "typ": "at+jwt", "kid": kid(server_public_hex)?});
    let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
    let sig = hex::decode(sign(input.as_bytes())).ok()?;
    Some(format!("{input}.{}", b64(&sig)))
}

static PUBLIC: OnceLock<String> = OnceLock::new();

/// Fixe la cle publique servie par `/.well-known/jwks.json` (au demarrage).
pub fn set_public_key(hex: &str) {
    let _ = PUBLIC.set(hex.to_string());
}

pub fn jwks() -> Value {
    json!({"keys": PUBLIC.get().and_then(|h| jwk(h)).into_iter().collect::<Vec<_>>()})
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey, Verifier};

    #[test]
    fn rfc8037_thumbprint() {
        // RFC 8037, annexe A.3 : empreinte de la cle publique de l'exemple.
        let x_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        assert_eq!(kid(x_hex).unwrap(), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    }

    #[test]
    fn access_token_is_a_verifiable_eddsa_jwt() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pubhex = hex::encode(sk.verifying_key().to_bytes());
        let auth = super::super::server_key::Authorization {
            agent: "bot".into(), action: "refund_order".into(), request_id: "r1".into(), issued_at: 10, expires_at: 70,
            audit_hash: "sha256:ab".into(), amount: Some("80".into()), agent_key: Some(pubhex.clone()),
            args_sha256: Some("cd".into()), policy_hash: None, mandate: Some("m1".into()), on_behalf_of: Some("human_ann".into()),
        };
        let t = access_token(&auth, &pubhex, &Extra { audience: Some("https://api.example"), resource: Some("order:17") },
                             |b| hex::encode(sk.sign(b).to_bytes())).unwrap();
        let parts: Vec<&str> = t.split('.').collect();
        assert_eq!(parts.len(), 3);
        let dec = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&dec(parts[2])).unwrap();
        sk.verifying_key().verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig).unwrap();
        let h: Value = serde_json::from_slice(&dec(parts[0])).unwrap();
        let c: Value = serde_json::from_slice(&dec(parts[1])).unwrap();
        assert_eq!(h["alg"], "EdDSA");
        assert_eq!(h["kid"], kid(&pubhex).unwrap());
        assert_eq!(c["sub"], "bot");
        assert_eq!(c["aud"], "https://api.example");
        assert_eq!(c["exp"], 70);
        assert_eq!(c["jti"], "sha256:ab");
        assert_eq!(c["authorization_details"][0]["actions"][0], "refund_order");
        assert_eq!(c["authorization_details"][0]["amount"], "80");
        assert_eq!(c["authorization_details"][0]["resource"], "order:17");
        assert_eq!(c["cnf"]["jwk"]["crv"], "Ed25519");
        assert_eq!(c["on_behalf_of"], "human_ann");
        assert!(valid_audience("https://api.example/v1") && !valid_audience("a b") && !valid_audience(""));
    }
}
