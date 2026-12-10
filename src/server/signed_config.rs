//! Configuration du serveur signee par son proprietaire (2026-12-02).
//!
//! Avant, la securite du serveur dependait de variables d'environnement :
//! qui peut ecrire des regles, le refus par defaut, TLS, le coffre, l'arret
//! automatique... Quiconque pouvait modifier ces variables ou le fichier de
//! demarrage affaiblissait le serveur en silence.
//!
//! Maintenant, quand la cle publique du proprietaire est epinglee
//! (`AMTHE_CONFIG_OWNER_KEY`, ou le fichier `<base>.config_owner.pub`), la
//! configuration est un message AMTHE signe par cette cle (`<base>.config.amthe`,
//! ou `AMTHE_CONFIG_PATH`) :
//!
//!   INTENT_PAYLOAD [purpose=server_config, sender=<proprietaire>, config_seq=N, signature=...]
//!   RELATION [type=CONFIG, subject=action_default, object=deny]
//!   RELATION [type=CONFIG, subject=policy_authors, object="owner_ops,ops_lead_*"]
//!
//! Le serveur refuse de demarrer si :
//! - le message n'est pas signe par la cle epinglee, ou a ete modifie ;
//! - un reglage est inconnu, mal ecrit ou en double ;
//! - un reglage de securite est AUSSI dans l'environnement (il doit venir de
//!   la configuration signee seulement) ;
//! - la configuration est plus ancienne que la derniere appliquee
//!   (`config_seq` plus petit), ou differente a sequence egale. Ce dernier
//!   point est garde dans `<base>.config_applied`, signe par la cle du
//!   serveur.
//!
//! Chaque nouvelle configuration est inscrite dans la chaine d'audit.
//!
//! Sans cle epinglee ni configuration, rien ne change (variables
//! d'environnement, comme avant).
//!
//! Limite : la cle epinglee est sur la machine. Celui qui controle la machine
//! peut la remplacer. Ce mecanisme protege contre les changements discrets
//! et les erreurs, pas contre un attaquant deja maitre du serveur.

use super::parser::AmthePayload;

#[derive(Clone, Copy)]
enum Kind {
    Bool,
    Int(i64, i64),
    Choice(&'static [&'static str]),
    /// Liste de noms ou de motifs (`a,b_*`), sans espace ni guillemet.
    Names,
    /// Texte d'une ligne (URL, chemin, domaine).
    Text,
}

struct Setting {
    key: &'static str,
    env: &'static str,
    kind: Kind,
}

const SETTINGS: &[Setting] = &[
    Setting { key: "action_default", env: "AMTHE_ACTION_DEFAULT", kind: Kind::Choice(&["deny", "allow"]) },
    Setting { key: "policy_authors", env: "AMTHE_POLICY_AUTHORS", kind: Kind::Names },
    Setting { key: "approvers", env: "AMTHE_APPROVERS", kind: Kind::Names },
    Setting { key: "approval_actions", env: "AMTHE_APPROVAL_ACTIONS", kind: Kind::Names },
    Setting { key: "approval_new_values", env: "AMTHE_APPROVAL_NEW_VALUES", kind: Kind::Text },
    Setting { key: "approval_value_cooldown_secs", env: "AMTHE_APPROVAL_VALUE_COOLDOWN_SECS", kind: Kind::Int(1, 31_536_000) },
    Setting { key: "evidence_sources", env: "AMTHE_EVIDENCE_SOURCES", kind: Kind::Text },
    Setting { key: "evidence_required", env: "AMTHE_EVIDENCE_REQUIRED", kind: Kind::Text },
    Setting { key: "approval_new_value_approvers", env: "AMTHE_APPROVAL_NEW_VALUE_APPROVERS", kind: Kind::Int(1, 5) },
    Setting { key: "approval_new_value_delay_secs", env: "AMTHE_APPROVAL_NEW_VALUE_DELAY_SECS", kind: Kind::Int(1, 2_592_000) },
    Setting { key: "approval_readback", env: "AMTHE_APPROVAL_READBACK", kind: Kind::Bool },
    Setting { key: "approval_random_assign", env: "AMTHE_APPROVAL_RANDOM_ASSIGN", kind: Kind::Bool },
    Setting { key: "approval_blind_args", env: "AMTHE_APPROVAL_BLIND_ARGS", kind: Kind::Names },
    Setting { key: "auditors", env: "AMTHE_AUDITORS", kind: Kind::Names },
    Setting { key: "supplier_enrollers", env: "AMTHE_SUPPLIER_ENROLLERS", kind: Kind::Names },
    Setting { key: "evidence_due_days", env: "AMTHE_EVIDENCE_DUE_DAYS", kind: Kind::Int(0, 365) },
    Setting { key: "approval_ttl_secs", env: "AMTHE_APPROVAL_TTL_SECS", kind: Kind::Int(1, 86_400) },
    Setting { key: "governed_actions", env: "AMTHE_GOVERNED_ACTIONS", kind: Kind::Names },
    Setting { key: "anomaly_max_per_min", env: "AMTHE_ANOMALY_MAX_PER_MIN", kind: Kind::Int(1, 1_000_000) },
    Setting { key: "authz_ttl_secs", env: "AMTHE_AUTHZ_TTL_SECS", kind: Kind::Int(1, 3_600) },
    Setting { key: "require_signatures", env: "AMTHE_REQUIRE_SIGNATURES", kind: Kind::Bool },
    Setting { key: "bind_host", env: "AMTHE_BIND_HOST", kind: Kind::Text },
    Setting { key: "allow_plaintext", env: "AMTHE_ALLOW_PLAINTEXT", kind: Kind::Bool },
    Setting { key: "tls_auto", env: "AMTHE_TLS_AUTO", kind: Kind::Bool },
    Setting { key: "tls_require_mutual_auth", env: "AMTHE_TLS_REQUIRE_MUTUAL_AUTH", kind: Kind::Bool },
    Setting { key: "oidc_issuer", env: "AMTHE_OIDC_ISSUER", kind: Kind::Text },
    Setting { key: "oidc_audience", env: "AMTHE_OIDC_AUDIENCE", kind: Kind::Text },
    Setting { key: "oidc_jwks_url", env: "AMTHE_OIDC_JWKS_URL", kind: Kind::Text },
    Setting { key: "oidc_bind_key", env: "AMTHE_OIDC_BIND_KEY", kind: Kind::Bool },
    Setting { key: "spiffe_trust_domain", env: "AMTHE_SPIFFE_TRUST_DOMAIN", kind: Kind::Text },
    Setting { key: "spiffe_required", env: "AMTHE_SPIFFE_REQUIRED", kind: Kind::Bool },
    Setting { key: "spiffe_path_prefix", env: "AMTHE_SPIFFE_PATH_PREFIX", kind: Kind::Text },
    Setting { key: "federation_peers", env: "AMTHE_FEDERATION_PEERS", kind: Kind::Text },
    Setting { key: "server_name", env: "AMTHE_SERVER_NAME", kind: Kind::Text },
    Setting { key: "witness_url", env: "AMTHE_WITNESS_URL", kind: Kind::Text },
    Setting { key: "vault_addr", env: "AMTHE_VAULT_ADDR", kind: Kind::Text },
    Setting { key: "vault_transit_key", env: "AMTHE_VAULT_TRANSIT_KEY", kind: Kind::Text },
    Setting { key: "vault_transit_mount", env: "AMTHE_VAULT_TRANSIT_MOUNT", kind: Kind::Text },
    Setting { key: "executors", env: "AMTHE_EXECUTORS", kind: Kind::Names },
    Setting { key: "decider", env: "AMTHE_DECIDER", kind: Kind::Text },
    Setting { key: "decider_actions", env: "AMTHE_DECIDER_ACTIONS", kind: Kind::Names },
    Setting { key: "vault_key_version", env: "AMTHE_VAULT_KEY_VERSION", kind: Kind::Int(1, 1_000_000) },
];

/// Variables qui ne peuvent JAMAIS venir de l'environnement en mode signe :
/// elles ouvriraient le serveur sans passer par la cle du proprietaire.
const FORBIDDEN_ENV: &[&str] = &["AMTHE_DEV_MODE", "AMTHE_ACCEPT_BROKEN_CHAIN"];

/// Valeurs sures appliquees quand la configuration signee ne dit rien.
const SECURE_DEFAULTS: &[(&str, &str)] = &[
    ("AMTHE_ACTION_DEFAULT", "deny"),
    ("AMTHE_REQUIRE_SIGNATURES", "true"),
    ("AMTHE_ANOMALY_MAX_PER_MIN", "60"),
];

pub struct Applied {
    pub seq: u64,
    pub hash: String,
    pub owner: String,
    pub settings: Vec<(String, String)>,
    pub payload: AmthePayload,
}

fn owner_key(base: &str) -> Result<Option<String>, String> {
    let raw = match std::env::var("AMTHE_CONFIG_OWNER_KEY").ok().filter(|v| !v.trim().is_empty()) {
        Some(k) => k,
        None => match std::fs::read_to_string(format!("{base}.config_owner.pub")) {
            Ok(k) => k,
            Err(_) => return Ok(None),
        },
    };
    let k = raw.trim().to_ascii_lowercase();
    if k.len() != 64 || !k.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("cle du proprietaire epinglee illisible (64 caracteres hexadecimaux attendus)".into());
    }
    Ok(Some(k))
}

pub fn config_path(base: &str) -> String {
    std::env::var("AMTHE_CONFIG_PATH").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| format!("{base}.config.amthe"))
}

fn check_value(key: &str, kind: Kind, v: &str) -> Result<String, String> {
    let bad = |why: &str| Err(format!("reglage {key}={v:?} : {why}"));
    if v.is_empty() || v.len() > 2_000 || v.chars().any(|c| c.is_control()) {
        return bad("vide, trop long ou avec un caractere de controle");
    }
    match kind {
        Kind::Bool => match v {
            "true" | "1" => Ok("true".into()),
            "false" | "0" => Ok("false".into()),
            _ => bad("true ou false attendu"),
        },
        Kind::Int(min, max) => match v.parse::<i64>() {
            Ok(n) if (min..=max).contains(&n) => Ok(n.to_string()),
            _ => bad(&format!("entier de {min} a {max} attendu")),
        },
        Kind::Choice(opts) => {
            if opts.contains(&v) { Ok(v.to_string()) } else { bad(&format!("une de {opts:?} attendue")) }
        }
        Kind::Names => {
            if v.split(',').all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || "_.-*".contains(c))) {
                Ok(v.to_string())
            } else {
                bad("liste de noms separes par des virgules attendue")
            }
        }
        Kind::Text => {
            if v.contains(' ') || v.contains('"') { bad("sans espace ni guillemet") } else { Ok(v.to_string()) }
        }
    }
}

/// Lit, verifie et applique la configuration signee, AVANT que quoi que ce
/// soit ne lise l'environnement. `Ok(None)` : mode sans configuration signee.
pub fn load_and_apply(base: &str) -> Result<Option<Applied>, String> {
    let path = config_path(base);
    let exists = std::path::Path::new(&path).exists();
    let owner = match (owner_key(base)?, exists) {
        (None, false) => return Ok(None),
        (None, true) => return Err(format!("{path} existe, mais aucune cle du proprietaire n'est epinglee \
                                            (AMTHE_CONFIG_OWNER_KEY ou {base}.config_owner.pub)")),
        (Some(_), false) => return Err(format!("cle du proprietaire epinglee, mais pas de configuration signee ({path}) \
                                                : amthe config sign")),
        (Some(k), true) => k,
    };
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path} : {e}"))?;
    let payload = super::parser::parse_payload(&text).map_err(|e| format!("{path} illisible : {e:?}"))?;
    if payload.intent.get("purpose").map(String::as_str) != Some("server_config") {
        return Err(format!("{path} : purpose=server_config attendu"));
    }
    if !payload.meta.get("public_key").is_some_and(|k| k.eq_ignore_ascii_case(&owner)) {
        return Err(format!("{path} : signee par une autre cle que celle du proprietaire epinglee"));
    }
    if crate::signing::check_signature(&payload) != crate::signing::SignatureCheck::Valid {
        return Err(format!("{path} : signature invalide -- configuration modifiee sans la cle du proprietaire"));
    }
    let seq: u64 = payload.intent.get("config_seq").and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("{path} : config_seq (entier) attendu"))?;
    let mut settings: Vec<(String, String)> = Vec::new();
    for r in &payload.relations {
        if r.get("type").map(String::as_str) != Some("CONFIG") {
            return Err(format!("{path} : seules des relations type=CONFIG sont permises"));
        }
        let key = r.get("subject").cloned().unwrap_or_default();
        let value = r.get("object").cloned().unwrap_or_default();
        let setting = SETTINGS.iter().find(|s| s.key == key).ok_or_else(|| format!("{path} : reglage inconnu {key:?}"))?;
        if settings.iter().any(|(k, _)| k == setting.env) {
            return Err(format!("{path} : reglage {key} en double"));
        }
        settings.push((setting.env.to_string(), check_value(&key, setting.kind, &value)?));
    }
    let mut from_env: Vec<&str> = SETTINGS.iter().map(|s| s.env).chain(FORBIDDEN_ENV.iter().copied())
        .filter(|v| std::env::var(v).is_ok_and(|x| !x.is_empty()))
        .collect();
    from_env.dedup();
    if !from_env.is_empty() {
        return Err(format!(
            "reglage(s) de securite dans l'environnement : {} -- avec une configuration signee, ils ne viennent que \
             d'elle (retirez-les de l'environnement, ou changez la configuration avec la cle du proprietaire)",
            from_env.join(", ")
        ));
    }
    for (env, value) in &settings {
        std::env::set_var(env, value);
    }
    for (env, value) in SECURE_DEFAULTS {
        if !settings.iter().any(|(e, _)| e == env) {
            std::env::set_var(env, value);
        }
    }
    let hash = super::audit::canonical_hash(&payload);
    let sender = payload.intent.get("sender").cloned().unwrap_or_default();
    Ok(Some(Applied { seq, hash, owner: sender, settings, payload }))
}

fn applied_message(seq: u64, hash: &str) -> String {
    format!("amthe-config-applied-v1\nseq={seq}\nhash={hash}")
}

/// Anti-retour en arriere : `<base>.config_applied`, signe par la cle du
/// serveur. Refus si la configuration est plus ancienne que la derniere
/// appliquee, ou differente a sequence egale. Renvoie `true` si c'est une
/// NOUVELLE configuration (a inscrire dans l'audit).
pub fn confirm(applied: &Applied, key: &super::server_key::ServerKey, base: &str) -> Result<bool, String> {
    let path = format!("{base}.config_applied");
    if let Ok(text) = std::fs::read_to_string(&path) {
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|_| format!("{path} illisible"))?;
        let seq = v["seq"].as_u64().ok_or_else(|| format!("{path} illisible"))?;
        let hash = v["hash"].as_str().unwrap_or_default().to_string();
        let sig = v["signature"].as_str().unwrap_or_default();
        if !key.verify_hex(applied_message(seq, &hash).as_bytes(), sig) {
            return Err(format!("{path} : signature du serveur invalide -- fichier modifie"));
        }
        if applied.seq < seq {
            return Err(format!("configuration config_seq={} plus ancienne que la derniere appliquee ({seq}) \
                                -- retour en arriere refuse", applied.seq));
        }
        if applied.seq == seq {
            if applied.hash != hash {
                return Err(format!("configuration differente a la meme sequence config_seq={seq} -- refusee"));
            }
            return Ok(false);
        }
    }
    let record = serde_json::json!({"seq": applied.seq, "hash": applied.hash,
                                    "signature": key.sign_hex(applied_message(applied.seq, &applied.hash).as_bytes())});
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, record.to_string()).map_err(|e| format!("{tmp} : {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("{path} : {e}"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_checked_by_kind() {
        assert_eq!(check_value("a", Kind::Bool, "1").unwrap(), "true");
        assert!(check_value("a", Kind::Bool, "oui").is_err());
        assert!(check_value("a", Kind::Int(1, 10), "11").is_err());
        assert!(check_value("a", Kind::Choice(&["deny", "allow"]), "maybe").is_err());
        assert!(check_value("a", Kind::Names, "owner_ops,ops_lead_*").is_ok());
        assert!(check_value("a", Kind::Names, "owner ops").is_err());
        assert!(check_value("a", Kind::Text, "https://x y").is_err());
        assert!(SETTINGS.iter().all(|s| s.env.starts_with("AMTHE_")));
    }
}
