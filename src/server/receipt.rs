//! Recus d'execution (2026-12-06, spec 7.11).
//!
//! Un jeton dit qu'une action EST PERMISE ; il ne dit pas qu'elle a eu lieu.
//! Apres l'execution, le systeme qui l'a faite (une gate, un proxy) envoie
//! `purpose=execution_receipt`, signe de SA cle : `audit_hash` du jeton,
//! `status=ok|failed|unknown`, `result_sha256` (empreinte du resultat) et
//! `detail` facultatifs. Le serveur l'inscrit dans la chaine d'audit et rend
//! un recu signe de sa cle (`server_signature` sur `message()`).
//!
//! - Un seul recu par jeton (`receipt_exists`) ; `unknown` (delai depasse,
//!   coupure en cours d'appel) peut etre complete une fois par le meme
//!   executant.
//! - Qui peut rendre compte : `VOIDGUARD_EXECUTORS` (motifs). Sans ce reglage,
//!   tout agent enregistre SAUF l'agent du jeton (`self_receipt`) : un agent
//!   ne certifie pas lui-meme ce qu'il a fait.
//! - Idempotence : une demande (`request_id`) dont un recu dit `ok` ou
//!   `unknown` ne recoit plus de jeton (`already_executed`,
//!   `execution_unknown`) ; `failed` permet de reessayer.
//! - `purpose=execution_status` : `pending` (jeton sans recu), `ok`,
//!   `failed` ou `unknown`, signe avec le nonce du demandeur.

use sha2::{Digest, Sha256};

pub struct Receipt<'a> {
    pub audit_hash: &'a str,
    pub agent: &'a str,
    pub action: &'a str,
    pub request_id: Option<&'a str>,
    pub executor: &'a str,
    pub status: &'a str,
    pub result_sha256: Option<&'a str>,
    pub detail: Option<&'a str>,
    pub recorded_at: i64,
}

impl Receipt<'_> {
    /// Octets signes par le serveur. Une ligne par champ, dans cet ordre ;
    /// un champ absent n'a pas de ligne.
    pub fn message(&self) -> String {
        let mut m = format!("voidguard-execution-receipt-v1\naudit_hash={}\nagent={}\naction={}", self.audit_hash, self.agent, self.action);
        if let Some(r) = self.request_id { m.push_str(&format!("\nrequest_id={r}")); }
        m.push_str(&format!("\nexecutor={}\nstatus={}", self.executor, self.status));
        if let Some(r) = self.result_sha256 { m.push_str(&format!("\nresult_sha256={}", r.to_ascii_lowercase())); }
        if let Some(d) = self.detail { m.push_str(&format!("\ndetail={d}")); }
        m.push_str(&format!("\nrecorded_at={}", self.recorded_at));
        m
    }
}

pub fn hash(message: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(message.as_bytes())))
}

fn executors() -> Vec<String> {
    std::env::var("VOIDGUARD_EXECUTORS").ok().unwrap_or_default()
        .split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

fn matches(p: &str, name: &str) -> bool {
    match p.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => p == name,
    }
}

pub fn is_executor(name: &str) -> bool {
    executors().iter().any(|p| matches(p, name))
}

/// `sender` peut-il rendre compte de l'execution d'un jeton de `agent` ?
pub fn may_report(sender: &str, agent: &str) -> bool {
    let ex = executors();
    if ex.is_empty() {
        sender != agent
    } else {
        ex.iter().any(|p| matches(p, sender))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_is_stable_and_optional_lines_are_absent() {
        let r = Receipt { audit_hash: "sha256:ab", agent: "bot", action: "refund", request_id: Some("r1"), executor: "gate",
                          status: "ok", result_sha256: None, detail: None, recorded_at: 7 };
        assert_eq!(r.message(), "voidguard-execution-receipt-v1\naudit_hash=sha256:ab\nagent=bot\naction=refund\nrequest_id=r1\nexecutor=gate\nstatus=ok\nrecorded_at=7");
        assert!(hash(&r.message()).starts_with("sha256:"));
    }

    #[test]
    fn an_agent_never_certifies_itself_by_default() {
        std::env::remove_var("VOIDGUARD_EXECUTORS");
        assert!(!may_report("bot", "bot"));
        assert!(may_report("gate", "bot"));
    }
}
