//! src/server/otel.rs -- chaque decision de la couche 9 exportee en
//! OpenTelemetry (2026-12-05).
//!
//! Avec `VOIDGUARD_OTEL_ENDPOINT` (ex. `http://127.0.0.1:4318`), le serveur envoie
//! un span `voidguard.decision` par `action_request` au collecteur, en OTLP/HTTP
//! JSON (`POST <endpoint>/v1/traces`). Attributs : `voidguard.agent`,
//! `voidguard.action`, `voidguard.decision` (allowed|denied), `voidguard.reason`,
//! `voidguard.rule`, `voidguard.amount`, `voidguard.audit_hash`.
//!
//! - `VOIDGUARD_OTEL_HEADERS="k=v,k2=v2"` : en-tetes envoyes (cle d'API du
//!   collecteur) ; `VOIDGUARD_OTEL_SERVICE_NAME` (defaut `voidguard`).
//! - https, sauf vers la machine elle-meme : les noms d'agents et d'actions
//!   ne partent pas en clair sur le reseau.
//! - Jamais bloquant : une file bornee (`MAX_QUEUE`), envoyee par lots
//!   toutes les secondes ; file pleine ou collecteur en panne -> le span est
//!   perdu et compte, la decision n'attend jamais.
//! - Ce n'est PAS la preuve : la chaine d'audit signee reste la reference.
//!   `voidguard.audit_hash` relie chaque span a son maillon.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::mpsc;

pub const MAX_QUEUE: usize = 10_000;
const MAX_BATCH: usize = 512;

pub struct Decision<'a> {
    pub agent: &'a str,
    pub action: &'a str,
    pub allowed: bool,
    pub reason: &'a str,
    pub rule: Option<&'a str>,
    pub amount: Option<f64>,
    pub audit_hash: &'a str,
    pub start_ns: u128,
    pub end_ns: u128,
}

static SENDER: OnceLock<mpsc::Sender<Value>> = OnceLock::new();
pub static DROPPED: AtomicU64 = AtomicU64::new(0);

fn local(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

/// `VOIDGUARD_OTEL_ENDPOINT` valide -> URL des traces ; `Err` si refuse.
pub fn traces_url(endpoint: &str) -> Result<String, String> {
    let e = endpoint.trim().trim_end_matches('/');
    let (scheme, rest) = e.split_once("://").ok_or("VOIDGUARD_OTEL_ENDPOINT : URL attendue")?;
    let host = rest.split('/').next().unwrap_or("");
    let host = if host.starts_with('[') { host.split(']').next().map(|h| format!("{h}]")).unwrap_or_default() } else { host.split(':').next().unwrap_or("").to_string() };
    match scheme {
        "https" => {}
        "http" if local(&host) => {}
        _ => return Err("VOIDGUARD_OTEL_ENDPOINT doit etre https (http seulement vers la machine elle-meme)".into()),
    }
    Ok(if e.ends_with("/v1/traces") { e.to_string() } else { format!("{e}/v1/traces") })
}

pub fn parse_headers(v: &str) -> Vec<(String, String)> {
    v.split(',')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

fn attr(key: &str, v: Value) -> Value {
    json!({"key": key, "value": v})
}

/// Le span OTLP/JSON d'une decision.
pub fn span(d: &Decision) -> Value {
    let mut t = [0u8; 16];
    let mut s = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut t);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut s);
    let mut attrs = vec![
        attr("voidguard.agent", json!({"stringValue": d.agent})),
        attr("voidguard.action", json!({"stringValue": d.action})),
        attr("voidguard.decision", json!({"stringValue": if d.allowed { "allowed" } else { "denied" }})),
        attr("voidguard.reason", json!({"stringValue": d.reason})),
        attr("voidguard.audit_hash", json!({"stringValue": d.audit_hash})),
    ];
    if let Some(r) = d.rule {
        attrs.push(attr("voidguard.rule", json!({"stringValue": r})));
    }
    if let Some(a) = d.amount {
        attrs.push(attr("voidguard.amount", json!({"doubleValue": a})));
    }
    json!({
        "traceId": hex::encode(t), "spanId": hex::encode(s), "name": "voidguard.decision", "kind": 2,
        "startTimeUnixNano": d.start_ns.to_string(), "endTimeUnixNano": d.end_ns.to_string(),
        "attributes": attrs,
        // OK = 1 ; une decision refusee n'est pas une erreur du serveur, mais on la marque.
        "status": if d.allowed { json!({"code": 1}) } else { json!({"code": 2, "message": d.reason}) },
    })
}

pub fn envelope(service: &str, spans: Vec<Value>) -> Value {
    json!({"resourceSpans": [{
        "resource": {"attributes": [attr("service.name", json!({"stringValue": service}))]},
        "scopeSpans": [{"scope": {"name": "voidguard.layer9", "version": env!("CARGO_PKG_VERSION")}, "spans": spans}],
    }]})
}

/// Demarre l'exportateur si `VOIDGUARD_OTEL_ENDPOINT` est defini. A appeler une
/// fois, dans le runtime tokio. `Err` : reglage refuse (le serveur s'arrete).
pub fn init_from_env() -> Result<(), String> {
    let Ok(endpoint) = std::env::var("VOIDGUARD_OTEL_ENDPOINT") else { return Ok(()) };
    if endpoint.trim().is_empty() {
        return Ok(());
    }
    let url = traces_url(&endpoint)?;
    let headers = parse_headers(&std::env::var("VOIDGUARD_OTEL_HEADERS").unwrap_or_default());
    let service = std::env::var("VOIDGUARD_OTEL_SERVICE_NAME").unwrap_or_else(|_| "voidguard".into());
    let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().map_err(|e| e.to_string())?;
    let (tx, mut rx) = mpsc::channel::<Value>(MAX_QUEUE);
    if SENDER.set(tx).is_err() {
        return Ok(());
    }
    eprintln!("[OTel] decisions exportees vers {url}");
    tokio::spawn(async move {
        loop {
            let Some(first) = rx.recv().await else { return };
            let mut batch = vec![first];
            tokio::time::sleep(Duration::from_millis(1000)).await;
            while batch.len() < MAX_BATCH {
                match rx.try_recv() {
                    Ok(v) => batch.push(v),
                    Err(_) => break,
                }
            }
            let n = batch.len() as u64;
            let mut req = http.post(&url).json(&envelope(&service, batch));
            for (k, v) in &headers {
                req = req.header(k, v);
            }
            match req.send().await {
                Ok(r) if r.status().is_success() => {}
                Ok(r) => {
                    DROPPED.fetch_add(n, Ordering::Relaxed);
                    eprintln!("[OTel] collecteur : HTTP {} ({n} spans perdus)", r.status());
                }
                Err(e) => {
                    DROPPED.fetch_add(n, Ordering::Relaxed);
                    eprintln!("[OTel] collecteur injoignable : {e} ({n} spans perdus)");
                }
            }
        }
    });
    Ok(())
}

/// Enfile le span d'une decision ; ne bloque jamais.
pub fn record(d: &Decision) {
    if let Some(tx) = SENDER.get() {
        if tx.try_send(span(d)).is_err() {
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub fn now_ns() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_rules() {
        assert_eq!(traces_url("http://127.0.0.1:4318").unwrap(), "http://127.0.0.1:4318/v1/traces");
        assert_eq!(traces_url("https://otel.example.com/v1/traces").unwrap(), "https://otel.example.com/v1/traces");
        assert!(traces_url("http://otel.example.com:4318").is_err());
        assert!(traces_url("otel.example.com").is_err());
        assert!(traces_url("http://localhost.evil.com").is_err());
    }

    #[test]
    fn span_shape() {
        let d = Decision { agent: "a", action: "x", allowed: false, reason: "r", rule: Some("k"), amount: Some(5.0),
                           audit_hash: "sha256:00", start_ns: 1, end_ns: 2 };
        let s = span(&d);
        assert_eq!(s["name"], "voidguard.decision");
        assert_eq!(s["traceId"].as_str().unwrap().len(), 32);
        assert_eq!(s["status"]["code"], 2);
        let keys: Vec<&str> = s["attributes"].as_array().unwrap().iter().map(|a| a["key"].as_str().unwrap()).collect();
        assert!(keys.contains(&"voidguard.rule") && keys.contains(&"voidguard.amount"));
        assert_eq!(parse_headers("a=1, b = 2,bad"), vec![("a".into(), "1".into()), ("b".into(), "2".into())]);
    }
}
