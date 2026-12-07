//! Cle du serveur dans un coffre (2026-12-02) : API Transit de HashiCorp Vault.
//!
//! La cle PRIVEE du serveur (qui signe les jetons, l'audit, les recus) ne
//! quitte jamais le coffre. Le serveur ne garde que la cle publique, lue au
//! demarrage, et demande chaque signature au coffre :
//!   GET  {addr}/v1/{mount}/keys/{cle}  -> data.type = "ed25519",
//!        data.keys.{version}.public_key (base64, 32 octets)
//!   POST {addr}/v1/{mount}/sign/{cle}  {"input": base64, "key_version": N}
//!        -> data.signature = "vault:v{N}:<base64, 64 octets>"
//!
//! Variables : VOIDGUARD_VAULT_ADDR, VOIDGUARD_VAULT_TOKEN (ou VOIDGUARD_VAULT_TOKEN_FILE),
//! VOIDGUARD_VAULT_TRANSIT_KEY, VOIDGUARD_VAULT_TRANSIT_MOUNT (defaut "transit"),
//! VOIDGUARD_VAULT_KEY_VERSION (defaut : la derniere au demarrage, puis fixee),
//! VOIDGUARD_VAULT_CACERT (autorite du coffre, en PEM).
//!
//! Ferme par defaut :
//! - coffre injoignable ou cle non ed25519 au demarrage : le serveur ne demarre
//!   pas ;
//! - chaque signature rendue par le coffre est reverifiee avec la cle publique
//!   epinglee ; une signature fausse est refusee ;
//! - coffre perdu en cours de route : 3 essais, puis le serveur S'ARRETE plutot
//!   que d'emettre un jeton non signe ou d'ecrire un maillon d'audit faux.
//!
//! Limite : teste contre un coffre de test qui suit l'API Transit documentee
//! (sdk/python/test_vault_signer_live.py), pas encore contre un vrai Vault.

use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::sync::{mpsc, Mutex};

type Request = (Vec<u8>, mpsc::Sender<Result<Vec<u8>, String>>);

#[derive(Clone, Debug)]
pub struct VaultConfig {
    pub addr: String,
    pub token: String,
    pub mount: String,
    pub key: String,
    pub version: Option<u64>,
    pub cacert: Option<String>,
}

impl VaultConfig {
    /// `None` sans VOIDGUARD_VAULT_TRANSIT_KEY ; `Some(Err)` si la configuration est
    /// incomplete (le serveur refuse alors de demarrer).
    pub fn from_env() -> Option<Result<Self, String>> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let key = get("VOIDGUARD_VAULT_TRANSIT_KEY")?;
        Some((|| {
            let addr = get("VOIDGUARD_VAULT_ADDR").ok_or("VOIDGUARD_VAULT_ADDR manquant")?.trim_end_matches('/').to_string();
            if !(addr.starts_with("https://") || addr.starts_with("http://127.0.0.1") || addr.starts_with("http://localhost")) {
                return Err("VOIDGUARD_VAULT_ADDR doit etre en https (sauf vers la machine elle-meme)".to_string());
            }
            let token = match (get("VOIDGUARD_VAULT_TOKEN"), get("VOIDGUARD_VAULT_TOKEN_FILE")) {
                (Some(t), _) => t,
                (None, Some(f)) => std::fs::read_to_string(&f).map_err(|e| format!("{f} : {e}"))?.trim().to_string(),
                _ => return Err("VOIDGUARD_VAULT_TOKEN ou VOIDGUARD_VAULT_TOKEN_FILE manquant".to_string()),
            };
            let version = match get("VOIDGUARD_VAULT_KEY_VERSION") {
                Some(v) => Some(v.parse::<u64>().map_err(|_| "VOIDGUARD_VAULT_KEY_VERSION invalide".to_string())?),
                None => None,
            };
            Ok(VaultConfig { addr, token, mount: get("VOIDGUARD_VAULT_TRANSIT_MOUNT").unwrap_or_else(|| "transit".into()),
                             key, version, cacert: get("VOIDGUARD_VAULT_CACERT") })
        })())
    }
}

pub struct VaultSigner {
    tx: Mutex<mpsc::Sender<Request>>,
    pub public: VerifyingKey,
    pub version: u64,
    pub label: String,
}

fn client(cfg: &VaultConfig) -> Result<reqwest::blocking::Client, String> {
    let mut b = reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(10));
    if let Some(ca) = &cfg.cacert {
        let pem = std::fs::read(ca).map_err(|e| format!("{ca} : {e}"))?;
        b = b.add_root_certificate(reqwest::Certificate::from_pem(&pem).map_err(|e| format!("{ca} : {e}"))?);
    }
    b.build().map_err(|e| format!("client du coffre : {e}"))
}

fn public_key(c: &reqwest::blocking::Client, cfg: &VaultConfig) -> Result<(VerifyingKey, u64), String> {
    let url = format!("{}/v1/{}/keys/{}", cfg.addr, cfg.mount, cfg.key);
    let r = c.get(&url).header("X-Vault-Token", &cfg.token).send().map_err(|e| format!("coffre injoignable : {e}"))?;
    if !r.status().is_success() {
        return Err(format!("coffre : {} sur {url}", r.status()));
    }
    let v: serde_json::Value = r.json().map_err(|e| format!("coffre : reponse illisible ({e})"))?;
    let data = &v["data"];
    if data["type"].as_str() != Some("ed25519") {
        return Err(format!("la cle {} du coffre doit etre de type ed25519 (trouve {})", cfg.key, data["type"]));
    }
    let version = match cfg.version {
        Some(n) => n,
        None => data["latest_version"].as_u64().ok_or("coffre : latest_version absent")?,
    };
    let b64 = data["keys"][version.to_string()]["public_key"].as_str()
        .ok_or_else(|| format!("coffre : version {version} absente"))?;
    let raw: [u8; 32] = base64::engine::general_purpose::STANDARD.decode(b64).ok()
        .and_then(|b| b.try_into().ok()).ok_or("coffre : cle publique illisible")?;
    Ok((VerifyingKey::from_bytes(&raw).map_err(|_| "coffre : cle publique invalide")?, version))
}

fn sign_once(c: &reqwest::blocking::Client, cfg: &VaultConfig, version: u64, msg: &[u8]) -> Result<Vec<u8>, String> {
    let url = format!("{}/v1/{}/sign/{}", cfg.addr, cfg.mount, cfg.key);
    let body = serde_json::json!({"input": base64::engine::general_purpose::STANDARD.encode(msg), "key_version": version});
    let r = c.post(&url).header("X-Vault-Token", &cfg.token).json(&body).send().map_err(|e| format!("coffre injoignable : {e}"))?;
    if !r.status().is_success() {
        return Err(format!("coffre : {} sur {url}", r.status()));
    }
    let v: serde_json::Value = r.json().map_err(|e| format!("coffre : reponse illisible ({e})"))?;
    let sig = v["data"]["signature"].as_str().ok_or("coffre : signature absente")?;
    let prefix = format!("vault:v{version}:");
    let b64 = sig.strip_prefix(&prefix).ok_or_else(|| format!("coffre : signature d'une autre version ({sig:.12})"))?;
    base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| "coffre : signature illisible".to_string())
}

impl VaultSigner {
    /// Se connecte au coffre, lit la cle publique, puis garde un fil dedie aux
    /// signatures (le code appelant est synchrone, parfois dans le runtime).
    pub fn connect(cfg: VaultConfig) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel::<Request>();
        let (ready_tx, ready_rx) = mpsc::channel();
        let label = format!("{}/v1/{}/keys/{}", cfg.addr, cfg.mount, cfg.key);
        std::thread::Builder::new().name("voidguard-vault-signer".into()).spawn(move || {
            let c = match client(&cfg) {
                Ok(c) => c,
                Err(e) => { let _ = ready_tx.send(Err(e)); return; }
            };
            let (public, version) = match public_key(&c, &cfg) {
                Ok(p) => p,
                Err(e) => { let _ = ready_tx.send(Err(e)); return; }
            };
            let _ = ready_tx.send(Ok((public, version)));
            for (msg, reply) in rx {
                let _ = reply.send(sign_once(&c, &cfg, version, &msg));
            }
        }).map_err(|e| format!("fil du coffre : {e}"))?;
        let (public, version) = ready_rx.recv().map_err(|_| "coffre : fil arrete".to_string())??;
        Ok(VaultSigner { tx: Mutex::new(tx), public, version, label })
    }

    /// Signature par le coffre, reverifiee avec la cle publique epinglee.
    pub fn try_sign(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx.lock().map_err(|_| "coffre : verrou")?.send((msg.to_vec(), reply_tx)).map_err(|_| "coffre : fil arrete")?;
        let raw = reply_rx.recv().map_err(|_| "coffre : fil arrete".to_string())??;
        let sig: [u8; 64] = raw.try_into().map_err(|_| "coffre : signature de mauvaise taille".to_string())?;
        self.public.verify(msg, &Signature::from_bytes(&sig))
            .map_err(|_| "coffre : signature qui ne correspond pas a la cle epinglee".to_string())?;
        Ok(sig)
    }

    /// 3 essais ; ensuite le serveur s'arrete (ferme par defaut) plutot que de
    /// rendre un jeton non signe ou d'ecrire un maillon d'audit faux.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let mut last = String::new();
        for attempt in 0..3 {
            match self.try_sign(msg) {
                Ok(s) => return s,
                Err(e) => {
                    last = e;
                    std::thread::sleep(std::time::Duration::from_millis(300 * (attempt + 1)));
                }
            }
        }
        eprintln!("❌ Coffre ({}) indisponible pour signer : {last} -- arret du serveur (ferme par defaut)", self.label);
        std::process::exit(70);
    }
}
