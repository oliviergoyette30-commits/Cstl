//! src/server/server_key.rs -- cle Ed25519 PROPRE au serveur, et jetons
//! d'autorisation signes (couche 9 obligatoire, 2026-11-20).
//!
//! Probleme : la couche 9 repondait `decision=allowed`, mais rien n'obligeait
//! un agent a demander, ni le systeme vise (base de donnees, API) a verifier
//! qu'il avait demande. Un agent pouvait agir sans autorisation, ou
//! pretendre en avoir une.
//!
//! Ici, chaque decision `allowed` porte un JETON signe par la cle du serveur :
//! qui (agent), quoi (action), une fois (request_id), quand (issued_at,
//! expires_at) et la trace d'audit (audit_hash). Le systeme vise connait la
//! cle PUBLIQUE du serveur (fichier `<cle>.pub`, distribue hors bande) et
//! refuse toute action sans jeton valide : c'est lui qui rend le controle
//! obligatoire, pas l'agent. Verificateurs : `verify_authorization` (Rust)
//! et `sdk/python/voidguard_guard.py` (Python), sur le MEME message canonique.
//!
//! Emplacement de la cle : `VOIDGUARD_SERVER_KEY_PATH`, sinon `<base>.server_key`
//! a cote de la base SQLite ; base `:memory:` -> cle ephemere en memoire.
//! Fichier : la graine (32 octets) en hexadecimal, droits 0600.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub const AUTHZ_VERSION: &str = "voidguard-authz-v1";
/// Preuve de possession d'un jeton lie (version 2 depuis le 2026-12-05).
pub const PROOF_VERSION: &str = "voidguard-proof-v2";
/// Maillons ecrits avant le 2026-12-02 : hash d'audit version 1.
pub const AUDIT_VERSION: &str = "voidguard-audit-v1";
/// Maillons ecrits depuis le 2026-12-02 : hash d'audit version 2
/// (`audit::canonical_hash`). La version est donc fixee par la signature.
pub const AUDIT_VERSION_V2: &str = "voidguard-audit-v2";
const SINCE_VERSION: &str = "voidguard-audit-since-v1";
const MARKER_VERSION: &str = "voidguard-audit-marker-v2";

/// Ou vit la cle privee du serveur (2026-12-02) : dans un fichier local, ou
/// dans un coffre (Vault Transit, `vault_signer.rs`) qu'elle ne quitte jamais.
enum KeyHolder {
    Local(Box<SigningKey>),
    Vault(std::sync::Arc<super::vault_signer::VaultSigner>),
    /// Cle publique seule (2026-12-05, replique de secours) : verifie, ne
    /// signe jamais. Voir `ServerKey::public_only`.
    Public(VerifyingKey),
}

pub struct ServerKey {
    signing: KeyHolder,
    pub path: Option<PathBuf>,
    /// Anciennes cles du serveur (2026-11-21, `rotate`), la plus recente
    /// d'abord. Chacune ne vaut que pour les maillons ecrits AVANT sa
    /// retraite (`until_seq`) : une ancienne cle volee ne permet pas de
    /// signer un faux maillon recent.
    past: Vec<PastKey>,
}

#[derive(Clone)]
pub struct PastKey {
    pub public_hex: String,
    key: VerifyingKey,
    /// Premier `seq` signe par la cle SUIVANTE.
    pub until_seq: u64,
}

const ROTATION_VERSION: &str = "voidguard-key-rotation-v1";

fn rotation_message(old: &str, new: &str, at_seq: u64) -> String {
    format!("{ROTATION_VERSION}\nold={old}\nnew={new}\nat_seq={at_seq}")
}

pub fn rotations_path(key_path: &Path) -> PathBuf {
    let mut p = key_path.as_os_str().to_owned();
    p.push(".rotations");
    PathBuf::from(p)
}

fn verifying(hex_key: &str) -> Option<VerifyingKey> {
    let bytes: [u8; 32] = hex::decode(hex_key).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).ok()
}

fn verify_with(key: &VerifyingKey, message: &[u8], signature_hex: &str) -> bool {
    let Some(bytes) = hex::decode(signature_hex).ok().and_then(|b| <[u8; 64]>::try_from(b).ok()) else {
        return false;
    };
    key.verify(message, &Signature::from_bytes(&bytes)).is_ok()
}

/// Reconstruit la lignee des anciennes cles a partir de la cle actuelle.
/// Chaque passage de relais est signe par l'ancienne ET par la nouvelle
/// cle : un fichier modifie, ou un relais insere sans les deux cles, fait
/// echouer le chargement (et donc le demarrage).
fn load_past_keys(key_path: &Path, current_hex: &str) -> Result<Vec<PastKey>, String> {
    let path = rotations_path(key_path);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("'{}' illisible: {e}", path.display()))?;
    let records: Vec<serde_json::Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(|e| format!("'{}' : ligne illisible ({e})", path.display())))
        .collect::<Result<_, _>>()?;
    let field = |r: &serde_json::Value, k: &str| r.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let mut past = Vec::new();
    let mut cur = current_hex.to_string();
    let mut last_at = u64::MAX;
    while let Some(r) = records.iter().find(|r| field(r, "new").as_deref() == Some(cur.as_str())) {
        let bad = || format!("'{}' : passage de cle falsifie (vers {}) -- demarrage refuse", path.display(), &cur[..16.min(cur.len())]);
        let old = field(r, "old").ok_or_else(bad)?;
        let at_seq = r.get("at_seq").and_then(|v| v.as_u64()).ok_or_else(bad)?;
        let (Some(old_key), Some(new_key)) = (verifying(&old), verifying(&cur)) else { return Err(bad()) };
        let msg = rotation_message(&old, &cur, at_seq);
        let signed_by_both = verify_with(&old_key, msg.as_bytes(), &field(r, "sig_old").unwrap_or_default())
            && verify_with(&new_key, msg.as_bytes(), &field(r, "sig_new").unwrap_or_default());
        if !signed_by_both || at_seq > last_at || past.iter().any(|p: &PastKey| p.public_hex == old) {
            return Err(bad());
        }
        last_at = at_seq;
        past.push(PastKey { public_hex: old.clone(), key: old_key, until_seq: at_seq });
        cur = old;
    }
    Ok(past)
}

impl ServerKey {
    pub fn ephemeral() -> Self {
        ServerKey { signing: KeyHolder::Local(Box::new(crate::signing::generate_signing_key())), path: None, past: Vec::new() }
    }

    /// Cle a cote de la base (`data_path`), ou `VOIDGUARD_SERVER_KEY_PATH`.
    pub fn for_data_path(data_path: &str) -> Result<Self, String> {
        let path = match std::env::var("VOIDGUARD_SERVER_KEY_PATH") {
            Ok(p) if !p.is_empty() => PathBuf::from(p),
            _ if data_path == ":memory:" => return Ok(Self::ephemeral()),
            _ => PathBuf::from(format!("{data_path}.server_key")),
        };
        match super::vault_signer::VaultConfig::from_env() {
            None => Self::load_or_create(&path),
            Some(cfg) => {
                let cfg = cfg?;
                if path.exists() {
                    // Passage d'une cle locale au coffre : `--rotate-server-key`
                    // charge l'ancienne cle locale pour signer le relais.
                    if std::env::var("VOIDGUARD_ROTATING_SERVER_KEY").as_deref() == Ok("1") {
                        return Self::load_or_create(&path);
                    }
                    return Err(format!(
                        "VOIDGUARD_VAULT_TRANSIT_KEY est defini, mais une cle privee locale existe encore ({}). \
                         Pour passer au coffre en gardant l'historique verifiable : voidguard_parser --rotate-server-key",
                        path.display()
                    ));
                }
                Self::from_vault(&path, cfg)
            }
        }
    }

    /// Cle dans le coffre : aucun fichier de cle privee. `path` sert aux
    /// fichiers publics (cle publique, marqueur, relais).
    pub fn from_vault(path: &Path, cfg: super::vault_signer::VaultConfig) -> Result<Self, String> {
        let vault = super::vault_signer::VaultSigner::connect(cfg)?;
        let public = hex::encode(vault.public.to_bytes());
        let pub_path = public_key_path(path);
        std::fs::write(&pub_path, format!("{public}\n"))
            .map_err(|e| format!("ecriture de '{}' impossible: {e}", pub_path.display()))?;
        let past = load_past_keys(path, &public)?;
        eprintln!("[ServerKey] cle du serveur dans le coffre ({}, version {}) ; publique {}", vault.label, vault.version, public);
        Ok(ServerKey { signing: KeyHolder::Vault(std::sync::Arc::new(vault)), path: Some(path.to_path_buf()), past })
    }

    /// Cle PUBLIQUE seule, pour verifier une copie de la base (replique de
    /// secours, `voidguard_parser --verify-replica`) sans detenir la cle privee.
    /// `key_path` : chemin de la cle sur le primaire, pour lire a cote le
    /// marqueur et les passages de relais. Ne signe jamais.
    pub fn public_only(key_path: &Path, public_hex: &str) -> Result<Self, String> {
        let public = public_hex.trim().to_ascii_lowercase();
        let key = verifying(&public).ok_or_else(|| format!("cle publique du serveur invalide : {public}"))?;
        let past = load_past_keys(key_path, &public)?;
        Ok(ServerKey { signing: KeyHolder::Public(key), path: Some(key_path.to_path_buf()), past })
    }

    /// La cle privee est-elle dans un coffre ?
    pub fn in_vault(&self) -> bool {
        matches!(self.signing, KeyHolder::Vault(_))
    }

    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        let signing = if path.exists() {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("cle serveur illisible '{}': {e}", path.display()))?;
            let bytes = hex::decode(text.trim())
                .map_err(|e| format!("cle serveur invalide '{}': {e}", path.display()))?;
            let seed: [u8; 32] = bytes
                .try_into()
                .map_err(|_| format!("cle serveur invalide '{}': 32 octets attendus", path.display()))?;
            SigningKey::from_bytes(&seed)
        } else {
            let key = crate::signing::generate_signing_key();
            write_private(path, &hex::encode(key.to_bytes()))?;
            key
        };
        let pub_path = public_key_path(path);
        let public = hex::encode(signing.verifying_key().to_bytes());
        std::fs::write(&pub_path, format!("{public}\n"))
            .map_err(|e| format!("ecriture de '{}' impossible: {e}", pub_path.display()))?;
        let past = load_past_keys(path, &public)?;
        Ok(ServerKey { signing: KeyHolder::Local(Box::new(signing)), path: Some(path.to_path_buf()), past })
    }

    pub fn past_keys(&self) -> &[PastKey] {
        &self.past
    }

    /// Verifie la signature d'un maillon de rang `seq` : cle actuelle, ou
    /// ancienne cle encore en service a ce rang.
    pub fn verify_audit(&self, seq: u64, message: &[u8], signature_hex: &str) -> bool {
        self.verify_hex(message, signature_hex)
            || self.past.iter().any(|p| seq < p.until_seq && verify_with(&p.key, message, signature_hex))
    }

    /// Comme `verify_audit`, pour un maillon qui annonce la cle qui l'a signe.
    pub fn verify_audit_by(&self, public_hex: &str, seq: u64, message: &[u8], signature_hex: &str) -> bool {
        if public_hex.eq_ignore_ascii_case(&self.public_hex()) {
            return self.verify_hex(message, signature_hex);
        }
        self.past.iter().any(|p| p.public_hex.eq_ignore_ascii_case(public_hex) && seq < p.until_seq && verify_with(&p.key, message, signature_hex))
    }

    /// Remplace la cle du serveur (2026-11-21). `at_seq` : longueur actuelle
    /// de la chaine -- les maillons a partir de ce rang seront signes par la
    /// nouvelle cle. Le passage de relais est signe par les DEUX cles et
    /// ajoute a `<cle>.rotations` ; l'ancienne cle privee est ecrasee, sa cle
    /// publique reste valable pour les maillons anterieurs. Renvoie la
    /// nouvelle cle. Le marqueur de chaine doit ensuite etre re-signe.
    pub fn rotate(&self, at_seq: u64) -> Result<ServerKey, String> {
        let Some(path) = &self.path else { return Err("cle ephemere : rien a remplacer".into()) };
        // Vers le coffre (2026-12-02) : le relais est signe par l'ancienne cle
        // et par le coffre ; le fichier de cle privee locale est ensuite efface.
        if let Some(cfg) = super::vault_signer::VaultConfig::from_env() {
            let cfg = cfg?;
            if self.in_vault() {
                return Err("la cle est deja dans le coffre : la rotation se fait dans Vault (nouvelle version), \
                            puis VOIDGUARD_VAULT_KEY_VERSION".into());
            }
            let vault = super::vault_signer::VaultSigner::connect(cfg.clone())?;
            let (old_hex, new_hex) = (self.public_hex(), hex::encode(vault.public.to_bytes()));
            let msg = rotation_message(&old_hex, &new_hex, at_seq);
            let record = serde_json::json!({
                "old": old_hex, "new": new_hex, "at_seq": at_seq,
                "sig_old": self.sign_hex(msg.as_bytes()),
                "sig_new": hex::encode(vault.try_sign(msg.as_bytes())?),
            });
            let rot = rotations_path(path);
            let mut text = if rot.exists() {
                std::fs::read_to_string(&rot).map_err(|e| format!("'{}' illisible: {e}", rot.display()))?
            } else {
                String::new()
            };
            text.push_str(&format!("{record}\n"));
            atomic_write(&rot, &text, false)?;
            // Effacer l'ancienne cle privee locale : ecrasee, puis supprimee.
            atomic_write(path, &"0".repeat(64), true)?;
            std::fs::remove_file(path).map_err(|e| format!("suppression de '{}' : {e}", path.display()))?;
            return ServerKey::from_vault(path, cfg);
        }
        let new = crate::signing::generate_signing_key();
        let (old_hex, new_hex) = (self.public_hex(), hex::encode(new.verifying_key().to_bytes()));
        let msg = rotation_message(&old_hex, &new_hex, at_seq);
        let record = serde_json::json!({
            "old": old_hex, "new": new_hex, "at_seq": at_seq,
            "sig_old": self.sign_hex(msg.as_bytes()),
            "sig_new": hex::encode(new.sign(msg.as_bytes()).to_bytes()),
        });
        let rot = rotations_path(path);
        let mut text = if rot.exists() {
            std::fs::read_to_string(&rot).map_err(|e| format!("'{}' illisible: {e}", rot.display()))?
        } else {
            String::new()
        };
        text.push_str(&format!("{record}\n"));
        atomic_write(&rot, &text, false)?;
        atomic_write(path, &hex::encode(new.to_bytes()), true)?;
        ServerKey::load_or_create(path)
    }

    fn verifying_key(&self) -> VerifyingKey {
        match &self.signing {
            KeyHolder::Local(k) => k.verifying_key(),
            KeyHolder::Vault(v) => v.public,
            KeyHolder::Public(k) => *k,
        }
    }

    pub fn public_hex(&self) -> String {
        hex::encode(self.verifying_key().to_bytes())
    }

    pub fn sign_hex(&self, message: &[u8]) -> String {
        match &self.signing {
            KeyHolder::Local(k) => hex::encode(k.sign(message).to_bytes()),
            KeyHolder::Vault(v) => hex::encode(v.sign(message)),
            // Jamais atteint : une cle publique seule ne sert qu'a verifier
            // (`--verify-replica`), elle n'est jamais donnee a un serveur.
            KeyHolder::Public(_) => panic!("cle publique seule : signature impossible"),
        }
    }

    pub fn verify_hex(&self, message: &[u8], signature_hex: &str) -> bool {
        let Some(bytes) = hex::decode(signature_hex).ok().and_then(|b| <[u8; 64]>::try_from(b).ok()) else {
            return false;
        };
        self.verifying_key().verify(message, &Signature::from_bytes(&bytes)).is_ok()
    }

    /// Marqueur de la chaine d'audit, stocke a cote de la cle
    /// (`<cle>.audit_since`) et SIGNE (2026-11-20) :
    /// - `since` : premier `seq` qui DOIT etre signe. Les maillons plus
    ///   anciens datent d'avant la signature et restent verifies par leurs
    ///   liens et leur contenu. Sans ce seuil signe, un attaquant qui
    ///   reecrit la base pourrait retirer toutes les signatures et faire
    ///   passer tout l'historique pour "ancien" ;
    /// - `head` : dernier maillon ecrit (seq, hash), mis a jour a chaque
    ///   ajout. Une chaine qui s'arrete AVANT ce maillon a perdu ses derniers
    ///   maillons : ni les liens ni les signatures ne le montrent, puisque
    ///   tout ce qui reste est intact.
    ///
    /// Lecture : `Ok(None)` si absent, `Err` si present mais falsifie ou
    /// illisible. Le format sans `head` (premiere version du marqueur) est
    /// encore accepte : il est complete au demarrage suivant.
    pub fn read_audit_marker(&self) -> Result<Option<AuditMarker>, String> {
        let Some(key_path) = &self.path else { return Ok(None) };
        let path = audit_since_path(key_path);
        if !path.exists() {
            return Ok(None);
        }
        let falsified = || format!(
            "marqueur '{}' falsifie ou illisible : impossible de verifier l'etendue de la chaine d'audit signee",
            path.display()
        );
        let text = std::fs::read_to_string(&path).map_err(|e| format!("marqueur '{}' illisible: {e}", path.display()))?;
        let field = |name: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{name}=")).map(|v| v.trim().to_string()));
        let since = field("since").and_then(|v| v.parse::<u64>().ok()).ok_or_else(falsified)?;
        let sig = field("signature").ok_or_else(falsified)?;
        let head = match (field("head_seq"), field("head_hash")) {
            (Some(seq), Some(hash)) => Some((seq.parse::<u64>().map_err(|_| falsified())?, hash)),
            (None, None) => None,
            _ => return Err(falsified()),
        };
        let marker = AuditMarker { since, head };
        // Sans dernier maillon : format actuel (chaine vide) OU premiere
        // version du marqueur, qui ne connaissait que le seuil.
        let valid = self.verify_hex(marker.message().as_bytes(), &sig)
            || (marker.head.is_none() && self.verify_hex(format!("{SINCE_VERSION}\nsince={since}").as_bytes(), &sig));
        if valid { Ok(Some(marker)) } else { Err(falsified()) }
    }

    /// Ecrit le marqueur (fichier temporaire puis renommage : jamais de
    /// marqueur a moitie ecrit). Sans effet pour une cle ephemere.
    pub fn write_audit_marker(&self, marker: &AuditMarker) -> Result<(), String> {
        let Some(key_path) = &self.path else { return Ok(()) };
        let path = audit_since_path(key_path);
        let mut body = format!("since={}\n", marker.since);
        if let Some((seq, hash)) = &marker.head {
            body.push_str(&format!("head_seq={seq}\nhead_hash={hash}\n"));
        }
        body.push_str(&format!("signature={}\n", self.sign_hex(marker.message().as_bytes())));
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        std::fs::write(&tmp, body).map_err(|e| format!("ecriture de '{}' impossible: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("ecriture de '{}' impossible: {e}", path.display()))
    }

    /// Au demarrage : lit le marqueur, ou le cree. `chain_len` et `last` :
    /// la chaine telle que chargee ; `has_signed_entries` : la base contient
    /// deja au moins un maillon signe. Renvoie le marqueur a utiliser pour la
    /// verification d'integrite (son `head` est celui d'AVANT ce demarrage).
    ///
    /// Marqueur absent alors que la base contient des maillons signes : il a
    /// ete supprime (pour effacer le seuil ou le dernier maillon) -> erreur.
    pub fn init_audit_marker(&self, chain_len: u64, last: Option<(u64, String)>, has_signed_entries: bool) -> Result<AuditMarker, String> {
        if self.path.is_none() {
            return Ok(AuditMarker { since: chain_len, head: None });
        }
        match self.read_audit_marker()? {
            // Base VIDE alors que le marqueur connait des maillons : la base a
            // ete supprimee ou reinitialisee (AGENTS.md la dit supprimable).
            // On repart d'un marqueur neuf, avec une alerte. Ce n'est pas une
            // falsification silencieuse : l'historique entier a disparu, ce
            // qui se voit, et rien ne peut y etre remis sans la cle (tout
            // maillon a partir de seq=0 doit etre signe).
            Some(marker) if chain_len == 0 && marker.head.is_some() => {
                eprintln!(
                    "[VOIDGUARD-Native Server] ⚠️  historique d'audit VIDE alors que seq={} avait ete ecrit : base supprimee ou reinitialisee. Nouveau depart signe depuis seq=0.",
                    marker.head.as_ref().map(|h| h.0).unwrap_or(0)
                );
                let fresh = AuditMarker { since: 0, head: None };
                self.write_audit_marker(&fresh)?;
                Ok(fresh)
            }
            Some(marker) => {
                if marker.head.is_none() {
                    // Premiere version du marqueur (sans dernier maillon) :
                    // complete avec la chaine actuelle, une seule fois.
                    self.write_audit_marker(&AuditMarker { since: marker.since, head: last })?;
                }
                Ok(marker)
            }
            None if has_signed_entries => Err(
                "marqueur de la chaine d'audit absent alors que la base contient des maillons signes -- supprime ? demarrage refuse".to_string(),
            ),
            None => {
                let marker = AuditMarker { since: chain_len, head: last };
                self.write_audit_marker(&marker)?;
                Ok(AuditMarker { since: chain_len, head: None })
            }
        }
    }
}

/// Contenu signe du marqueur de chaine (`ServerKey::read_audit_marker`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditMarker {
    pub since: u64,
    /// Dernier maillon ecrit : (seq, hash).
    pub head: Option<(u64, String)>,
}

impl AuditMarker {
    fn message(&self) -> String {
        match &self.head {
            Some((seq, hash)) => format!("{MARKER_VERSION}\nsince={}\nhead_seq={seq}\nhead_hash={hash}", self.since),
            None => format!("{MARKER_VERSION}\nsince={}\nhead=none", self.since),
        }
    }
}

pub fn audit_since_path(key_path: &Path) -> PathBuf {
    let mut p = key_path.as_os_str().to_owned();
    p.push(".audit_since");
    PathBuf::from(p)
}

/// Message canonique signe pour un maillon de la chaine d'audit : tous les
/// champs persistes dans `audit_trail`. Modifier le contenu d'un message
/// change son hash, donc ce message : la signature ne tient plus, meme si
/// l'attaquant recalcule tous les hash.
pub fn audit_message(seq: u64, hash: &str, parent_hash: &str, sender: &str, receiver: &str, purpose: &str) -> String {
    audit_message_version(AUDIT_VERSION_V2, seq, hash, parent_hash, sender, receiver, purpose)
}

/// Message d'un maillon ancien (hash version 1), pour le verifier.
pub fn audit_message_v1(seq: u64, hash: &str, parent_hash: &str, sender: &str, receiver: &str, purpose: &str) -> String {
    audit_message_version(AUDIT_VERSION, seq, hash, parent_hash, sender, receiver, purpose)
}

fn audit_message_version(version: &str, seq: u64, hash: &str, parent_hash: &str, sender: &str, receiver: &str, purpose: &str) -> String {
    format!("{version}\nseq={seq}\nhash={hash}\nparent_hash={parent_hash}\nsender={sender}\nreceiver={receiver}\npurpose={purpose}")
}

/// Supprime les fichiers de cle crees a cote d'une base (`for_data_path`) :
/// pour les tests et exemples qui jettent leur base temporaire, afin de ne
/// pas laisser de cles privees derriere eux.
pub fn remove_key_files(data_path: &str) {
    for suffix in [".server_key", ".server_key.pub", ".server_key.audit_since", ".server_key.audit_since.tmp",
                   ".server_key.rotations", ".server_key.rotations.tmp", ".server_key.tmp"] {
        let _ = std::fs::remove_file(format!("{data_path}{suffix}"));
    }
}

pub fn public_key_path(key_path: &Path) -> PathBuf {
    let mut p = key_path.as_os_str().to_owned();
    p.push(".pub");
    PathBuf::from(p)
}

/// Fichier temporaire puis renommage ; `private` : droits 0600.
fn atomic_write(path: &Path, content: &str, private: bool) -> Result<(), String> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut f = opts.open(&tmp).map_err(|e| format!("ecriture de '{}' impossible: {e}", tmp.display()))?;
    f.write_all(content.as_bytes()).map_err(|e| format!("ecriture de '{}' impossible: {e}", tmp.display()))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| format!("ecriture de '{}' impossible: {e}", path.display()))
}

fn write_private(path: &Path, content: &str) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("creation de la cle serveur '{}' impossible: {e}", path.display()))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("ecriture de la cle serveur '{}' impossible: {e}", path.display()))
}

/// Contenu d'un jeton d'autorisation (tout ce que la signature couvre).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    pub agent: String,
    pub action: String,
    pub request_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub audit_hash: String,
    /// Montant autorise (2026-11-21), si la demande en portait un : le
    /// systeme vise doit executer CE montant, pas un autre.
    pub amount: Option<String>,
    /// Cle publique Ed25519 de l'agent (2026-12-02), si la demande portait
    /// `bind_key=true`. Le jeton ne vaut alors qu'avec une PREUVE signee par
    /// cette cle (`proof_message`) : un jeton intercepte sur le lien ne sert
    /// plus a celui qui l'a intercepte.
    pub agent_key: Option<String>,
    /// Empreinte des arguments exacts (2026-12-05) : sha256 hex de leur JSON
    /// canonique (spec 7.8). Le systeme vise n'execute qu'avec CES arguments.
    /// Sans elle, un jeton pour `refund_order` (80, commande 42) valait aussi
    /// pour la commande 43 : « substitution entre autorisation et execution ».
    pub args_sha256: Option<String>,
    /// Version de la politique qui a accorde le jeton (2026-12-05, spec 7.3) :
    /// empreinte des regles, faits, roles et groupes qui ont compte. La
    /// verification en direct (`token_status`) repond `policy_changed` si elle
    /// a change depuis : une regle plus stricte arrete aussi les jetons deja
    /// delivres, sans attendre leur expiration.
    pub policy_hash: Option<String>,
    /// Mandat cite par la demande (2026-12-05, spec 7.9), et l'auteur de sa
    /// racine : l'humain dont c'est l'intention, ou l'agent qui a delegue.
    pub mandate: Option<String>,
    pub on_behalf_of: Option<String>,
}

/// Message de preuve de possession (2026-12-02) : l'agent le signe avec SA
/// cle pour presenter un jeton lie (`agent_key`). `body_sha256` : sha256 hex
/// du corps de la requete envoyee au systeme vise.
///
/// Version 2 (2026-12-05) : la preuve couvre aussi `issued_at` et
/// `expires_at`, donc CE jeton-la et pas un autre. En version 1, un jeton
/// redelivre pour la meme demande (meme agent, request_id et audit_hash)
/// etait valide avec l'ancienne preuve capturee.
pub fn proof_message(auth: &Authorization, body_sha256: &str) -> String {
    format!("{PROOF_VERSION}\nagent={}\nrequest_id={}\naudit_hash={}\nissued_at={}\nexpires_at={}\nbody_sha256={body_sha256}",
            auth.agent, auth.request_id, auth.audit_hash, auth.issued_at, auth.expires_at)
}

/// Verifie la preuve de possession d'un jeton lie. Un jeton sans
/// `agent_key` n'a rien a prouver (Ok) ; `require` le refuse alors.
pub fn verify_proof(auth: &Authorization, proof_hex: Option<&str>, body: &[u8], require: bool) -> Result<(), AuthzError> {
    use sha2::{Digest, Sha256};
    let Some(key_hex) = auth.agent_key.as_deref() else {
        return if require { Err(AuthzError::UnboundToken) } else { Ok(()) };
    };
    let proof = proof_hex.ok_or(AuthzError::ProofRequired)?;
    let key: [u8; 32] = hex::decode(key_hex).ok().and_then(|b| b.try_into().ok()).ok_or(AuthzError::BadProof)?;
    let sig: [u8; 64] = hex::decode(proof).ok().and_then(|b| b.try_into().ok()).ok_or(AuthzError::BadProof)?;
    let msg = proof_message(auth, &hex::encode(Sha256::digest(body)));
    VerifyingKey::from_bytes(&key).map_err(|_| AuthzError::BadProof)?
        .verify(msg.as_bytes(), &Signature::from_bytes(&sig))
        .map_err(|_| AuthzError::BadProof)
}

/// Montant sous forme decimale exacte (2026-12-02) : (negatif, chiffres
/// entiers sans zero de tete, chiffres decimaux sans zero final). Avant, les
/// montants etaient compares en virgule flottante : au-dela de 2^53, deux
/// montants differents pouvaient etre egaux.
pub fn decimal(s: &str) -> Option<(bool, String, String)> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') { Some(r) => (true, r), None => (false, s.strip_prefix('+').unwrap_or(s)) };
    let (mant, exp) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], s[i + 1..].parse::<i64>().ok().filter(|e| e.abs() <= 400)?),
        None => (s, 0),
    };
    let (int, frac) = mant.split_once('.').unwrap_or((mant, ""));
    if (int.is_empty() && frac.is_empty()) || !int.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let digits = format!("{int}{frac}");
    let point = int.len() as i64 + exp;
    let (i, f) = if point <= 0 {
        (String::new(), format!("{}{digits}", "0".repeat((-point) as usize)))
    } else if point as usize >= digits.len() {
        (format!("{digits}{}", "0".repeat(point as usize - digits.len())), String::new())
    } else {
        (digits[..point as usize].to_string(), digits[point as usize..].to_string())
    };
    let i = i.trim_start_matches('0').to_string();
    let f = f.trim_end_matches('0').to_string();
    let neg = neg && !(i.is_empty() && f.is_empty());
    Some((neg, i, f))
}

impl Authorization {
    /// Message canonique signe. Une ligne par champ, ordre fixe : aucun
    /// champ ne peut contenir de saut de ligne (valeurs du wire VOIDGUARD).
    pub fn message(&self) -> String {
        format!(
            "{AUTHZ_VERSION}\nagent={}\naction={}\nrequest_id={}\nissued_at={}\nexpires_at={}\naudit_hash={}",
            self.agent, self.action, self.request_id, self.issued_at, self.expires_at, self.audit_hash
        ) + &self.amount.as_deref().map(|a| format!("\namount={a}")).unwrap_or_default()
          + &self.agent_key.as_deref().map(|k| format!("\nagent_key={k}")).unwrap_or_default()
          + &self.args_sha256.as_deref().map(|h| format!("\nargs_sha256={h}")).unwrap_or_default()
          + &self.policy_hash.as_deref().map(|h| format!("\npolicy_hash={h}")).unwrap_or_default()
          + &self.mandate.as_deref().map(|m| format!("\nmandate={m}")).unwrap_or_default()
          + &self.on_behalf_of.as_deref().map(|o| format!("\non_behalf_of={o}")).unwrap_or_default()
    }
}

/// Pourquoi un jeton est refuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthzError {
    BadKey,
    BadSignature,
    WrongAction,
    WrongAgent,
    Expired,
    NotYetValid,
    /// Le montant execute n'est pas celui du jeton (2026-11-25).
    WrongAmount,
    /// Jeton lie a la cle de l'agent, presente sans preuve (2026-12-02).
    ProofRequired,
    /// Preuve illisible, ou pas signee par la cle de l'agent (2026-12-02).
    BadProof,
    /// Le systeme vise exige des jetons lies ; celui-ci ne l'est pas.
    UnboundToken,
    /// (agent, request_id) deja execute (`UsedTokens`, 2026-12-05).
    AlreadyUsed,
    /// Arguments executes differents de ceux du jeton (2026-12-05).
    WrongArgs,
    /// Le systeme vise exige des jetons lies aux arguments ; celui-ci ne l'est pas.
    UnboundArgs,
}

/// Vrai si `h` est une empreinte sha256 hex minuscule (64 caracteres).
pub fn is_sha256_hex(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Verifie que les arguments REELLEMENT executes sont ceux du jeton
/// (2026-12-05). `executed_args_sha256` : sha256 hex du JSON canonique des
/// arguments que le systeme vise va executer (spec 7.8). A appeler apres
/// `verify_authorization`. `require` : refuser un jeton sans `args_sha256`.
pub fn verify_args(auth: &Authorization, executed_args_sha256: Option<&str>, require: bool) -> Result<(), AuthzError> {
    match (auth.args_sha256.as_deref(), executed_args_sha256) {
        (Some(t), Some(e)) if t == e => Ok(()),
        (Some(_), _) => Err(AuthzError::WrongArgs),
        (None, _) if require => Err(AuthzError::UnboundArgs),
        (None, _) => Ok(()),
    }
}

/// Registre d'usage unique pour un systeme vise ecrit en Rust (2026-12-05),
/// comme celui de `voidguard_guard.VoidguardGuard` : cle (agent, request_id), les
/// jetons expires sont oublies. A appeler APRES `verify_authorization` et
/// AVANT d'executer. Il ne vit qu'en memoire, dans ce processus : pour un
/// usage unique partage entre plusieurs systemes, ou qui survit a un
/// redemarrage, demander `token_status` avec `consume=true` au serveur.
#[derive(Debug, Default)]
pub struct UsedTokens {
    used: std::collections::HashMap<(String, String), u64>,
}

impl UsedTokens {
    pub fn new() -> Self {
        Self::default()
    }

    /// Marque le jeton utilise ; `AlreadyUsed` s'il l'etait deja.
    pub fn consume(&mut self, auth: &Authorization, now: u64, skew: u64) -> Result<(), AuthzError> {
        if self.used.len() > 10_000 {
            self.used.retain(|_, exp| *exp + skew >= now);
        }
        let key = (auth.agent.clone(), auth.request_id.clone());
        if self.used.contains_key(&key) {
            return Err(AuthzError::AlreadyUsed);
        }
        self.used.insert(key, auth.expires_at);
        Ok(())
    }
}

/// Verification cote systeme vise. `now` : secondes unix ; `skew` : tolerance
/// d'horloge. Ne verifie PAS le rejeu : au systeme vise de refuser un
/// `request_id` deja utilise (voir `voidguard_guard.py`).
///
/// `executed_amount` (2026-11-25) : le montant que le systeme vise va
/// REELLEMENT executer. Meme regle que `VoidguardGuard.check` : si le jeton ou
/// l'execution porte un montant, les deux doivent exister et etre egaux
/// (comparaison numerique). Avant, cette fonction ne regardait pas le
/// montant : un systeme en Rust aurait execute 8000 avec un jeton de 80
/// (trouve en ecrivant la specification de conformite v1).
// API publique stable (spec de conformite v1, appelee telle quelle par les
// systemes cibles en Rust) : chaque argument est un champ verifie du jeton.
#[allow(clippy::too_many_arguments)]
pub fn verify_authorization(
    server_public_hex: &str,
    auth: &Authorization,
    signature_hex: &str,
    expected_action: &str,
    expected_agent: Option<&str>,
    executed_amount: Option<&str>,
    now: u64,
    skew: u64,
) -> Result<(), AuthzError> {
    let key_bytes: [u8; 32] = hex::decode(server_public_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(AuthzError::BadKey)?;
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| AuthzError::BadKey)?;
    let sig_bytes: [u8; 64] = hex::decode(signature_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(AuthzError::BadSignature)?;
    key.verify(auth.message().as_bytes(), &Signature::from_bytes(&sig_bytes))
        .map_err(|_| AuthzError::BadSignature)?;
    if auth.action != expected_action {
        return Err(AuthzError::WrongAction);
    }
    if expected_agent.is_some_and(|a| a != auth.agent) {
        return Err(AuthzError::WrongAgent);
    }
    if executed_amount.is_some() || auth.amount.is_some() {
        match (executed_amount.and_then(decimal), auth.amount.as_deref().and_then(decimal)) {
            (Some(a), Some(b)) if a == b => {}
            _ => return Err(AuthzError::WrongAmount),
        }
    }
    if auth.issued_at > now + skew {
        return Err(AuthzError::NotYetValid);
    }
    if now > auth.expires_at + skew {
        return Err(AuthzError::Expired);
    }
    Ok(())
}

/// Duree de validite d'un jeton (`VOIDGUARD_AUTHZ_TTL_SECS`, defaut 60 s).
pub fn ttl_from_env() -> u64 {
    std::env::var("VOIDGUARD_AUTHZ_TTL_SECS").ok().and_then(|v| v.parse().ok()).filter(|&t| t > 0).unwrap_or(60)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> Authorization {
        Authorization {
            agent: "bot".into(),
            action: "wipe_db".into(),
            request_id: "r1".into(),
            issued_at: 1000,
            expires_at: 1060,
            audit_hash: "sha256:abc".into(),
            amount: None,
            agent_key: None,
            args_sha256: None,
            policy_hash: None,
            mandate: None,
            on_behalf_of: None,
        }
    }

    #[test]
    fn a_token_bound_to_arguments_runs_only_with_those_arguments() {
        let h42 = "a".repeat(64);
        let h43 = "b".repeat(64);
        let a = Authorization { args_sha256: Some(h42.clone()), ..auth() };
        assert!(a.message().ends_with(&format!("\nargs_sha256={h42}")));
        assert_eq!(verify_args(&a, Some(&h42), true), Ok(()));
        assert_eq!(verify_args(&a, Some(&h43), false), Err(AuthzError::WrongArgs));
        assert_eq!(verify_args(&a, None, false), Err(AuthzError::WrongArgs));
        assert_eq!(verify_args(&auth(), None, true), Err(AuthzError::UnboundArgs));
        assert_eq!(verify_args(&auth(), Some(&h43), false), Ok(()));
        assert!(is_sha256_hex(&h42) && !is_sha256_hex("ABC") && !is_sha256_hex(&"A".repeat(64)));
    }

    #[test]
    fn amounts_are_compared_exactly() {
        assert_eq!(decimal("80"), decimal("80.0"));
        assert_eq!(decimal("8e1"), decimal("80"));
        assert_eq!(decimal("0.5"), decimal(".50"));
        assert_eq!(decimal("-0"), decimal("0"));
        assert_ne!(decimal("9007199254740993"), decimal("9007199254740992"));
        assert_ne!(decimal("80.0000000000000001"), decimal("80"));
        assert_eq!(decimal("abc"), None);
        assert_eq!(decimal("1e999"), None);
    }

    #[test]
    fn used_tokens_refuse_a_second_use_and_proof_covers_this_token_only() {
        let a = auth();
        let mut used = UsedTokens::new();
        assert_eq!(used.consume(&a, 150, 5), Ok(()));
        assert_eq!(used.consume(&a, 151, 5), Err(AuthzError::AlreadyUsed));
        let mut other = a.clone();
        other.request_id = "r2".into();
        assert_eq!(used.consume(&other, 151, 5), Ok(()));
        // Preuve v2 : un jeton redelivre (autres dates) n'accepte pas l'ancienne preuve.
        use ed25519_dalek::Signer;
        use sha2::{Digest, Sha256};
        let agent = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let mut bound = a.clone();
        bound.agent_key = Some(hex::encode(agent.verifying_key().to_bytes()));
        let body = b"{}";
        let proof = hex::encode(agent.sign(proof_message(&bound, &hex::encode(Sha256::digest(body))).as_bytes()).to_bytes());
        assert_eq!(verify_proof(&bound, Some(&proof), body, false), Ok(()));
        let mut reissued = bound.clone();
        reissued.issued_at += 9;
        reissued.expires_at += 9;
        assert_eq!(verify_proof(&reissued, Some(&proof), body, false), Err(AuthzError::BadProof));
    }

    #[test]
    fn a_bound_token_needs_a_proof_from_the_agent_key() {
        use ed25519_dalek::Signer;
        use sha2::{Digest, Sha256};
        let agent = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let a = Authorization { agent_key: Some(hex::encode(agent.verifying_key().to_bytes())), ..auth() };
        assert!(a.message().ends_with(&format!("\nagent_key={}", hex::encode(agent.verifying_key().to_bytes()))));
        let body = b"{\"operation\":\"wipe\"}";
        let proof = hex::encode(agent.sign(proof_message(&a, &hex::encode(Sha256::digest(body))).as_bytes()).to_bytes());
        assert_eq!(verify_proof(&a, Some(&proof), body, true), Ok(()));
        assert_eq!(verify_proof(&a, None, body, false), Err(AuthzError::ProofRequired));
        assert_eq!(verify_proof(&a, Some(&proof), b"autre corps", false), Err(AuthzError::BadProof));
        let thief = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let stolen = hex::encode(thief.sign(proof_message(&a, &hex::encode(Sha256::digest(body))).as_bytes()).to_bytes());
        assert_eq!(verify_proof(&a, Some(&stolen), body, false), Err(AuthzError::BadProof));
        assert_eq!(verify_proof(&auth(), None, body, false), Ok(()));
        assert_eq!(verify_proof(&auth(), None, body, true), Err(AuthzError::UnboundToken));
    }

    #[test]
    fn valid_token_verifies_and_every_field_is_covered() {
        let k = ServerKey::ephemeral();
        let a = auth();
        let sig = k.sign_hex(a.message().as_bytes());
        assert_eq!(verify_authorization(&k.public_hex(), &a, &sig, "wipe_db", Some("bot"), None, 1010, 0), Ok(()));
        // Toute modification d'un champ casse la signature.
        for forged in [
            Authorization { agent: "eve".into(), ..auth() },
            Authorization { request_id: "r2".into(), ..auth() },
            Authorization { expires_at: 9999, ..auth() },
            Authorization { audit_hash: "sha256:zzz".into(), ..auth() },
        ] {
            assert_eq!(
                verify_authorization(&k.public_hex(), &forged, &sig, &forged.action, None, None, 1010, 0),
                Err(AuthzError::BadSignature)
            );
        }
    }

    #[test]
    fn wrong_key_action_agent_or_time_is_refused() {
        let k = ServerKey::ephemeral();
        let a = auth();
        let sig = k.sign_hex(a.message().as_bytes());
        let other = ServerKey::ephemeral().public_hex();
        assert_eq!(verify_authorization(&other, &a, &sig, "wipe_db", None, None, 1010, 0), Err(AuthzError::BadSignature));
        assert_eq!(verify_authorization("zz", &a, &sig, "wipe_db", None, None, 1010, 0), Err(AuthzError::BadKey));
        assert_eq!(verify_authorization(&k.public_hex(), &a, &sig, "drop_table", None, None, 1010, 0), Err(AuthzError::WrongAction));
        assert_eq!(verify_authorization(&k.public_hex(), &a, &sig, "wipe_db", Some("eve"), None, 1010, 0), Err(AuthzError::WrongAgent));
        assert_eq!(verify_authorization(&k.public_hex(), &a, &sig, "wipe_db", None, None, 1061, 0), Err(AuthzError::Expired));
        assert_eq!(verify_authorization(&k.public_hex(), &a, &sig, "wipe_db", None, None, 990, 5), Err(AuthzError::NotYetValid));
    }

    #[test]
    fn executed_amount_must_match_the_token() {
        let k = ServerKey::ephemeral();
        let a = Authorization { action: "refund_order".into(), amount: Some("80".into()), ..auth() };
        let sig = k.sign_hex(a.message().as_bytes());
        let v = |amt| verify_authorization(&k.public_hex(), &a, &sig, "refund_order", None, amt, 1010, 0);
        assert_eq!(v(Some("80")), Ok(()));
        assert_eq!(v(Some("80.0")), Ok(()));
        assert_eq!(v(Some("8000")), Err(AuthzError::WrongAmount));
        assert_eq!(v(None), Err(AuthzError::WrongAmount));
        // Jeton sans montant, execution avec un montant : refuse aussi.
        let b = auth();
        let sig_b = k.sign_hex(b.message().as_bytes());
        assert_eq!(verify_authorization(&k.public_hex(), &b, &sig_b, "wipe_db", None, Some("5"), 1010, 0),
                   Err(AuthzError::WrongAmount));
    }

    #[test]
    fn rotation_keeps_old_links_valid_only_before_the_switch() {
        let dir = std::env::temp_dir().join(format!("voidguard_rot_{}_{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k");
        let k1 = ServerKey::load_or_create(&path).unwrap();
        let m = b"maillon";
        let old_sig = k1.sign_hex(m);
        let k2 = k1.rotate(10).unwrap();
        assert_ne!(k1.public_hex(), k2.public_hex());
        // Rechargee depuis le disque : la lignee est reconstruite.
        let k2 = ServerKey::load_or_create(&path).unwrap();
        assert_eq!(k2.past_keys().len(), 1);
        assert!(k2.verify_audit(9, m, &old_sig), "ancien maillon, ancienne cle : valide");
        assert!(!k2.verify_audit(10, m, &old_sig), "maillon recent signe avec l'ancienne cle : refuse");
        assert!(k2.verify_audit(10, m, &k2.sign_hex(m)));
        // Deuxieme rotation : les deux anciennes cles restent bornees.
        let k3 = k2.rotate(20).unwrap();
        assert_eq!(k3.past_keys().iter().map(|p| p.until_seq).collect::<Vec<_>>(), [20, 10]);
        assert!(k3.verify_audit(5, m, &old_sig) && !k3.verify_audit(15, m, &old_sig));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Lignee falsifiee : chargement refuse.
        let rot = rotations_path(&path);
        let tampered = std::fs::read_to_string(&rot).unwrap().replace("\"at_seq\":10", "\"at_seq\":99");
        std::fs::write(&rot, tampered).unwrap();
        assert!(ServerKey::load_or_create(&path).err().unwrap().contains("falsifie"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn key_file_is_reused_and_public_key_published() {
        let dir = std::env::temp_dir().join(format!("voidguard_srvkey_{}_{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k");
        let a = ServerKey::load_or_create(&path).unwrap();
        let b = ServerKey::load_or_create(&path).unwrap();
        assert_eq!(a.public_hex(), b.public_hex());
        assert_eq!(std::fs::read_to_string(public_key_path(&path)).unwrap().trim(), a.public_hex());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
