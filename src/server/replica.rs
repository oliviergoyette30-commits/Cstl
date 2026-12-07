//! src/server/replica.rs -- replique de secours verifiee (2026-12-05).
//!
//! Un serveur VOIDGUARD est un seul processus. Pour reprendre vite apres une
//! panne, une machine de secours garde une copie de la base, VERIFIEE :
//!
//! 1. le primaire donne une copie coherente (`GET /v1/replica/snapshot`,
//!    jeton REST) : la base (`VACUUM INTO`) et, pris sous le meme verrou, le
//!    marqueur signe de la chaine et les passages de relais de cle ;
//! 2. la replique la verifie avec la seule cle PUBLIQUE du serveur
//!    (`voidguard_parser --verify-replica <base>`) : liens, contenus, signature
//!    de chaque maillon, marqueur ; et, avec `--expect seq:hash`, que la
//!    nouvelle copie prolonge celle d'avant (ni retour en arriere, ni
//!    historique divergent) ;
//! 3. la bascule : la cle privee du serveur (copiee hors bande, ou le
//!    coffre Vault Transit) et `voidguard_parser` lance dans le dossier de la
//!    replique, qui reverifie tout au demarrage.
//!
//! Limite honnete : ce n'est pas une haute disponibilite active-active. Les
//! decisions prises depuis la derniere copie sont perdues a la bascule
//! (perte maximale = intervalle de copie), et la bascule est une decision
//! humaine ou d'un superviseur, pas un consensus.

use std::path::Path;

use serde_json::json;

use crate::adn_store::AdnStore;
use crate::server::server_key::ServerKey;

/// Resultat de la verification d'une copie.
pub struct ReplicaReport {
    pub entries: usize,
    pub head: Option<(u64, String)>,
    pub signatures: usize,
    pub problems: Vec<String>,
}

impl ReplicaReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }

    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "ok": self.ok(),
            "entries": self.entries,
            "head_seq": self.head.as_ref().map(|h| h.0),
            "head_hash": self.head.as_ref().map(|h| h.1.clone()),
            "signatures_verified": self.signatures,
            "problems": self.problems,
        })
    }
}

/// Verifie la base `db_path` (fichiers `<db>.server_key.audit_since` et
/// `<db>.server_key.rotations` a cote) avec la cle publique `public_hex`.
/// `expect` : un maillon (seq, hash) de la copie precedente, qui doit s'y
/// trouver a l'identique.
pub fn verify(db_path: &str, public_hex: &str, expect: Option<(u64, String)>) -> Result<ReplicaReport, String> {
    if !Path::new(db_path).exists() {
        return Err(format!("base '{db_path}' absente"));
    }
    let key_path = std::path::PathBuf::from(format!("{db_path}.server_key"));
    let key = std::sync::Arc::new(ServerKey::public_only(&key_path, public_hex)?);
    let mut store = AdnStore::open(db_path).map_err(|e| format!("base '{db_path}' illisible : {e}"))?;
    let chain = store.load_chain().map_err(|e| format!("chaine d'audit illisible : {e}"))?;
    let has_signed = store.has_signed_audit_entries().map_err(|e| e.to_string())?;
    let mut problems = Vec::new();
    let marker = match key.read_audit_marker()? {
        Some(m) => m,
        None if has_signed => return Err("marqueur de la chaine absent alors que la base contient des maillons signes".into()),
        None => crate::server::server_key::AuditMarker { since: chain.entries.len() as u64, head: None },
    };
    store.set_audit_signer(key, marker);
    let integrity = store.verify_integrity(&chain).map_err(|e| e.to_string())?;
    problems.extend(integrity.problems);
    if let Some((seq, hash)) = &expect {
        match chain.entries.iter().find(|e| e.seq == *seq) {
            Some(e) if &e.hash == hash => {}
            Some(_) => problems.push(format!("seq={seq} : maillon different de la copie precedente -- historique divergent")),
            None => problems.push(format!(
                "copie plus ancienne que la precedente : seq={seq} absent (la chaine s'arrete a {}) -- retour en arriere",
                chain.entries.last().map(|e| e.seq.to_string()).unwrap_or_else(|| "(vide)".into())
            )),
        }
    }
    Ok(ReplicaReport {
        entries: chain.entries.len(),
        head: chain.entries.last().map(|e| (e.seq, e.hash.clone())),
        signatures: integrity.signature_verified,
        problems,
    })
}

/// `voidguard_parser --verify-replica <base> [--expect seq:hash]`, cle publique
/// dans `VOIDGUARD_SERVER_PUBLIC_KEY`. Ecrit le rapport JSON sur la sortie
/// standard ; code de sortie 0 si la copie est saine, 1 sinon.
pub fn cli(args: &[String]) -> i32 {
    let value_after = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned();
    let Some(db) = value_after("--verify-replica") else {
        eprintln!("usage : voidguard_parser --verify-replica <base> [--expect seq:hash]  (VOIDGUARD_SERVER_PUBLIC_KEY requis)");
        return 2;
    };
    let Some(public) = std::env::var("VOIDGUARD_SERVER_PUBLIC_KEY").ok().filter(|v| !v.trim().is_empty()) else {
        eprintln!("VOIDGUARD_SERVER_PUBLIC_KEY requis : la cle publique du primaire, recue hors bande");
        return 2;
    };
    let expect = match value_after("--expect") {
        None => None,
        Some(v) => match v.split_once(':').and_then(|(s, h)| s.parse::<u64>().ok().map(|s| (s, h.to_string()))) {
            Some(x) => Some(x),
            None => {
                eprintln!("--expect attend seq:hash");
                return 2;
            }
        },
    };
    match verify(&db, &public, expect) {
        Ok(report) => {
            println!("{}", report.to_json());
            if report.ok() { 0 } else { 1 }
        }
        Err(e) => {
            println!("{}", json!({"ok": false, "problems": [e]}));
            1
        }
    }
}
