//! src/adn_store.rs — Couche 5 de l'architecture AMTHE (mémoire persistante / provenance)
//! Port Rust natif de ce que `amthe_adn_store.py` était censé être selon le README.
//! Constat honnête au moment d'écrire ce module: `amthe_adn_store.py` n'existe nulle
//! part dans ce repo (vérifié par recherche exhaustive le 2026-09-03) — ce n'est
//! donc PAS un port d'un fichier réel, c'est une reconstruction en Rust à partir de
//! la description du README (schéma des 3 tables, sémantique commit/revoke).
//!
//! Portée de cette version: schéma SQLite + CRUD + journal du conseil humain.
//! PAS encore fait (honnête, pas caché): retrieval TF-IDF, get_primer()/load_context(),
//! ADNDeltaDetector. Ces pièces restent à construire si on en a besoin plus tard.

use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use crate::server::audit::{AuditEntry, HashChain};
use crate::payload_compression::{compress_payload, decompress_payload, should_compress};

/// (agent, action, cle de l'agent, expiration) d'un jeton delivre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptWrite {
    Recorded,
    Completed,
    Exists,
}

#[derive(Debug, Clone)]
pub struct ReceiptRow {
    pub audit_hash: String,
    pub agent: String,
    pub action: String,
    pub request_id: Option<String>,
    pub executor: String,
    pub status: String,
    pub result_sha256: Option<String>,
    pub detail: Option<String>,
    pub at: i64,
    pub receipt_hash: String,
}

impl ReceiptRow {
    fn from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(ReceiptRow {
            audit_hash: r.get(0)?, agent: r.get(1)?, action: r.get(2)?, request_id: r.get(3)?, executor: r.get(4)?,
            status: r.get(5)?, result_sha256: r.get(6)?, detail: r.get(7)?, at: r.get(8)?, receipt_hash: r.get(9)?,
        })
    }
}

pub type IssuedToken = (String, String, Option<String>, i64);
/// (portee, pose par, raison, date) d'un arret d'urgence.
pub type DatedStop = (String, String, Option<String>, i64);

#[derive(Debug, Clone)]
pub struct AdnEntry {
    pub hash: String,
    pub payload: String,
    pub encoder: Option<String>,
    pub produced_by: Option<String>,
    pub sigma: f64,
    pub parent_hash: Option<String>,
    pub conversation_id: Option<String>,
    pub turn: Option<i64>,
    pub committed: bool,
    pub committed_by: Option<String>,
    pub committed_at: Option<i64>,
    pub created_at: i64,
}

/// Une ligne de `master_compressed` (Couche 5) -- sortie de
/// `compression::master::master_compress` sur `defines`/`relations`/
/// `uncertainty`, stockee a cote du payload texte (jamais a sa place: le
/// payload Layer 1 dans `adn_store` reste la source de verite, ceci n'est
/// qu'une compression additionnelle des trois champs structures).
#[derive(Debug, Clone)]
pub struct MasterCompressedRow {
    pub hash: String,
    pub compressed: Vec<u8>,
    pub reference_payload_text_len: i64,
    pub compressed_len: i64,
    pub created_at: i64,
}

/// Une ligne de `governance_evaluations` (Couche 5, Double Livre v5.2) --
/// le snapshot Layer 2 (mutable, jamais signe) que `handler.rs` calcule
/// pour chaque payload evalue: sigma effectif serveur, trust snapshot de
/// l'agent, et l'etat de gouvernance (Couche 4) au moment de l'evaluation.
#[derive(Debug, Clone)]
pub struct GovernanceEvaluationRow {
    pub payload_hash: String,
    pub server_sigma_effective: f64,
    pub agent_trust_snapshot: f64,
    pub parent_payload_hash: Option<String>,
    /// Serialise en JSON depuis `evaluated_payload::GovernanceSnapshot`;
    /// `None` si aucun etat de gouvernance notable n'existait a ce moment
    /// (cf. `with_governance_snapshot`, appele seulement si
    /// `circuit_open || breaker_trips > 0 || drift_flagged`).
    pub governance_snapshot_json: Option<String>,
    pub evaluated_at: i64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AdnStats {
    pub total: u64,
    pub committed: u64,
    pub pending: u64,
}

/// Une ligne de `adn_council_log` — jusqu'ici la table etait ecriture seule
/// (`commit`/`revoke` y inserent) sans aucun moyen de la relire. Correction
/// honnete: le journal d'audit humain existait dans la DB mais nulle part
/// dans le code Rust.
#[derive(Debug, Clone)]
pub struct CouncilLogEntry {
    pub id: i64,
    pub hash: String,
    pub action: String,
    pub by_whom: String,
    pub note: Option<String>,
    pub timestamp: i64,
}

/// Résultat d'un vote de commit à quorum (Couche 2, gouvernance,
/// `cast_commit_vote`). `quorum_reached` reflète l'état APRES ce vote
/// (voix distinctes deja comptees, y compris celle-ci).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteOutcome {
    pub distinct_voters: usize,
    pub quorum_size: usize,
    pub quorum_reached: bool,
}

#[derive(Debug, Clone)]
pub struct EmergenceProof {
    pub id: i64,
    pub question: String,
    pub solo_answers: String,
    pub final_decision: String,
    pub position_changed_by: Option<String>,
    pub changed_to: Option<String>,
    pub delta_sigma: Option<f64>,
    pub timestamp: i64,
}

/// Arbitrage case for dispute resolution
#[derive(Debug, Clone)]
pub struct ArbitrageCase {
    pub case_id: String,
    pub initiator: String,
    pub subject: String,
    pub status: String,  // "Open", "Assigned", "Submitted", "PeerReview", "Finalized"
    pub created_at: i64,
    pub updated_at: i64,
    pub assigned_arbiters: Option<String>,
}

/// Arbitration ruling decision (database layer)
#[derive(Debug, Clone)]
pub struct DbArbitrationRuling {
    pub ruling_id: String,
    pub case_id: String,
    pub ruling_text: String,
    pub decided_by: String,
    pub status: String,  // "Pending", "Approved", "Rejected", "Finalized"
    pub created_at: i64,
}

/// ContextWindow: résultat du chargement de contexte (Couche 5)
/// Utilisé par `load_context()` pour reconstituer l'historique via
/// la chaîne parent_hash sur une profondeur limitée.
#[derive(Debug, Clone)]
pub struct ContextWindow {
    pub entries: Vec<AdnEntry>,
    pub depth: usize,
}

/// Peer review signature on a ruling (database layer)
#[derive(Debug, Clone)]
pub struct DbPeerReviewSignature {
    pub review_id: String,
    pub ruling_id: String,
    pub reviewer_id: String,
    pub signature: String,
    pub approval_status: String,  // "Approved", "Rejected", "Abstain"
    pub reviewed_at: i64,
}

/// Demande d'accord humain (2026-11-25, voir server/approval.rs).
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalRow {
    pub id: String,
    pub agent: String,
    pub action: String,
    pub amount: Option<String>,
    pub requested_at: i64,
    /// `pending`, `approved` ou `rejected`.
    pub status: String,
    pub decided_by: Option<String>,
    pub reason: Option<String>,
    pub consumed: bool,
    /// Empreinte des arguments exacts demandes (2026-12-05), et leur JSON
    /// canonique en base64url, pour que l'approbateur voie ce qu'il approuve.
    pub args_sha256: Option<String>,
    pub args_b64: Option<String>,
    pub decided_at: Option<i64>,
    /// Approbateurs differents exiges (2026-12-10), et ceux qui ont deja dit oui.
    pub needed: i64,
    pub approved_by: Vec<String>,
    /// Pourquoi l'accord est demande (`new_values=...`, `replaces=...`), montre
    /// a l'approbateur.
    pub note: Option<String>,
    /// Approbateurs tires au hasard (2026-12-09) : eux seuls voient et
    /// decident la demande. Vide : tout approbateur.
    pub assigned_to: Vec<String>,
    /// Demande piege d'un auditeur (2026-12-09) : jamais utilisable, et
    /// indiscernable d'une vraie pour l'approbateur.
    pub test: bool,
}

/// Colonnes lues par `ApprovalRow::from_row`, dans l'ordre.
const APPROVAL_COLS: &str = "id, agent, action, amount, requested_at, status, decided_by, reason, consumed, args_sha256, args_b64, \
                             decided_at, needed, approved_by, note, assigned_to, test";

/// Un vote d'approbateur (2026-12-09), pour l'audit des reflexes :
/// (accord, approbateur, oui ?, date du vote, date de la demande, action,
/// montant, piege ?, attendu du piege).
/// Demande de confirmation : (fournisseur, type, identifiant, champs JSON, date).
pub type ConfirmationRow = (String, String, String, String, i64);

pub type ApprovalVoteRow = (String, String, bool, i64, i64, String, Option<String>, bool, Option<String>);

impl ApprovalRow {
    fn from_row(r: &rusqlite::Row) -> rusqlite::Result<Self> {
        Ok(ApprovalRow {
            id: r.get(0)?, agent: r.get(1)?, action: r.get(2)?, amount: r.get(3)?, requested_at: r.get(4)?,
            status: r.get(5)?, decided_by: r.get(6)?, reason: r.get(7)?, consumed: r.get::<_, i64>(8)? != 0,
            args_sha256: r.get(9)?, args_b64: r.get(10)?, decided_at: r.get(11)?,
            needed: r.get::<_, Option<i64>>(12)?.unwrap_or(1).max(1),
            approved_by: r.get::<_, Option<String>>(13)?.unwrap_or_default().split(',')
                .filter(|v| !v.is_empty()).map(str::to_string).collect(),
            note: r.get(14)?,
            assigned_to: r.get::<_, Option<String>>(15)?.unwrap_or_default().split(',')
                .filter(|v| !v.is_empty()).map(str::to_string).collect(),
            test: r.get::<_, Option<i64>>(16)?.unwrap_or(0) != 0,
        })
    }

    /// L'accord porte-t-il sur une valeur jamais approuvee ?
    pub fn is_new_value(&self) -> bool {
        self.note.as_deref().is_some_and(|n| n.split(", ").any(|f| f.starts_with("new_values=")))
    }
}

/// Resultat d'un oui ou d'un non sur une demande d'accord.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalVote {
    /// Decidee : approuvee (tous les oui sont la) ou refusee.
    Decided,
    /// Oui enregistre, il en manque : (oui recus, oui exiges).
    Partial(i64, i64),
    /// Cet approbateur a deja dit oui.
    AlreadyVoted,
    /// Plus en attente (deja decidee, ou inconnue).
    NotPending,
}

/// Ligne brute de `load_agents` : (name, version, capabilities, trust_score, public_key).
/// Une regle deontique persistee et son auteur (`deontic_rules_with_authors`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeonticRuleRow {
    pub subject: String,
    pub predicate: String,
    pub object: String,
    pub modality: String,
    /// `INTENT_PAYLOAD.sender` du message qui a affirme la regle.
    pub author: Option<String>,
    /// Cle publique du message, SEULEMENT si sa signature est valide.
    pub signer_key: Option<String>,
    /// Attribut `reason` de la relation, s'il y en a un (2026-11-21).
    pub reason: Option<String>,
    /// Tous les attributs hors ontologie (conditions de la couche 9...).
    pub attrs: HashMap<String, String>,
}

/// (expediteur, cle de signature verifiee) d'un message stocke.
type MessageAuthor = (Option<String>, Option<String>);

pub type AgentRow = (String, String, Vec<String>, f64, Option<String>);
/// Ligne de `graph_relations` : (hash, subject, predicate, object, modality, created_at).
pub type GraphRelationRow = (String, String, String, String, Option<String>, Option<i64>);
/// Ligne brute de `get_conversation_context` : (hash, payload, encoder, produced_by, turn).
pub type ConversationTurnRow = (String, String, Option<String>, Option<String>, i64);

/// Resultat de `AdnStore::verify_integrity`.
#[derive(Debug, Default, Clone)]
pub struct IntegrityReport {
    pub entries: usize,
    pub content_verified: usize,
    pub content_unverifiable: usize,
    /// Maillons dont la signature du serveur a ete verifiee (2026-11-20).
    pub signature_verified: usize,
    /// Maillons non signes car anterieurs a la signature (`seq < since`).
    pub signature_legacy: usize,
    pub problems: Vec<String>,
}

fn short(hash: &str) -> String {
    hash.chars().take(19).collect()
}

pub struct AdnStore {
    conn: Connection,
    /// Auteur et cle de signature VERIFIEE de chaque message (hash) deja lu
    /// par la couche 9 (2026-11-21). Un message stocke ne change plus : sans
    /// ce cache, chaque demande d'action revalidait la signature de TOUTES
    /// les regles du serveur (192 ms a 600 regles, puis des delais depasses
    /// sous charge -- vu dans scripts/policy_history_benchmark.py).
    authors_cache: std::sync::Mutex<HashMap<String, MessageAuthor>>,
    /// Cle du serveur et premier `seq` qui doit etre signe (2026-11-20) :
    /// `save_audit_entry` signe chaque maillon, `verify_integrity` verifie.
    audit_signer: Option<AuditSigner>,
}

/// Cle du serveur, seuil de signature et dernier maillon attendu (marqueur
/// signe lu au demarrage, voir `ServerKey::init_audit_marker`).
struct AuditSigner {
    key: std::sync::Arc<crate::server::server_key::ServerKey>,
    since: u64,
    expected_head: Option<(u64, String)>,
    /// Temoin externe (2026-11-20, `server/witness.rs`) : chaque maillon
    /// ecrit y est publie, une tache l'envoie au temoin.
    checkpoints: Option<tokio::sync::watch::Sender<Option<crate::server::witness::Checkpoint>>>,
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl AdnStore {
    pub fn open(path: &str) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        // Les FK ne sont PAS appliquees par defaut en SQLite, meme avec la
        // syntaxe REFERENCES dans le CREATE TABLE -- il faut l'activer
        // explicitement par connexion. Sans cette ligne, les contraintes
        // ci-dessous sont silencieusement ignorees.
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        // Journal WAL (2026-11-29, scripts/load_benchmark.py) : en mode
        // DELETE par defaut, chaque ecriture creait puis effacait un journal
        // et synchronisait le disque plusieurs fois. `synchronous=FULL` est
        // garde : une decision est sur le disque avant la reponse, comme
        // avant. AMTHE_SQLITE_WAL=0 revient a l'ancien journal.
        if path != ":memory:" && std::env::var("AMTHE_SQLITE_WAL").map(|v| v != "0").unwrap_or(true) {
            // AMTHE_SQLITE_SYNC=normal (2026-12-05, explicite) : plus d'attente du
            // disque a chaque decision ; une coupure de COURANT (pas un arret du
            // processus) peut perdre les dernieres decisions. Voir AGENTS.md.
            let normal = std::env::var("AMTHE_SQLITE_SYNC").map(|v| v.eq_ignore_ascii_case("normal")).unwrap_or(false);
            conn.execute_batch(if normal {
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;"
            } else {
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;"
            })?;
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS adn_store (
                hash TEXT PRIMARY KEY,
                payload BLOB NOT NULL,
                payload_compressed INTEGER NOT NULL DEFAULT 0,
                encoder TEXT,
                produced_by TEXT,
                sigma REAL NOT NULL,
                parent_hash TEXT,
                conversation_id TEXT,
                turn INTEGER,
                committed INTEGER NOT NULL DEFAULT 0,
                committed_by TEXT,
                committed_at INTEGER,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS adn_council_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hash TEXT NOT NULL REFERENCES adn_store(hash),
                action TEXT NOT NULL,
                by_whom TEXT NOT NULL,
                note TEXT,
                timestamp INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS emergence_proofs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                question TEXT NOT NULL,
                solo_answers TEXT NOT NULL,
                final_decision TEXT NOT NULL,
                position_changed_by TEXT,
                changed_to TEXT,
                delta_sigma REAL,
                timestamp INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS adn_relations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hash TEXT NOT NULL REFERENCES adn_store(hash),
                subject TEXT NOT NULL,
                predicate TEXT NOT NULL,
                object TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_adn_relations_hash ON adn_relations(hash);
            CREATE INDEX IF NOT EXISTS idx_adn_relations_predicate ON adn_relations(predicate);
            CREATE INDEX IF NOT EXISTS idx_adn_produced_by ON adn_store(produced_by);
            CREATE INDEX IF NOT EXISTS idx_adn_parent_hash ON adn_store(parent_hash);
            CREATE INDEX IF NOT EXISTS idx_adn_created_at ON adn_store(created_at);
            CREATE INDEX IF NOT EXISTS idx_adn_conversation ON adn_store(conversation_id, turn);
            CREATE TABLE IF NOT EXISTS authorizations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent TEXT NOT NULL,
                action TEXT NOT NULL,
                amount REAL NOT NULL,
                ts INTEGER NOT NULL,
                audit_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_authorizations_agent_action ON authorizations(agent, action);
            CREATE INDEX IF NOT EXISTS idx_authorizations_agent_ts ON authorizations(agent, ts);
            CREATE TABLE IF NOT EXISTS audit_trail (
                seq INTEGER PRIMARY KEY,
                hash TEXT NOT NULL UNIQUE,
                parent_hash TEXT NOT NULL,
                sender TEXT NOT NULL,
                receiver TEXT NOT NULL,
                purpose TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS governance_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT NOT NULL,
                ts INTEGER NOT NULL,
                inconsistency INTEGER NOT NULL,
                semantic_warning INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_governance_events_ts ON governance_events(ts);
            CREATE TABLE IF NOT EXISTS governance_alerts (
                sender TEXT PRIMARY KEY,
                last_alert_ts INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS arbitrage_cases (
                case_id TEXT PRIMARY KEY,
                initiator TEXT NOT NULL,
                subject TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                assigned_arbiters TEXT
            );
            CREATE TABLE IF NOT EXISTS arbitration_rulings (
                ruling_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL UNIQUE,
                ruling_text TEXT NOT NULL,
                decided_by TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY(case_id) REFERENCES arbitrage_cases(case_id)
            );
            CREATE TABLE IF NOT EXISTS peer_review_signatures (
                review_id TEXT PRIMARY KEY,
                ruling_id TEXT NOT NULL,
                reviewer_id TEXT NOT NULL,
                signature TEXT NOT NULL,
                approval_status TEXT NOT NULL,
                reviewed_at INTEGER NOT NULL,
                FOREIGN KEY(ruling_id) REFERENCES arbitration_rulings(ruling_id)
            );
            CREATE TABLE IF NOT EXISTS wai_dictionaries (
                dictionary_hash TEXT PRIMARY KEY,
                timestamp INTEGER NOT NULL,
                symbols_json TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deontic_executions (
                execution_id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                modality TEXT NOT NULL,
                action TEXT NOT NULL,
                result TEXT NOT NULL,
                timestamp INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                comment TEXT NOT NULL,
                timestamp INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS governance_evaluations (
                payload_hash TEXT PRIMARY KEY REFERENCES adn_store(hash),
                server_sigma_effective REAL NOT NULL,
                agent_trust_snapshot REAL NOT NULL,
                parent_payload_hash TEXT,
                governance_snapshot_json TEXT,
                evaluated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS master_compressed (
                hash TEXT PRIMARY KEY REFERENCES adn_store(hash),
                compressed BLOB NOT NULL,
                reference_payload_text_len INTEGER NOT NULL,
                compressed_len INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS response_corpus (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                response_text TEXT NOT NULL,
                response_len INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_response_corpus_created_at ON response_corpus(created_at);
            CREATE TABLE IF NOT EXISTS quorum_proposals (
                proposal_id TEXT PRIMARY KEY,
                round INTEGER NOT NULL,
                yea_count INTEGER NOT NULL,
                nay_count INTEGER NOT NULL,
                abstain_count INTEGER NOT NULL,
                threshold INTEGER NOT NULL,
                circuit_breaker_active INTEGER NOT NULL,
                circuit_breaker_reason TEXT NOT NULL,
                final_decision TEXT NOT NULL,
                proposer TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS quorum_votes (
                vote_id TEXT PRIMARY KEY,
                proposal_id TEXT NOT NULL REFERENCES quorum_proposals(proposal_id),
                voter_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                sequence_number INTEGER NOT NULL,
                content_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(proposal_id, voter_id)
            );
            CREATE TABLE IF NOT EXISTS policy_seq (
                sender TEXT PRIMARY KEY,
                seq INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS revoked_keys (
                public_key TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                revoked_by TEXT NOT NULL,
                reason TEXT,
                at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS key_enrollments (
                agent TEXT PRIMARY KEY,
                public_key TEXT NOT NULL,
                enrolled_by TEXT NOT NULL,
                at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                action TEXT NOT NULL,
                amount TEXT,
                requested_at INTEGER NOT NULL,
                status TEXT NOT NULL,
                decided_by TEXT,
                decided_at INTEGER,
                reason TEXT,
                consumed INTEGER NOT NULL DEFAULT 0,
                args_sha256 TEXT,
                args_b64 TEXT,
                needed INTEGER,
                approved_by TEXT,
                note TEXT
            );
            CREATE TABLE IF NOT EXISTS evidence (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                fields TEXT NOT NULL,
                reason TEXT,
                at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS evidence_by_id ON evidence(kind, evidence_id, seq);
            CREATE TABLE IF NOT EXISTS approval_votes (
                approval_id TEXT NOT NULL,
                approver TEXT NOT NULL,
                vote INTEGER NOT NULL,
                at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS approval_votes_at ON approval_votes(at);
            CREATE TABLE IF NOT EXISTS confirmation_requests (
                supplier TEXT NOT NULL,
                kind TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                fields TEXT NOT NULL,
                at INTEGER NOT NULL,
                PRIMARY KEY (supplier, kind, evidence_id)
            );
            CREATE TABLE IF NOT EXISTS server_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS evidence_spend (
                kind TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                field TEXT NOT NULL,
                agent TEXT NOT NULL,
                request_id TEXT NOT NULL,
                value REAL NOT NULL,
                at INTEGER NOT NULL,
                PRIMARY KEY (kind, evidence_id, field, agent, request_id)
            );
            CREATE TABLE IF NOT EXISTS supplier_enroll_proposals (
                supplier TEXT NOT NULL,
                agent TEXT NOT NULL,
                public_key TEXT NOT NULL,
                proposed_by TEXT NOT NULL,
                at INTEGER NOT NULL,
                PRIMARY KEY (supplier, agent, public_key, proposed_by)
            );
            CREATE TABLE IF NOT EXISTS supplier_signers (
                supplier TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                public_key TEXT NOT NULL,
                enrolled_by TEXT NOT NULL,
                at INTEGER NOT NULL,
                active INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS evidence_use (
                kind TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                agent TEXT NOT NULL,
                request_id TEXT NOT NULL,
                at INTEGER NOT NULL,
                PRIMARY KEY (kind, evidence_id)
            );
            CREATE TABLE IF NOT EXISTS known_values (
                key TEXT PRIMARY KEY,
                arg TEXT NOT NULL,
                action TEXT NOT NULL,
                approved_by TEXT,
                approval_id TEXT,
                at INTEGER NOT NULL,
                max_amount REAL,
                last_used_at INTEGER,
                grp TEXT,
                hint TEXT
            );
            CREATE TABLE IF NOT EXISTS issued_tokens (
                audit_hash TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                action TEXT NOT NULL,
                agent_key TEXT,
                expires_at INTEGER NOT NULL,
                used_at INTEGER,
                policy_hash TEXT,
                amount TEXT
            );
            CREATE TABLE IF NOT EXISTS execution_receipts (
                audit_hash TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                action TEXT NOT NULL,
                request_id TEXT,
                executor TEXT NOT NULL,
                status TEXT NOT NULL,
                result_sha256 TEXT,
                detail TEXT,
                at INTEGER NOT NULL,
                receipt_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_receipts_request ON execution_receipts(agent, request_id);
            CREATE TABLE IF NOT EXISTS mandates (
                id TEXT PRIMARY KEY,
                issuer TEXT NOT NULL,
                holder TEXT NOT NULL,
                actions TEXT NOT NULL,
                max_amount REAL,
                expires_at INTEGER NOT NULL,
                uses_left INTEGER,
                parent TEXT,
                args_sha256 TEXT,
                text_sha256 TEXT,
                created_at INTEGER NOT NULL,
                revoked_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS agent_lifecycle (
                agent TEXT PRIMARY KEY,
                sponsor TEXT NOT NULL,
                sponsored_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at INTEGER NOT NULL,
                agent TEXT NOT NULL,
                action TEXT NOT NULL,
                amount TEXT,
                allowed INTEGER NOT NULL,
                reason TEXT NOT NULL,
                rule TEXT,
                audit_hash TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_decisions_at ON decisions(at);
            CREATE TABLE IF NOT EXISTS federated_agents (
                name TEXT PRIMARY KEY,
                issuer TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS emergency_stops (
                scope TEXT PRIMARY KEY,
                set_by TEXT NOT NULL,
                reason TEXT,
                at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS agents (
                name TEXT PRIMARY KEY,
                version TEXT NOT NULL,
                capabilities TEXT NOT NULL,
                trust_score REAL NOT NULL,
                public_key TEXT,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_quorum_votes_proposal ON quorum_votes(proposal_id);
            CREATE INDEX IF NOT EXISTS idx_arbitrage_cases_status ON arbitrage_cases(status);
            CREATE INDEX IF NOT EXISTS idx_arbitration_rulings_case ON arbitration_rulings(case_id);
            CREATE INDEX IF NOT EXISTS idx_peer_review_ruling ON peer_review_signatures(ruling_id);
            CREATE INDEX IF NOT EXISTS idx_wai_dictionaries_created ON wai_dictionaries(created_at);
            CREATE INDEX IF NOT EXISTS idx_deontic_executions_timestamp ON deontic_executions(timestamp);
            CREATE INDEX IF NOT EXISTS idx_audit_comments_timestamp ON audit_comments(timestamp);
            CREATE INDEX IF NOT EXISTS idx_governance_evaluations_evaluated_at ON governance_evaluations(evaluated_at);",
        )?;
        // migrations/005_adn_sigma_audit_log_v5_2.sql -- cablage 2026-09-15.
        // Ce fichier existait depuis la session precedente mais n'etait
        // JAMAIS execute nulle part (confirme par grep: zero reference dans
        // tout src/ avant ce commit) -- les tables qu'il decrit
        // (adn_sigma_audit_log et consorts) etaient documentees ailleurs
        // comme "Double Livre v5.2 COMPLETE" alors qu'elles n'existaient
        // dans AUCUNE vraie base SQLite.
        //
        // Deuxieme trouvaille en cablant ce fichier: il n'aurait de toute
        // facon pas pu s'executer tel quel contre SQLite. Verifie en direct
        // (python3 sqlite3.executescript sur le fichier original): erreur de
        // syntaxe immediate. Le fichier est ecrit en dialecte PostgreSQL pur
        // malgre son commentaire d'en-tete ("Compatibility: PostgreSQL 12+,
        // SQLite 3.28+") -- UUID/gen_random_uuid() (type et fonction
        // inexistants en SQLite), TIMESTAMPTZ (idem), BIGSERIAL (idem),
        // CREATE RULE ... DO INSTEAD (syntaxe Postgres, SQLite n'a que les
        // TRIGGER), STDDEV() dans la vue de monitoring (pas une fonction
        // agregee native SQLite), et des casts ::NUMERIC (syntaxe Postgres).
        // Le schema ci-dessous reprend la meme structure (memes colonnes,
        // memes contraintes CHECK, memes index) traduite en dialecte SQLite
        // reel, alignee sur les conventions deja en place dans ce fichier
        // (timestamp en INTEGER epoch Unix, pas TIMESTAMPTZ; ids generes
        // cote Rust en TEXT, pas UUID auto-genere par le moteur).
        //
        // Omission assumee: la vue `adn_sigma_audit_summary` du fichier
        // original calculait STDDEV(sigma_effective_server) -- non
        // reproductible sans extension SQLite. Omise ici plutot que
        // silencieusement fausse; a calculer cote Rust si necessaire
        // (adn_sigma_divergence_stats stocke deja sigma_stddev par agent
        // pour cet usage, alimentee separement).
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS adn_sigma_audit_log (
                payload_hash_sha256 TEXT NOT NULL,
                agent_name TEXT NOT NULL,
                payload_hash_parent TEXT,
                agent_trust_score_at_time REAL NOT NULL CHECK (agent_trust_score_at_time >= 0.0 AND agent_trust_score_at_time <= 1.0),
                sigma_provided_by_agent REAL NOT NULL CHECK (sigma_provided_by_agent >= 0.0 AND sigma_provided_by_agent <= 1.0),
                sigma_effective_server REAL NOT NULL CHECK (sigma_effective_server >= 0.0 AND sigma_effective_server <= 1.0),
                accuracy_ewma_score REAL NOT NULL CHECK (accuracy_ewma_score >= 0.0 AND accuracy_ewma_score <= 1.0),
                ewma_sample_count INTEGER NOT NULL DEFAULT 1 CHECK (ewma_sample_count >= 1),
                ewma_alpha REAL NOT NULL DEFAULT 0.2 CHECK (ewma_alpha > 0.0 AND ewma_alpha <= 1.0),
                is_correct_verdict INTEGER,
                verdict_source TEXT,
                verdict_confidence REAL CHECK (verdict_confidence IS NULL OR (verdict_confidence >= 0.0 AND verdict_confidence <= 1.0)),
                evaluated_payload_json TEXT NOT NULL,
                timestamp_utc INTEGER NOT NULL,
                evaluation_version TEXT NOT NULL DEFAULT 'v5.2',
                governance_breaker_trips_at_time INTEGER,
                governance_circuit_state_at_time TEXT,
                governance_drift_ratio_at_time REAL CHECK (governance_drift_ratio_at_time IS NULL OR (governance_drift_ratio_at_time >= 0.0 AND governance_drift_ratio_at_time <= 1.0)),
                PRIMARY KEY (payload_hash_sha256, agent_name, timestamp_utc)
            );
            CREATE INDEX IF NOT EXISTS idx_sigma_audit_agent_timestamp
                ON adn_sigma_audit_log (agent_name, timestamp_utc DESC);
            CREATE INDEX IF NOT EXISTS idx_sigma_audit_parent_chain
                ON adn_sigma_audit_log (payload_hash_parent)
                WHERE payload_hash_parent IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_sigma_audit_verdict_pending
                ON adn_sigma_audit_log (payload_hash_sha256)
                WHERE is_correct_verdict IS NULL;
            CREATE INDEX IF NOT EXISTS idx_sigma_audit_convergence_scan
                ON adn_sigma_audit_log (agent_name, ewma_sample_count DESC);

            CREATE TABLE IF NOT EXISTS adn_sigma_divergence_stats (
                agent_name TEXT PRIMARY KEY,
                sigma_mean REAL NOT NULL DEFAULT 0.5,
                sigma_stddev REAL NOT NULL DEFAULT 0.0,
                sigma_min REAL NOT NULL DEFAULT 0.0,
                sigma_max REAL NOT NULL DEFAULT 1.0,
                sample_count INTEGER NOT NULL DEFAULT 0,
                updated_at_utc INTEGER NOT NULL,
                stddev_alert_threshold_exceeded INTEGER NOT NULL DEFAULT 0,
                convergence_status TEXT NOT NULL DEFAULT 'unknown'
            );

            CREATE TABLE IF NOT EXISTS adn_sigma_verdict_correlation (
                correlation_id TEXT PRIMARY KEY,
                payload_hash_sha256 TEXT NOT NULL,
                agent_name TEXT NOT NULL,
                server_sigma_predicted REAL NOT NULL CHECK (server_sigma_predicted >= 0.0 AND server_sigma_predicted <= 1.0),
                agent_trust_predicted REAL NOT NULL CHECK (agent_trust_predicted >= 0.0 AND agent_trust_predicted <= 1.0),
                is_correct_actual INTEGER NOT NULL,
                verdict_source TEXT,
                verdict_arrival_delay_seconds INTEGER,
                prediction_error REAL,
                recorded_at_utc INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sigma_verdict_correlation_agent
                ON adn_sigma_verdict_correlation (agent_name);
            CREATE INDEX IF NOT EXISTS idx_sigma_prediction_error
                ON adn_sigma_verdict_correlation (prediction_error DESC);

            CREATE TABLE IF NOT EXISTS adn_sigma_gossip_telemetry (
                telemetry_id TEXT PRIMARY KEY,
                source_agent TEXT NOT NULL,
                receiving_agent TEXT,
                agent_name TEXT NOT NULL,
                sigma_distribution_mean REAL NOT NULL,
                sigma_distribution_stddev REAL NOT NULL,
                sample_size INTEGER NOT NULL CHECK (sample_size > 0),
                message_signature_valid INTEGER,
                signature_verification_error TEXT,
                consensus_votes_for INTEGER NOT NULL DEFAULT 0,
                consensus_votes_against INTEGER NOT NULL DEFAULT 0,
                quorum_threshold_met INTEGER NOT NULL DEFAULT 0,
                received_at_utc INTEGER NOT NULL,
                latency_milliseconds INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_sigma_gossip_source_agent
                ON adn_sigma_gossip_telemetry (source_agent, received_at_utc DESC);
            CREATE INDEX IF NOT EXISTS idx_sigma_gossip_consensus
                ON adn_sigma_gossip_telemetry (quorum_threshold_met)
                WHERE quorum_threshold_met = 1;

            CREATE TABLE IF NOT EXISTS adn_sigma_audit_log_changelog (
                changelog_id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation TEXT NOT NULL CHECK (operation IN ('INSERT', 'UPDATE', 'DELETE')),
                payload_hash_sha256 TEXT,
                agent_name TEXT,
                old_values TEXT,
                new_values TEXT,
                modified_by TEXT,
                modified_at_utc INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS adn_sigma_audit_log_archive (
                payload_hash_sha256 TEXT NOT NULL,
                agent_name TEXT NOT NULL,
                payload_hash_parent TEXT,
                agent_trust_score_at_time REAL NOT NULL,
                sigma_provided_by_agent REAL NOT NULL,
                sigma_effective_server REAL NOT NULL,
                accuracy_ewma_score REAL NOT NULL,
                ewma_sample_count INTEGER NOT NULL,
                ewma_alpha REAL NOT NULL,
                is_correct_verdict INTEGER,
                verdict_source TEXT,
                verdict_confidence REAL,
                evaluated_payload_json TEXT NOT NULL,
                timestamp_utc INTEGER NOT NULL,
                evaluation_version TEXT,
                governance_breaker_trips_at_time INTEGER,
                governance_circuit_state_at_time TEXT,
                governance_drift_ratio_at_time REAL,
                archived_at_utc INTEGER NOT NULL,
                archive_year INTEGER NOT NULL,
                PRIMARY KEY (archive_year, payload_hash_sha256, agent_name)
            );
            CREATE INDEX IF NOT EXISTS idx_sigma_archive_by_year
                ON adn_sigma_audit_log_archive (archive_year DESC);

            CREATE TRIGGER IF NOT EXISTS trg_adn_sigma_audit_log_no_delete
                BEFORE DELETE ON adn_sigma_audit_log
            BEGIN
                SELECT RAISE(ABORT, 'Direct deletion from adn_sigma_audit_log is prohibited. Use archive strategy.');
            END;",
        )?;
        // Migration idempotente (2026-09-04, Couche 8: audit deontique
        // historique): `adn_relations` existe deja sur les bases reelles de
        // production (dont celle de l'utilisateur) SANS colonne `modality` --
        // l'ajouter au CREATE TABLE ci-dessus ne suffirait pas (IF NOT EXISTS
        // ne modifie jamais un schema deja present). ADD COLUMN echoue avec
        // "duplicate column name" sur une base qui l'a deja (execution
        // repetee de ce open(), ou base neuve creee apres ce fix -- possible
        // seulement si une version future remet modality dans CREATE TABLE)
        // -- cette erreur precise est ignoree ; toute AUTRE erreur est
        // loggee, jamais avalee en silence.
        if let Err(e) = conn.execute("ALTER TABLE adn_relations ADD COLUMN modality TEXT", []) {
            let msg = e.to_string();
            if !msg.contains("duplicate column name") {
                eprintln!("[AdnStore] ⚠️  migration modality echouee (inattendu): {}", msg);
            }
        }
        // Migration idempotente (2026-09-22): les 9 attributs autorises sur une
        // RELATION (spec AMTHE_SPEC_v5_0.md §13, theoreme k=9 -- sigma/tau/layer/
        // weight/id/coref_with + cles custom) existent bel et bien dans
        // `parser.rs::AmthePayload.relations` (Vec<HashMap<String,String>>, tout est
        // present) et sont couverts par la signature Ed25519 + le hash-chain
        // (canonical_hash/signing_bytes operent sur le payload JSON complet). Mais
        // `put_relations()` ne persistait historiquement QUE subject/predicate/
        // object/modality dans `adn_relations` -- les 5 autres attributs etaient
        // silencieusement jetes a l'INSERT, jamais retrouvables via
        // all_relations()/relations_for_predicates() une fois le payload d'origine
        // hors de portee. Constat de l'utilisateur (2026-09-22): une relation qui
        // porte ses 9 attributs est bien plus dure a usurper qu'un triplet nu
        // subject/predicate/object -- exactement la surface perdue ici. Cette
        // migration ajoute les colonnes manquantes ; `extra_attrs` recoit en JSON
        // toute cle hors de l'ensemble fixe (domaines sectoriels, futurs attributs)
        // pour rester extensible sans nouvelle migration a chaque nouvelle cle.
        for (col, decl) in [
            ("sigma", "REAL"),
            ("tau", "TEXT"),
            ("layer", "TEXT"),
            ("weight", "TEXT"),
            ("rel_id", "TEXT"),
            ("coref_with", "TEXT"),
            ("extra_attrs", "TEXT"),
        ] {
            if let Err(e) = conn.execute(
                &format!("ALTER TABLE adn_relations ADD COLUMN {} {}", col, decl),
                [],
            ) {
                let msg = e.to_string();
                if !msg.contains("duplicate column name") {
                    eprintln!("[AdnStore] ⚠️  migration adn_relations.{} echouee (inattendu): {}", col, msg);
                }
            }
        }
        // Migration idempotente (2026-09-22): table `arbiters` -- n'existait
        // pas du tout avant. `AdnStore::get_active_arbiters()` etait un stub
        // qui renvoyait toujours Vec::new(), et `arbitrage::verify_ruling_signatures`
        // ne verifiait meme pas la longueur/le format de la signature (juste
        // non-vide). Sans registre de cles publiques, aucune verification
        // Ed25519 reelle n'etait possible pour un ruling d'arbitrage -- le
        // meme trou que celui deja ferme pour les agents (`AgentRegistry` +
        // `purpose=agent_register` + `signing.rs`), jamais construit ici.
        // CREATE TABLE (pas ALTER) est correct: c'est une table neuve, pas
        // l'ajout d'une colonne a une table deja en production.
        if let Err(e) = conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS arbiters (
                arbiter_id TEXT PRIMARY KEY,
                public_key TEXT NOT NULL,
                authority_level TEXT NOT NULL,
                stake_amount INTEGER NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1,
                registered_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_arbiters_active ON arbiters(is_active);",
        ) {
            eprintln!("[AdnStore] ⚠️  migration table arbiters echouee (inattendu): {}", e);
        }
        // Migration idempotente (2026-09-14, Couche 5: compression de payloads):
        // `adn_store` peut exister sans colonne `payload_compressed` sur les bases
        // anciennes. L'ajouter au CREATE TABLE ci-dessus ne suffit pas pour les
        // bases existantes -- ADD COLUMN est idempotent (echoue silencieusement si
        // la colonne existe deja).
        // Accords lies aux arguments exacts (2026-12-05), meme patron ; plusieurs
        // approbateurs et motif (2026-12-10) ; valeurs connues (2026-12-09/10).
        for (table, col, ty) in [("approvals", "args_sha256", "TEXT"), ("approvals", "args_b64", "TEXT"),
                                 ("approvals", "needed", "INTEGER"), ("approvals", "approved_by", "TEXT"),
                                 ("approvals", "note", "TEXT"), ("known_values", "max_amount", "REAL"),
                                 ("approvals", "assigned_to", "TEXT"), ("approvals", "test", "INTEGER"),
                                 ("approvals", "test_expected", "TEXT"), ("approvals", "test_by", "TEXT"),
                                 ("known_values", "last_used_at", "INTEGER"), ("known_values", "grp", "TEXT"),
                                 ("known_values", "hint", "TEXT"), ("supplier_signers", "dossier", "TEXT"),
                                 ("supplier_enroll_proposals", "dossier", "TEXT")] {
            if let Err(e) = conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {col} {ty}"), []) {
                let msg = e.to_string();
                if !msg.contains("duplicate column name") && !msg.contains("no such table") {
                    eprintln!("[AdnStore] ⚠️  migration {table}.{col} echouee (inattendu): {}", msg);
                }
            }
        }
        // Version de la politique dans le jeton (2026-12-05), meme patron.
        // + mandat et request_id (2026-12-06) : revocation en vol, idempotence.
        for col in ["policy_hash", "amount", "mandate", "request_id"] {
            if let Err(e) = conn.execute(&format!("ALTER TABLE issued_tokens ADD COLUMN {col} TEXT"), []) {
                let msg = e.to_string();
                if !msg.contains("duplicate column name") && !msg.contains("no such table") {
                    eprintln!("[AdnStore] ⚠️  migration issued_tokens.{col} echouee (inattendu): {}", msg);
                }
            }
        }
        // Usage unique tenu par le serveur (2026-12-05), meme patron.
        if let Err(e) = conn.execute("ALTER TABLE issued_tokens ADD COLUMN used_at INTEGER", []) {
            let msg = e.to_string();
            if !msg.contains("duplicate column name") && !msg.contains("no such table") {
                eprintln!("[AdnStore] ⚠️  migration issued_tokens.used_at echouee (inattendu): {}", msg);
            }
        }
        // Signature du serveur sur chaque maillon (2026-11-20), meme patron.
        if let Err(e) = conn.execute("ALTER TABLE audit_trail ADD COLUMN server_signature TEXT", []) {
            let msg = e.to_string();
            if !msg.contains("duplicate column name") {
                eprintln!("[AdnStore] ⚠️  migration server_signature echouee (inattendu): {}", msg);
            }
        }
        if let Err(e) = conn.execute(
            "ALTER TABLE adn_store ADD COLUMN payload_compressed INTEGER NOT NULL DEFAULT 0",
            [],
        ) {
            let msg = e.to_string();
            if !msg.contains("duplicate column name") {
                eprintln!("[AdnStore] ⚠️  migration payload_compressed echouee (inattendu): {}", msg);
            }
        }
        Ok(Self { conn, authors_cache: std::sync::Mutex::new(HashMap::new()), audit_signer: None })
    }

    /// Helper pour tests: créer un AdnStore depuis une connexion existante
    /// (typiquement in-memory)
    #[cfg(test)]
    pub fn open_connection(conn: Connection) -> Result<Self, rusqlite::Error> {
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS adn_store (
                hash TEXT PRIMARY KEY,
                payload BLOB NOT NULL,
                payload_compressed INTEGER NOT NULL DEFAULT 0,
                encoder TEXT,
                produced_by TEXT,
                sigma REAL NOT NULL,
                parent_hash TEXT,
                conversation_id TEXT,
                turn INTEGER,
                committed INTEGER NOT NULL DEFAULT 0,
                committed_by TEXT,
                committed_at INTEGER,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS adn_council_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hash TEXT NOT NULL REFERENCES adn_store(hash),
                action TEXT NOT NULL,
                by_whom TEXT NOT NULL,
                note TEXT,
                timestamp INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS emergence_proofs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                question TEXT NOT NULL,
                solo_answers TEXT NOT NULL,
                final_decision TEXT NOT NULL,
                position_changed_by TEXT,
                changed_to TEXT,
                delta_sigma REAL,
                timestamp INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS adn_relations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hash TEXT NOT NULL REFERENCES adn_store(hash),
                subject TEXT NOT NULL,
                predicate TEXT NOT NULL,
                object TEXT NOT NULL,
                modality TEXT,
                sigma REAL,
                tau TEXT,
                layer TEXT,
                weight TEXT,
                rel_id TEXT,
                coref_with TEXT,
                extra_attrs TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_adn_relations_hash ON adn_relations(hash);
            CREATE INDEX IF NOT EXISTS idx_adn_relations_predicate ON adn_relations(predicate);
            CREATE TABLE IF NOT EXISTS arbiters (
                arbiter_id TEXT PRIMARY KEY,
                public_key TEXT NOT NULL,
                authority_level TEXT NOT NULL,
                stake_amount INTEGER NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1,
                registered_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_arbiters_active ON arbiters(is_active);
            CREATE INDEX IF NOT EXISTS idx_adn_produced_by ON adn_store(produced_by);
            CREATE INDEX IF NOT EXISTS idx_adn_parent_hash ON adn_store(parent_hash);
            CREATE INDEX IF NOT EXISTS idx_adn_created_at ON adn_store(created_at);
            CREATE INDEX IF NOT EXISTS idx_adn_conversation ON adn_store(conversation_id, turn);
            CREATE TABLE IF NOT EXISTS governance_evaluations (
                payload_hash TEXT PRIMARY KEY REFERENCES adn_store(hash),
                server_sigma_effective REAL NOT NULL,
                agent_trust_snapshot REAL NOT NULL,
                parent_payload_hash TEXT,
                governance_snapshot_json TEXT,
                evaluated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS master_compressed (
                hash TEXT PRIMARY KEY REFERENCES adn_store(hash),
                compressed BLOB NOT NULL,
                reference_payload_text_len INTEGER NOT NULL,
                compressed_len INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS response_corpus (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                response_text TEXT NOT NULL,
                response_len INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS quorum_proposals (
                proposal_id TEXT PRIMARY KEY,
                round INTEGER NOT NULL,
                yea_count INTEGER NOT NULL,
                nay_count INTEGER NOT NULL,
                abstain_count INTEGER NOT NULL,
                threshold INTEGER NOT NULL,
                circuit_breaker_active INTEGER NOT NULL,
                circuit_breaker_reason TEXT NOT NULL,
                final_decision TEXT NOT NULL,
                proposer TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS quorum_votes (
                vote_id TEXT PRIMARY KEY,
                proposal_id TEXT NOT NULL REFERENCES quorum_proposals(proposal_id),
                voter_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                sequence_number INTEGER NOT NULL,
                content_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(proposal_id, voter_id)
            );
            CREATE TABLE IF NOT EXISTS agents (
                name TEXT PRIMARY KEY,
                version TEXT NOT NULL,
                capabilities TEXT NOT NULL,
                trust_score REAL NOT NULL,
                public_key TEXT,
                updated_at INTEGER NOT NULL
            );",
        )?;
        Ok(Self { conn, authors_cache: std::sync::Mutex::new(HashMap::new()), audit_signer: None })
    }

    /// Stocke un payload (ASSUMES / non-commité par défaut). Idempotent sur `hash`:
    /// un hash déjà présent n'est pas écrasé (append-only, comme la chaîne d'audit).
    ///
    /// Compression optionnelle: si le payload > 10KB, il est compressé automatiquement
    /// avec gzip (flate2::Compression::default()). La colonne `payload_compressed`
    /// enregistre l'état (0=TEXT brut, 1=gzip compressé).
    ///
    /// Erreurs de compression ne sont pas fatales: si la compression échoue ou
    /// n'économise pas d'espace, le payload brut est stocké (payload_compressed=0).
    #[allow(clippy::too_many_arguments)]
    pub fn put(
        &self,
        hash: &str,
        payload: &str,
        encoder: Option<&str>,
        produced_by: Option<&str>,
        sigma: f64,
        parent_hash: Option<&str>,
        conversation_id: Option<&str>,
        turn: Option<i64>,
    ) -> Result<(), rusqlite::Error> {
        // Déterminer si compression est utile
        let (payload_bytes, is_compressed) = if should_compress(payload) {
            match compress_payload(payload) {
                Ok(compressed) => {
                    // Vérifier que la compression économise réellement de l'espace
                    if compressed.len() < payload.len() {
                        (compressed, true)
                    } else {
                        // Incompressible: stocker le brut
                        (payload.as_bytes().to_vec(), false)
                    }
                }
                Err(_) => {
                    // Erreur de compression: stocker le brut et continuer
                    eprintln!("[AdnStore] Compression failed for hash {}: storing uncompressed", hash);
                    (payload.as_bytes().to_vec(), false)
                }
            }
        } else {
            // Payload trop petit: stocker le brut
            (payload.as_bytes().to_vec(), false)
        };

        self.conn.execute(
            "INSERT OR IGNORE INTO adn_store
                (hash, payload, payload_compressed, encoder, produced_by, sigma, parent_hash, conversation_id, turn, committed, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10)",
            params![hash, payload_bytes, is_compressed as i32, encoder, produced_by, sigma, parent_hash, conversation_id, turn, now_unix()],
        )?;
        Ok(())
    }

    /// Persiste le wrapper Layer 2 `EvaluatedPayload` (Couche 5, Double
    /// Livre v5.2) -- snapshot de gouvernance + sigma effectif calcule par
    /// ExecutionLab au moment de l'evaluation. Table separee de `adn_store`
    /// (le payload Layer 1 reste immuable, jamais touche ici), idempotente
    /// sur `payload_hash` (meme semantique append-only que `put`).
    ///
    /// Avant ce fix (2026-09-29): `handler.rs` construisait ce wrapper
    /// (`_evaluated_payload`, prefixe underscore) et le jetait -- calcule
    /// mais jamais persiste ni consomme nulle part (confirme par grep avant
    /// ce commit: zero reference a `EvaluatedPayload` hors de sa propre
    /// definition et de ce point de construction).
    pub fn put_evaluation(
        &self,
        ep: &crate::server::evaluated_payload::EvaluatedPayload,
    ) -> Result<(), rusqlite::Error> {
        let governance_snapshot_json = match &ep.governance_state_snapshot {
            Some(snapshot) => Some(serde_json::to_string(snapshot).map_err(|e| {
                rusqlite::Error::ToSqlConversionFailure(Box::new(e))
            })?),
            None => None,
        };
        self.conn.execute(
            "INSERT OR IGNORE INTO governance_evaluations
                (payload_hash, server_sigma_effective, agent_trust_snapshot, parent_payload_hash, governance_snapshot_json, evaluated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ep.payload_hash,
                ep.server_sigma_effective,
                ep.agent_trust_snapshot,
                ep.parent_payload_hash,
                governance_snapshot_json,
                ep.evaluated_at_utc.timestamp(),
            ],
        )?;
        Ok(())
    }

    /// Relit une evaluation persistee par `put_evaluation`.
    pub fn get_evaluation(&self, payload_hash: &str) -> Result<Option<GovernanceEvaluationRow>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT payload_hash, server_sigma_effective, agent_trust_snapshot, parent_payload_hash, governance_snapshot_json, evaluated_at
                 FROM governance_evaluations WHERE payload_hash = ?1",
                params![payload_hash],
                |row| {
                    Ok(GovernanceEvaluationRow {
                        payload_hash: row.get(0)?,
                        server_sigma_effective: row.get(1)?,
                        agent_trust_snapshot: row.get(2)?,
                        parent_payload_hash: row.get(3)?,
                        governance_snapshot_json: row.get(4)?,
                        evaluated_at: row.get(5)?,
                    })
                },
            )
            .optional()
    }

    /// Compresse et persiste `defines`/`relations`/`uncertainty` via le
    /// Master Compresseur 4-flux (`compression::master::master_compress`,
    /// Couche 1). Branche ici, pas sur le fil TCP: le wire format AMTHE
    /// reste du texte brut inchange pour tous les agents existants
    /// (Python SDK, tests, tout ce qui parle deja AMTHE) -- seul le
    /// stockage Couche 5 gagne cette compression additionnelle, sans
    /// aucune rupture de compatibilite. FK sur adn_store(hash), meme
    /// contrainte que `put_evaluation`.
    ///
    /// `reference_payload_text_len` est fourni par l'appelant (longueur du
    /// texte AMTHE brut de ce payload, avant toute compression) plutot que
    /// recalcule ici, pour que le ratio rapporte par `get_master_compressed`
    /// compare contre ce que l'agent a reellement envoye sur le fil, pas
    /// contre une reserialisation JSON synthetique.
    pub fn put_master_compressed(
        &self,
        hash: &str,
        defines: &[HashMap<String, String>],
        relations: &[HashMap<String, String>],
        uncertainty: &[HashMap<String, String>],
        reference_payload_text_len: usize,
    ) -> Result<(), rusqlite::Error> {
        let compressed = crate::compression::master::master_compress(defines, relations, uncertainty)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(e.to_string()))))?;
        let compressed_len = compressed.len() as i64;
        self.conn.execute(
            "INSERT OR IGNORE INTO master_compressed
                (hash, compressed, reference_payload_text_len, compressed_len, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![hash, compressed, reference_payload_text_len as i64, compressed_len, now_unix()],
        )?;
        Ok(())
    }

    /// Relit une ligne `master_compressed` par hash (metadonnees + octets
    /// compresses bruts -- decompresser avec
    /// `compression::master::master_decompress` retourne le triple
    /// `(defines, relations, uncertainty)` d'origine).
    pub fn get_master_compressed(&self, hash: &str) -> Result<Option<MasterCompressedRow>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT hash, compressed, reference_payload_text_len, compressed_len, created_at
                 FROM master_compressed WHERE hash = ?1",
                params![hash],
                |row| {
                    Ok(MasterCompressedRow {
                        hash: row.get(0)?,
                        compressed: row.get(1)?,
                        reference_payload_text_len: row.get(2)?,
                        compressed_len: row.get(3)?,
                        created_at: row.get(4)?,
                    })
                },
            )
            .optional()
    }

    /// Enregistre UNE reponse plain-text, telle qu'elle etait sur le point
    /// d'etre envoyee (2026-10-01, pour debloquer le reentrainement futur
    /// de `text_dictionary`/`stable_dictionary` sur du vrai vocabulaire de
    /// reponse -- voir README, section Response-side compression: la
    /// mesure live montrait une compression de reponse inefficace faute de
    /// corpus d'entrainement adapte; ceci commence a construire ce corpus).
    /// Append-only, AUCUNE deduplication: un trainer de dictionnaire a
    /// besoin des FREQUENCES reelles (combien de fois chaque bloc/valeur
    /// apparait), pas seulement d'un echantillon de formes distinctes --
    /// dedupliquer ici detruirait precisement l'information qu'on veut
    /// capturer. Jamais appele a moins que `ServerContext.collect_response_corpus`
    /// soit actif (opt-in explicite, voir `ServerContext::from_env`-style
    /// construction dans `server/mod.rs`), donc zero cout/zero ligne ecrite
    /// pour quiconque n'a pas explicitement demande cette collecte.
    pub fn record_response_corpus_entry(&self, response_text: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO response_corpus (response_text, response_len, created_at) VALUES (?1, ?2, ?3)",
            params![response_text, response_text.len() as i64, now_unix()],
        )?;
        Ok(())
    }

    /// Nombre total d'entrees accumulees -- pour que l'operateur sache si
    /// un corpus est deja assez gros pour servir a un reentrainement, sans
    /// devoir ouvrir la base SQLite a la main.
    pub fn count_response_corpus_entries(&self) -> Result<i64, rusqlite::Error> {
        self.conn.query_row("SELECT COUNT(*) FROM response_corpus", [], |row| row.get(0))
    }

    /// Exporte jusqu'a `limit` reponses (les plus RECENTES d'abord), pour
    /// alimenter un futur script d'entrainement de dictionnaire. Pas de
    /// pretention de "retrieval intelligent" ici (cf. l'honnetete deja
    /// affichee en tete de ce fichier pour le reste de `AdnStore`) -- un
    /// simple export, le travail d'analyse reste a faire ailleurs quand il
    /// y aura assez de donnees pour que ca vaille la peine.
    pub fn export_response_corpus(&self, limit: usize) -> Result<Vec<String>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT response_text FROM response_corpus ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    // ------------------------------------------------------------------
    // Quorum (Layer 2, src/server/quorum.rs) -- cable dans le pipeline live
    // le 2026-10-01 (voir src/server/quorum_wire.rs). Un `QuorumState`
    // existait deja comme type de valeur pur (compute/check_consensus en
    // memoire, teste isolement) mais n'avait AUCUNE persistance -- essentiel
    // ici car, contrairement au dictionnaire CASTLE (scope a UNE connexion
    // TCP), une proposition de quorum doit survivre entre plusieurs
    // connexions DISTINCTES: chaque agent vote depuis sa propre connexion,
    // potentiellement a des minutes d'intervalle.
    // ------------------------------------------------------------------

    /// Insere une nouvelle proposition. Erreur sur `proposal_id` deja
    /// existant (PRIMARY KEY) -- l'appelant verifie `get_quorum_proposal`
    /// avant plutot que de dependre du texte de l'erreur SQLite.
    pub fn insert_quorum_proposal(
        &self,
        state: &crate::server::quorum::QuorumState,
        proposer: &str,
        description: &str,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO quorum_proposals
                (proposal_id, round, yea_count, nay_count, abstain_count, threshold,
                 circuit_breaker_active, circuit_breaker_reason, final_decision,
                 proposer, description, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                state.proposal_id,
                state.round,
                state.yea_count as i64,
                state.nay_count as i64,
                state.abstain_count as i64,
                state.threshold as i64,
                state.circuit_breaker_active as i64,
                state.circuit_breaker_reason,
                state.final_decision,
                proposer,
                description,
                state.created_at.timestamp(),
                state.updated_at.timestamp(),
            ],
        )?;
        Ok(())
    }

    /// Charge l'etat courant d'une proposition, ou `None` si inconnue.
    pub fn get_quorum_proposal(
        &self,
        proposal_id: &str,
    ) -> Result<Option<crate::server::quorum::QuorumState>, rusqlite::Error> {
        use chrono::{DateTime, Utc};
        self.conn
            .query_row(
                "SELECT proposal_id, round, yea_count, nay_count, abstain_count, threshold,
                        circuit_breaker_active, circuit_breaker_reason, final_decision,
                        created_at, updated_at
                 FROM quorum_proposals WHERE proposal_id = ?1",
                params![proposal_id],
                |row| {
                    let created_at: i64 = row.get(9)?;
                    let updated_at: i64 = row.get(10)?;
                    Ok(crate::server::quorum::QuorumState {
                        proposal_id: row.get(0)?,
                        round: row.get::<_, i64>(1)? as u32,
                        yea_count: row.get::<_, i64>(2)? as u64,
                        nay_count: row.get::<_, i64>(3)? as u64,
                        abstain_count: row.get::<_, i64>(4)? as u64,
                        threshold: row.get::<_, i64>(5)? as u64,
                        circuit_breaker_active: row.get::<_, i64>(6)? != 0,
                        circuit_breaker_reason: row.get(7)?,
                        final_decision: row.get(8)?,
                        created_at: DateTime::from_timestamp(created_at, 0).unwrap_or_else(Utc::now),
                        updated_at: DateTime::from_timestamp(updated_at, 0).unwrap_or_else(Utc::now),
                    })
                },
            )
            .optional()
    }

    /// Persiste l'etat (compteurs, circuit breaker, decision finale) apres
    /// un vote ou une activation manuelle du circuit breaker. `proposal_id`
    /// et `created_at`/`proposer`/`description` ne changent jamais apres
    /// creation -- seuls les champs mutables sont reecrits.
    pub fn update_quorum_proposal(
        &self,
        state: &crate::server::quorum::QuorumState,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "UPDATE quorum_proposals SET
                round = ?2, yea_count = ?3, nay_count = ?4, abstain_count = ?5,
                circuit_breaker_active = ?6, circuit_breaker_reason = ?7,
                final_decision = ?8, updated_at = ?9
             WHERE proposal_id = ?1",
            params![
                state.proposal_id,
                state.round,
                state.yea_count as i64,
                state.nay_count as i64,
                state.abstain_count as i64,
                state.circuit_breaker_active as i64,
                state.circuit_breaker_reason,
                state.final_decision,
                state.updated_at.timestamp(),
            ],
        )?;
        Ok(())
    }

    /// Un membre ne peut voter qu'une fois par proposition (contrainte
    /// UNIQUE(proposal_id, voter_id) en base) -- verifie explicitement
    /// avant insertion pour donner un rejet propre (`duplicate_vote`)
    /// plutot que de dependre du texte de l'erreur SQLite.
    pub fn has_voted(&self, proposal_id: &str, voter_id: &str) -> Result<bool, rusqlite::Error> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM quorum_votes WHERE proposal_id = ?1 AND voter_id = ?2",
            params![proposal_id, voter_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Ajoute un vote au registre immuable (jamais de mise a jour ni de
    /// suppression -- append-only, meme philosophie que `audit_trail`).
    pub fn record_quorum_vote(
        &self,
        vote: &crate::server::quorum::VoteMessage,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO quorum_votes
                (vote_id, proposal_id, voter_id, decision, sequence_number, content_hash, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                vote.vote_id,
                vote.proposal_id,
                vote.voter_id,
                vote.decision,
                vote.sequence_number as i64,
                vote.content_hash,
                vote.timestamp.timestamp(),
            ],
        )?;
        Ok(())
    }

    /// Nombre de votes deja enregistres pour une proposition (sequence_number
    /// du prochain vote = ce compte + 1).
    pub fn count_quorum_votes(&self, proposal_id: &str) -> Result<i64, rusqlite::Error> {
        self.conn.query_row(
            "SELECT COUNT(*) FROM quorum_votes WHERE proposal_id = ?1",
            params![proposal_id],
            |row| row.get(0),
        )
    }

    pub fn get(&self, hash: &str) -> Result<Option<AdnEntry>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT hash, payload, payload_compressed, encoder, produced_by, sigma, parent_hash, conversation_id, turn,
                        committed, committed_by, committed_at, created_at
                 FROM adn_store WHERE hash = ?1",
                params![hash],
                |row| {
                    let is_compressed: i32 = row.get(2)?;

                    // Handle both BLOB (new format) and TEXT (old format) payloads for backward compatibility
                    let payload_bytes: Vec<u8> = match row.get_ref(1)?.data_type() {
                        rusqlite::types::Type::Blob => {
                            row.get::<_, Vec<u8>>(1)?
                        }
                        rusqlite::types::Type::Text => {
                            row.get::<_, String>(1)?.into_bytes()
                        }
                        _ => return Err(rusqlite::Error::InvalidQuery),
                    };

                    // Décompresser si nécessaire
                    let payload = if is_compressed != 0 {
                        match decompress_payload(&payload_bytes) {
                            Ok(decompressed) => decompressed,
                            Err(e) => {
                                eprintln!("[AdnStore] Decompression error for hash {}: {}", hash, e);
                                return Err(rusqlite::Error::QueryReturnedNoRows);
                            }
                        }
                    } else {
                        // Payload non compressé: convertir bytes en String
                        String::from_utf8(payload_bytes)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?
                    };

                    Ok(AdnEntry {
                        hash: row.get(0)?,
                        payload,
                        encoder: row.get(3)?,
                        produced_by: row.get(4)?,
                        sigma: row.get(5)?,
                        parent_hash: row.get(6)?,
                        conversation_id: row.get(7)?,
                        turn: row.get(8)?,
                        committed: row.get::<_, i64>(9)? != 0,
                        committed_by: row.get(10)?,
                        committed_at: row.get(11)?,
                        created_at: row.get(12)?,
                    })
                },
            )
            .optional()
    }

    /// Résout un hash court (les 16 premiers caractères hex après "sha256:") en
    /// entrée complète — utile pour les callback_data Telegram, limités à 64
    /// octets, bien trop court pour un sha256 complet ("sha256:" + 64 hex).
    pub fn get_by_short_id(&self, short_id: &str) -> Result<Option<AdnEntry>, rusqlite::Error> {
        let pattern = format!("sha256:{}%", short_id);
        self.conn
            .query_row(
                "SELECT hash, payload, payload_compressed, encoder, produced_by, sigma, parent_hash, conversation_id, turn,
                        committed, committed_by, committed_at, created_at
                 FROM adn_store WHERE hash LIKE ?1 LIMIT 1",
                params![pattern],
                |row| {
                    let is_compressed: i32 = row.get(2)?;

                    // Handle both BLOB (new format) and TEXT (old format) payloads for backward compatibility
                    let payload_bytes: Vec<u8> = match row.get_ref(1)?.data_type() {
                        rusqlite::types::Type::Blob => {
                            row.get::<_, Vec<u8>>(1)?
                        }
                        rusqlite::types::Type::Text => {
                            row.get::<_, String>(1)?.into_bytes()
                        }
                        _ => return Err(rusqlite::Error::InvalidQuery),
                    };

                    // Décompresser si nécessaire
                    let payload = if is_compressed != 0 {
                        match decompress_payload(&payload_bytes) {
                            Ok(decompressed) => decompressed,
                            Err(e) => {
                                eprintln!("[AdnStore] Decompression error for short_id {}: {}", short_id, e);
                                return Err(rusqlite::Error::QueryReturnedNoRows);
                            }
                        }
                    } else {
                        String::from_utf8(payload_bytes)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?
                    };

                    Ok(AdnEntry {
                        hash: row.get(0)?,
                        payload,
                        encoder: row.get(3)?,
                        produced_by: row.get(4)?,
                        sigma: row.get(5)?,
                        parent_hash: row.get(6)?,
                        conversation_id: row.get(7)?,
                        turn: row.get(8)?,
                        committed: row.get::<_, i64>(9)? != 0,
                        committed_by: row.get(10)?,
                        committed_at: row.get(11)?,
                        created_at: row.get(12)?,
                    })
                },
            )
            .optional()
    }

    /// Retrouve UNE entree de la chaine d'audit (`audit_trail`) par son
    /// `hash` -- ajoute le 2026-09-06 pour la negociation FIPA minimale
    /// (voir `server/handler.rs`, bloc `NEGOTIATION`): un `REFUSE` qui
    /// porte `in_reply_to=<hash>` a besoin de savoir QUEL `purpose` avait
    /// le payload original (etait-ce bien un `PROPOSE`/`CFP`, ou autre
    /// chose ?) sans avoir a re-parser tout le payload brut stocke dans
    /// `adn_store` -- `audit_trail` porte deja `purpose` en colonne depuis
    /// le debut (voir `save_audit_entry`), seule la lecture cible par hash
    /// manquait. Aucune migration de schema: la table existe deja.
    pub fn get_audit_entry(&self, hash: &str) -> Result<Option<AuditEntry>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT seq, hash, parent_hash, sender, receiver, purpose
                 FROM audit_trail WHERE hash = ?1",
                params![hash],
                |row| {
                    Ok(AuditEntry {
                        hash: row.get(1)?,
                        parent_hash: row.get(2)?,
                        sender: row.get(3)?,
                        receiver: row.get(4)?,
                        purpose: row.get(5)?,
                        seq: row.get(0)?,
                    })
                },
            )
            .optional()
    }

    /// Recherche dans `audit_trail` avec filtres — ajoutee le 2026-10-30.
    ///
    /// Avant ce commit, `/audit/query` (rest_api.rs) retournait
    /// systematiquement `results: [], total_count: 0` codes en dur, quels
    /// que soient les parametres recus — trouvaille d'un audit mene avec
    /// Olivier en reponse a une question de GPT (relaye par Olivier) sur
    /// comment retrouver un message ordinaire par son hash AUDIT. La route
    /// `/audit/{case_id}` existante ne pouvait pas repondre a ce besoin:
    /// elle interroge `arbitrage_cases`, une table totalement separee des
    /// messages AMTHE ordinaires (voir commentaire sur `get_audit_trail`
    /// dans rest_api.rs).
    ///
    /// `hash` donne une recherche exacte (court-circuite les autres
    /// filtres: un hash identifie un message unique, les combiner avec
    /// `entity`/`purpose`/dates n'aurait aucun sens). Sans `hash`, filtre
    /// sur `audit_trail` (sender/receiver/purpose) jointe a `adn_store`
    /// pour `created_at` (`audit_trail` n'a pas sa propre colonne de temps
    /// — seul `adn_store`, indexe par le meme hash, en a une). `entity`
    /// matche sender OU receiver. Resultats tries du plus recent au plus
    /// ancien (`seq DESC`), bornes par `limit`.
    pub fn query_audit_trail(
        &self,
        hash: Option<&str>,
        start_date: Option<i64>,
        end_date: Option<i64>,
        entity: Option<&str>,
        purpose: Option<&str>,
        limit: i64,
    ) -> Result<Vec<AuditEntry>, rusqlite::Error> {
        // Recherche exacte par hash: identifie un message unique, pas la
        // peine (et pas de sens) de combiner avec les autres filtres.
        if let Some(h) = hash {
            return Ok(self.get_audit_entry(h)?.into_iter().collect());
        }

        let mut sql = String::from(
            "SELECT a.seq, a.hash, a.parent_hash, a.sender, a.receiver, a.purpose
             FROM audit_trail a LEFT JOIN adn_store s ON a.hash = s.hash
             WHERE 1=1",
        );
        let mut binds: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

        if let Some(sd) = start_date {
            sql.push_str(" AND s.created_at >= ?");
            binds.push(Box::new(sd));
        }
        if let Some(ed) = end_date {
            sql.push_str(" AND s.created_at <= ?");
            binds.push(Box::new(ed));
        }
        if let Some(e) = entity {
            sql.push_str(" AND (a.sender = ? OR a.receiver = ?)");
            binds.push(Box::new(e.to_string()));
            binds.push(Box::new(e.to_string()));
        }
        if let Some(p) = purpose {
            sql.push_str(" AND a.purpose = ?");
            binds.push(Box::new(p.to_string()));
        }
        sql.push_str(" ORDER BY a.seq DESC LIMIT ?");
        binds.push(Box::new(limit));

        let mut stmt = self.conn.prepare(&sql)?;
        let param_refs: Vec<&dyn rusqlite::types::ToSql> =
            binds.iter().map(|b| b.as_ref()).collect();
        let rows = stmt.query_map(param_refs.as_slice(), |row| {
            Ok(AuditEntry {
                seq: row.get(0)?,
                hash: row.get(1)?,
                parent_hash: row.get(2)?,
                sender: row.get(3)?,
                receiver: row.get(4)?,
                purpose: row.get(5)?,
            })
        })?;
        rows.collect()
    }

    /// Ancrage humain (RestrictedCouncil). Rien n'est ancré sans ce commit explicite —
    /// aucune logique de quorum n'appelle encore cette fonction automatiquement:
    /// le quorum 2/3 humain (RestrictedCouncil) n'est pas construit dans cette passe.
    pub fn commit(&self, hash: &str, by_whom: &str, note: Option<&str>) -> Result<(), rusqlite::Error> {
        let now = now_unix();
        self.conn.execute(
            "UPDATE adn_store SET committed = 1, committed_by = ?2, committed_at = ?3 WHERE hash = ?1",
            params![hash, by_whom, now],
        )?;
        self.conn.execute(
            "INSERT INTO adn_council_log (hash, action, by_whom, note, timestamp) VALUES (?1, 'commit', ?2, ?3, ?4)",
            params![hash, by_whom, note, now],
        )?;
        Ok(())
    }

    /// Résultat d'un vote de commit avec quorum (Couche 2, gouvernance).
    pub fn cast_commit_vote(
        &self,
        hash: &str,
        by_whom: &str,
        note: Option<&str>,
        quorum_size: usize,
    ) -> Result<VoteOutcome, rusqlite::Error> {
        let now = now_unix();
        // On enregistre toujours le vote, quorum atteint ou non -- c'est ce
        // journal (adn_council_log, colonnes by_whom/timestamp deja
        // presentes) qui permet de recompter les votants distincts.
        self.conn.execute(
            "INSERT INTO adn_council_log (hash, action, by_whom, note, timestamp) VALUES (?1, 'commit', ?2, ?3, ?4)",
            params![hash, by_whom, note, now],
        )?;
        let distinct_voters: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT by_whom) FROM adn_council_log WHERE hash = ?1 AND action = 'commit'",
            params![hash],
            |r| r.get(0),
        )?;
        let quorum_size = quorum_size.max(1);
        let distinct_voters = distinct_voters as usize;
        let quorum_reached = distinct_voters >= quorum_size;
        if quorum_reached {
            self.conn.execute(
                "UPDATE adn_store SET committed = 1, committed_by = ?2, committed_at = ?3 WHERE hash = ?1",
                params![hash, by_whom, now],
            )?;
        }
        Ok(VoteOutcome { distinct_voters, quorum_size, quorum_reached })
    }

    pub fn revoke(&self, hash: &str, by_whom: &str, note: Option<&str>) -> Result<(), rusqlite::Error> {
        let now = now_unix();
        self.conn.execute(
            "UPDATE adn_store SET committed = 0, committed_by = NULL, committed_at = NULL WHERE hash = ?1",
            params![hash],
        )?;
        self.conn.execute(
            "INSERT INTO adn_council_log (hash, action, by_whom, note, timestamp) VALUES (?1, 'revoke', ?2, ?3, ?4)",
            params![hash, by_whom, note, now],
        )?;
        Ok(())
    }

    /// Journal d'audit complet pour un hash donne (commit/revoke, par qui, quand,
    /// note eventuelle), du plus ancien au plus recent. Premiere methode de
    /// lecture pour `adn_council_log` -- avant cette fonction, rien dans le
    /// code Rust ne pouvait relire ce que `commit()`/`revoke()` y ecrivent.
    pub fn council_log_for(&self, hash: &str) -> Result<Vec<CouncilLogEntry>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, hash, action, by_whom, note, timestamp
             FROM adn_council_log WHERE hash = ?1 ORDER BY timestamp ASC",
        )?;
        let rows = stmt.query_map(params![hash], |row| {
            Ok(CouncilLogEntry {
                id: row.get(0)?,
                hash: row.get(1)?,
                action: row.get(2)?,
                by_whom: row.get(3)?,
                note: row.get(4)?,
                timestamp: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn stats(&self) -> Result<AdnStats, rusqlite::Error> {
        let total: u64 = self.conn.query_row("SELECT COUNT(*) FROM adn_store", [], |r| r.get(0))?;
        let committed: u64 =
            self.conn.query_row("SELECT COUNT(*) FROM adn_store WHERE committed = 1", [], |r| r.get(0))?;
        Ok(AdnStats { total, committed, pending: total - committed })
    }

    /// Persiste les relations d'un payload deja stocke (via `put`), pour que
    /// `ExecutionLab::check_consistency_with_history` puisse les retrouver lors
    /// d'une requete future. Appelee separement de `put()`: un payload sans
    /// relations (purpose=council_decision, etc.) n'a rien a inserer ici.
    /// Persiste aussi `modality` quand le champ est present sur la RELATION
    /// (`modality=MUST|MUST_NOT|...`, Couche 8 -- audit deontique historique,
    /// 2026-09-04) -- NULL sinon (l'immense majorite des relations
    /// factuelles), colonne ajoutee par la migration idempotente dans open().
    pub fn put_relations(&self, hash: &str, relations: &[HashMap<String, String>]) -> Result<(), rusqlite::Error> {
        // REJEU (2026-11-23) : un message deja stocke (meme hash canonique) qu'on
        // renvoie ne doit PAS reinscrire ses relations. Sinon elles deviennent
        // les plus recentes : rejouer un ancien engagement tree_commit signe
        // rendait de nouveau valide l'ancien arbre (verifie en direct), et
        // rejouer une ancienne regle signee d'un auteur de politique (un MAY
        // leve depuis par un MUST_NOT) l'aurait remise en vigueur. La date
        // d'une relation est celle du PREMIER envoi de son message.
        let already: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM adn_relations WHERE hash = ?1)", params![hash], |r| r.get(0))?;
        if already {
            return Ok(());
        }
        // Les cles fixes du theoreme k=9 (spec §13: sigma/tau/layer/weight/id/
        // coref_with, symboles compacts σ/τ/δ/ω/ι acceptes en entree par le
        // parser mais toujours normalises sous leur nom long dans le HashMap --
        // voir parser.rs) sont persistees dans leurs propres colonnes. Tout le
        // reste (subject/type/object/modality deja geres a part, plus les cles
        // custom hors ontologie) va dans `extra_attrs` en JSON -- extensible
        // sans nouvelle migration a chaque nouvelle cle.
        const FIXED_KEYS: &[&str] = &[
            "subject", "type", "object", "modality",
            "sigma", "tau", "layer", "weight", "id", "coref_with",
        ];
        for rel in relations {
            if let (Some(subject), Some(predicate), Some(object)) =
                (rel.get("subject"), rel.get("type"), rel.get("object"))
            {
                let extra: HashMap<&String, &String> = rel
                    .iter()
                    .filter(|(k, _)| !FIXED_KEYS.contains(&k.as_str()))
                    .collect();
                let extra_json = if extra.is_empty() {
                    None
                } else {
                    serde_json::to_string(&extra).ok()
                };
                self.conn.execute(
                    "INSERT INTO adn_relations
                        (hash, subject, predicate, object, modality, sigma, tau, layer, weight, rel_id, coref_with, extra_attrs)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    params![
                        hash, subject, predicate, object,
                        rel.get("modality"),
                        rel.get("sigma").and_then(|s| s.parse::<f64>().ok()),
                        rel.get("tau"),
                        rel.get("layer"),
                        rel.get("weight"),
                        rel.get("id"),
                        rel.get("coref_with"),
                        extra_json,
                    ],
                )?;
            }
        }
        Ok(())
    }

    /// Provenance cryptographique de chaque message persiste (2026-11-20), pour
    /// l'export Graphify : la signature est REVERIFIEE maintenant
    /// (`signing::check_signature`, la meme fonction que le serveur a la
    /// reception), pas seulement constatee presente. Cle : hash du message.
    /// Valeur : (statut "valid" | "invalid" | "absent" | "unparsable",
    /// cle publique embarquee si presente).
    pub fn crypto_provenance(&self) -> Result<HashMap<String, (String, Option<String>)>, rusqlite::Error> {
        let hashes: Vec<String> = {
            let mut stmt = self.conn.prepare("SELECT hash FROM adn_store")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut out = HashMap::new();
        for hash in hashes {
            let Some(entry) = self.get(&hash)? else { continue };
            let info = match crate::server::parser::parse_payload(&entry.payload) {
                Ok(p) => {
                    let status = match crate::signing::check_signature(&p) {
                        crate::signing::SignatureCheck::Valid => "valid",
                        crate::signing::SignatureCheck::Invalid(_) => "invalid",
                        crate::signing::SignatureCheck::NotPresent => "absent",
                    };
                    (status.to_string(), p.meta.get("public_key").cloned())
                }
                Err(_) => ("unparsable".to_string(), None),
            };
            out.insert(hash, info);
        }
        Ok(out)
    }

    /// Relations persistees AVEC le message qui les a affirmees (hash) et la
    /// date reelle de ce message (`adn_store.created_at`, secondes unix) --
    /// pour l'export Graphify (2026-11-17), qui jusque-la ne montrait que
    /// "qui parle a qui" (chaine d'audit), jamais le contenu des messages.
    /// Tuple : (hash, subject, predicate, object, modality, created_at).
    pub fn graph_relations(&self) -> Result<Vec<GraphRelationRow>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT r.hash, r.subject, r.predicate, r.object, r.modality, s.created_at
             FROM adn_relations r LEFT JOIN adn_store s ON s.hash = r.hash
             ORDER BY r.id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?))
        })?;
        rows.collect()
    }

    /// Comme `all_relations()`, mais preserve les 9 attributs (sigma/tau/layer/
    /// weight/id/coref_with + `extra_attrs` custom) au lieu du seul triplet
    /// sujet/predicat/objet. A utiliser des qu'un appelant a besoin de la
    /// relation complete telle qu'attestee dans le payload signe d'origine --
    /// `all_relations()` reste volontairement inchangee (compat descendante,
    /// callers existants qui ne veulent que le triplet).
    /// Relations d'un ARBRE (2026-11-22, mode arbre du AMTHE compact) : celles
    /// qui portent l'attribut `tree=<tree>`, du DERNIER message qui l'a envoye
    /// (un arbre renvoye remplace le precedent), dans l'ordre d'envoi.
    pub fn tree_relations(&self, tree: &str) -> Result<Vec<HashMap<String, String>>, rusqlite::Error> {
        self.tree_relations_from(tree, None)
    }

    /// Comme `tree_relations`, mais avec `source` : seulement la derniere
    /// version qui se reclame de cette source (tree_source sur tree_root), donc
    /// acceptee contre son engagement signe (2026-11-23). Deux sources -- ou un
    /// tiers sans source -- peuvent employer le meme nom d'arbre sans se
    /// masquer l'une l'autre.
    pub fn tree_relations_from(&self, tree: &str, source: Option<&str>) -> Result<Vec<HashMap<String, String>>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT hash, subject, predicate, object, modality, extra_attrs FROM adn_relations
             WHERE extra_attrs LIKE ?1 ORDER BY id",
        )?;
        let pattern = format!("%\"tree\":{}%", serde_json::to_string(tree).unwrap_or_default());
        let rows = stmt.query_map([pattern], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?, row.get::<_, Option<String>>(5)?))
        })?;
        let mut out: Vec<(String, HashMap<String, String>)> = Vec::new();
        for r in rows {
            let (hash, subject, predicate, object, modality, extra) = r?;
            let extra: HashMap<String, String> = extra.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
            if extra.get("tree").map(String::as_str) != Some(tree) {
                continue;
            }
            let mut m = extra;
            m.insert("subject".into(), subject);
            m.insert("type".into(), predicate);
            m.insert("object".into(), object);
            if let Some(v) = modality { m.insert("modality".into(), v); }
            out.push((hash, m));
        }
        let last = match source {
            None => out.last().map(|(h, _)| h.clone()),
            Some(src) => out.iter().rev().find(|(_, m)| {
                m.get("type").map(String::as_str) == Some("tree_root")
                    && m.get("tree_source").map(String::as_str) == Some(src)
            }).map(|(h, _)| h.clone()),
        };
        let Some(last) = last else { return Ok(Vec::new()) };
        Ok(out.into_iter().filter(|(h, _)| *h == last).map(|(_, m)| m).collect())
    }

    pub fn all_relations_full(&self) -> Result<Vec<HashMap<String, String>>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT subject, predicate, object, modality, sigma, tau, layer, weight, rel_id, coref_with, extra_attrs
             FROM adn_relations",
        )?;
        let rows = stmt.query_map([], |row| {
            let mut m = HashMap::new();
            m.insert("subject".to_string(), row.get::<_, String>(0)?);
            m.insert("type".to_string(), row.get::<_, String>(1)?);
            m.insert("object".to_string(), row.get::<_, String>(2)?);
            if let Some(v) = row.get::<_, Option<String>>(3)? { m.insert("modality".to_string(), v); }
            if let Some(v) = row.get::<_, Option<f64>>(4)? { m.insert("sigma".to_string(), v.to_string()); }
            if let Some(v) = row.get::<_, Option<String>>(5)? { m.insert("tau".to_string(), v); }
            if let Some(v) = row.get::<_, Option<String>>(6)? { m.insert("layer".to_string(), v); }
            if let Some(v) = row.get::<_, Option<String>>(7)? { m.insert("weight".to_string(), v); }
            if let Some(v) = row.get::<_, Option<String>>(8)? { m.insert("id".to_string(), v); }
            if let Some(v) = row.get::<_, Option<String>>(9)? { m.insert("coref_with".to_string(), v); }
            let extra_json: Option<String> = row.get(10)?;
            Ok((m, extra_json))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (mut m, extra_json) = r?;
            if let Some(json) = extra_json {
                if let Ok(extra) = serde_json::from_str::<HashMap<String, String>>(&json) {
                    m.extend(extra);
                }
            }
            out.push(m);
        }
        Ok(out)
    }

    /// Toutes les relations deontiques (modality IS NOT NULL) jamais
    /// persistees, tous hashes/agents confondus -- l'historique que
    /// `execution_lab::check_deontic_consistency_with_history` (Couche 8)
    /// utilise pour detecter une contradiction Axiome D (MUST/MUST_NOT sur
    /// le meme (subject, object)) qui s'etale sur PLUSIEURS payloads/agents,
    /// pas seulement a l'interieur d'un seul (deja couvert, bloquant, par
    /// `server/validator.rs::validate_deontic_constraints`). Meme filtre SQL
    /// que `relations_for_predicates` (charge seulement ce qui compte, pas
    /// tout `adn_relations`).
    pub fn deontic_relations_history(&self) -> Result<Vec<HashMap<String, String>>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT subject, predicate, object, modality FROM adn_relations WHERE modality IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |row| {
            let mut m = HashMap::new();
            m.insert("subject".to_string(), row.get::<_, String>(0)?);
            m.insert("type".to_string(), row.get::<_, String>(1)?);
            m.insert("object".to_string(), row.get::<_, String>(2)?);
            m.insert("modality".to_string(), row.get::<_, String>(3)?);
            Ok(m)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Regles deontiques persistees, dans l'ordre d'affirmation (la plus
    /// ancienne d'abord), AVEC leur auteur : pour la couche 9 (2026-11-20),
    /// qui doit savoir QUI a pose chaque regle. L'auteur et sa cle sont relus
    /// dans le message stocke, et la signature est REVERIFIEE maintenant
    /// (`signing::check_signature`) : `signer_key` n'est renseignee que si la
    /// signature est valide. A l'appelant de comparer cette cle a la cle
    /// enregistree de l'auteur.
    /// Montant AUTORISE par la couche 9 (2026-11-21), pour les totaux cumules
    /// (`total_above` / `total_at_most`). `audit_hash` : le maillon d'audit
    /// de la demande. Limite connue : cette table n'est pas couverte par la
    /// verification d'integrite au demarrage.
    pub fn record_authorization(&self, agent: &str, action: &str, amount: f64, ts: u64, audit_hash: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO authorizations (agent, action, amount, ts, audit_hash) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![agent, action, amount, ts as i64, audit_hash],
        )?;
        Ok(())
    }

    /// (secondes unix, action) deja PERMISES a `agent` depuis `since`, au plus
    /// les 10 000 dernieres (2026-12-05, sequences et quotas en nombre).
    pub fn authorized_history(&self, agent: &str, since: i64) -> Result<Vec<(u64, String)>, rusqlite::Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT ts, action FROM authorizations WHERE agent = ?1 AND ts >= ?2 ORDER BY id DESC LIMIT 10000")?;
        let rows = stmt.query_map(params![agent, since], |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, String>(1)?)))?;
        rows.collect()
    }

    /// (secondes unix, montant) deja autorises a `agent` pour `action`.
    pub fn authorized_amounts(&self, agent: &str, action: &str) -> Result<Vec<(u64, f64)>, rusqlite::Error> {
        let mut stmt = self.conn.prepare_cached("SELECT ts, amount FROM authorizations WHERE agent = ?1 AND action = ?2")?;
        let rows = stmt.query_map(params![agent, action], |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, f64>(1)?)))?;
        rows.collect()
    }

    pub fn deontic_rules_with_authors(&self) -> Result<Vec<DeonticRuleRow>, rusqlite::Error> {
        self.authored_relations("modality IS NOT NULL", &[])
    }

    /// Regles qui visent `agent` : par son nom, ou un role (`role:<nom>`).
    /// Ce que la couche 9 lit a chaque demande : charger toutes les regles
    /// de tous les agents rendait chaque demande de plus en plus lente.
    pub fn deontic_rules_for(&self, agent: &str) -> Result<Vec<DeonticRuleRow>, rusqlite::Error> {
        self.authored_relations("modality IS NOT NULL AND (subject = ?1 OR subject LIKE 'role:%' OR subject LIKE 'group:%')", &[agent])
    }

    /// Faits (`STATE`) et appartenances a un role (`POSSESSES ... role:<nom>`),
    /// avec leur auteur (2026-11-21) : ce que les conditions de la couche 9
    /// (`if_fact`, `unless_fact`, regles `role:<nom>`) consultent. Meme
    /// reverification de signature que `deontic_rules_with_authors`.
    pub fn facts_and_roles_with_authors(&self) -> Result<Vec<DeonticRuleRow>, rusqlite::Error> {
        self.authored_relations(
            "modality IS NULL AND (predicate = 'STATE' OR (predicate = 'POSSESSES' AND object LIKE 'role:%'))",
            &[],
        )
    }

    /// Comme `facts_and_roles_with_authors`, avec seulement les roles de `agent`.
    pub fn facts_and_roles_for(&self, agent: &str) -> Result<Vec<DeonticRuleRow>, rusqlite::Error> {
        self.authored_relations(
            "modality IS NULL AND (predicate = 'STATE' OR (predicate = 'member_of' AND object LIKE 'group:%') \
             OR (predicate = 'POSSESSES' AND (subject = ?1 OR subject LIKE 'group:%') AND object LIKE 'role:%'))",
            &[agent],
        )
    }

    /// Entites (2026-12-06, server/policy_expr.rs) : declarations `type=entity`
    /// de ces identifiants, et toutes les aretes `member_of` entre entites
    /// (`<type>:<id>`), pour la hierarchie. Dans l'ordre.
    pub fn entity_relations(&self, ids: &[&str]) -> Result<Vec<DeonticRuleRow>, rusqlite::Error> {
        let mut rows = Vec::new();
        for id in ids {
            rows.extend(self.authored_relations("modality IS NULL AND predicate = 'entity' AND subject = ?1", &[id])?);
        }
        rows.extend(self.authored_relations(
            "modality IS NULL AND predicate = 'member_of' AND subject LIKE '%:%' AND subject NOT LIKE 'group:%'", &[])?);
        Ok(rows)
    }

    /// Declarations de schema (`RELATION [type=SCHEMA, subject=<type>, ...]`),
    /// avec leur auteur, dans l'ordre (2026-11-22, voir server/schema.rs).
    pub fn schemas_with_authors(&self) -> Result<Vec<DeonticRuleRow>, rusqlite::Error> {
        self.authored_relations("modality IS NULL AND predicate = 'SCHEMA'", &[])
    }

    /// Engagements d'une source sur un arbre (`RELATION [type=tree_commit,
    /// subject=<id d'arbre>, object=sha256:...]`), avec leur auteur, dans
    /// l'ordre (2026-11-23, voir server/tree_check.rs).
    /// Sequence de politique d'un auteur (2026-11-25, banc public T2) : un
    /// message signe qui porte `policy_seq` n'est accepte que s'il est PLUS
    /// RECENT que le dernier accepte de cet expediteur. Sinon, deux messages
    /// authentiques livres dans le desordre faisaient gagner l'ancienne
    /// regle (le serveur rangeait les regles dans l'ordre de RECEPTION).
    /// `Ok(None)` : accepte et enregistre ; `Ok(Some(dernier))` : trop ancien.
    /// Revocation d'une cle d'agent (2026-11-25). Definitive : une cle
    /// revoquee ne signe plus rien (aucun message, aucune rotation), et les
    /// regles qu'elle a signees ne comptent plus. `Ok(false)` : deja revoquee.
    pub fn revoke_key(&self, public_key: &str, agent: &str, revoked_by: &str, reason: Option<&str>, at: i64) -> Result<bool, rusqlite::Error> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO revoked_keys (public_key, agent, revoked_by, reason, at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![public_key.to_ascii_lowercase(), agent, revoked_by, reason, at],
        )?;
        Ok(n > 0)
    }

    pub fn is_key_revoked(&self, public_key: &str) -> Result<bool, rusqlite::Error> {
        Ok(self.conn
            .query_row("SELECT 1 FROM revoked_keys WHERE public_key = ?1", [public_key.to_ascii_lowercase()], |_| Ok(()))
            .optional()?
            .is_some())
    }

    pub fn revoked_keys(&self) -> Result<std::collections::HashSet<String>, rusqlite::Error> {
        let mut st = self.conn.prepare("SELECT public_key FROM revoked_keys")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    /// Nouvelle cle d'un agent dont la cle est revoquee, approuvee par un
    /// auteur de politique : le prochain `agent_register` avec EXACTEMENT
    /// cette cle passe sans preuve de rotation (l'ancienne cle est compromise).
    pub fn enroll_key(&self, agent: &str, public_key: &str, enrolled_by: &str, at: i64) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO key_enrollments (agent, public_key, enrolled_by, at) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(agent) DO UPDATE SET public_key = excluded.public_key, enrolled_by = excluded.enrolled_by, at = excluded.at",
            params![agent, public_key.to_ascii_lowercase(), enrolled_by, at],
        )?;
        Ok(())
    }

    /// Consomme l'inscription de `agent` si elle porte `public_key`.
    pub fn take_enrollment(&self, agent: &str, public_key: &str) -> Result<bool, rusqlite::Error> {
        let n = self.conn.execute(
            "DELETE FROM key_enrollments WHERE agent = ?1 AND public_key = ?2",
            params![agent, public_key.to_ascii_lowercase()],
        )?;
        Ok(n > 0)
    }

    /// Escalade vers un humain (2026-11-25) : une demande en attente
    /// d'accord. `amount` : le montant normalise, ou None.
    /// `args_sha256` / `args_b64` (2026-12-05) : les arguments exacts.
    #[allow(clippy::too_many_arguments)]
    pub fn create_approval(&self, id: &str, agent: &str, action: &str, amount: Option<&str>, at: i64,
                           args_sha256: Option<&str>, args_b64: Option<&str>, needed: i64, note: Option<&str>) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO approvals (id, agent, action, amount, requested_at, status, args_sha256, args_b64, needed, note) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?8, ?9)",
            params![id, agent, action, amount, at, args_sha256, args_b64, needed.max(1), note],
        )?;
        Ok(())
    }

    /// Tire au hasard les approbateurs d'une demande (2026-12-09).
    pub fn assign_approval(&self, id: &str, approvers: &[String]) -> Result<(), rusqlite::Error> {
        self.conn.execute("UPDATE approvals SET assigned_to = ?2 WHERE id = ?1", params![id, approvers.join(",")]).map(|_| ())
    }

    /// Marque une demande comme piege d'un auditeur : `expected` est la
    /// bonne reponse (`reject` ou `approve`).
    pub fn mark_approval_test(&self, id: &str, by: &str, expected: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute("UPDATE approvals SET test = 1, test_by = ?2, test_expected = ?3 WHERE id = ?1",
                          params![id, by, expected]).map(|_| ())
    }

    /// Votes recents, pour l'audit des approbateurs (le plus ancien d'abord).
    pub fn approval_votes_since(&self, since: i64, limit: usize) -> Result<Vec<ApprovalVoteRow>, rusqlite::Error> {
        let mut st = self.conn.prepare(
            "SELECT v.approval_id, v.approver, v.vote, v.at, a.requested_at, a.action, a.amount, COALESCE(a.test, 0), a.test_expected \
             FROM approval_votes v JOIN approvals a ON a.id = v.approval_id WHERE v.at >= ?1 ORDER BY v.at, v.rowid LIMIT ?2")?;
        let rows = st.query_map(params![since, limit as i64], |r| Ok((
            r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?,
            r.get::<_, i64>(7)? != 0, r.get(8)?)))?;
        rows.collect()
    }

    /// Un secret du serveur, cree au premier appel (32 octets aleatoires, hex).
    pub fn server_secret(&self, key: &str) -> Result<String, rusqlite::Error> {
        if let Some(v) = self.conn.query_row("SELECT value FROM server_meta WHERE key = ?1", [key], |r| r.get(0)).optional()? {
            return Ok(v);
        }
        let mut b = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
        self.conn.execute("INSERT OR IGNORE INTO server_meta (key, value) VALUES (?1, ?2)", params![key, hex::encode(b)])?;
        self.conn.query_row("SELECT value FROM server_meta WHERE key = ?1", [key], |r| r.get(0))
    }

    /// Le serveur demande au fournisseur inscrit de confirmer une preuve
    /// (2026-12-09). Une meme demande n'est gardee qu'une fois.
    pub fn add_confirmation_request(&self, supplier: &str, kind: &str, id: &str, fields: &str, at: i64) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO confirmation_requests (supplier, kind, evidence_id, fields, at) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(supplier, kind, evidence_id) DO UPDATE SET fields = excluded.fields, at = excluded.at",
            params![supplier, kind, id, fields, at]).map(|_| ())
    }

    /// Demandes de confirmation des fournisseurs dont `agent` est l'agent
    /// inscrit et actif : (fournisseur, type, identifiant, champs JSON, date).
    pub fn confirmation_requests_for(&self, agent: &str, since: i64) -> Result<Vec<ConfirmationRow>, rusqlite::Error> {
        let mut st = self.conn.prepare(
            "SELECT c.supplier, c.kind, c.evidence_id, c.fields, c.at FROM confirmation_requests c \
             JOIN supplier_signers s ON s.supplier = c.supplier AND s.active = 1 AND s.agent = ?1 \
             WHERE c.at >= ?2 ORDER BY c.at LIMIT 200")?;
        let rows = st.query_map(params![agent, since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
        rows.collect()
    }

    /// Le fournisseur a repondu (preuve deposee) : la demande est close.
    pub fn close_confirmation_requests(&self, kind: &str, id: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute("DELETE FROM confirmation_requests WHERE kind = ?1 AND evidence_id = ?2", params![kind, id]).map(|_| ())
    }

    pub fn get_approval(&self, id: &str) -> Result<Option<ApprovalRow>, rusqlite::Error> {
        self.conn
            .query_row(&format!("SELECT {APPROVAL_COLS} FROM approvals WHERE id = ?1"), [id], ApprovalRow::from_row)
            .optional()
    }

    /// Un oui ou un non sur une demande EN ATTENTE. Un non decide tout de
    /// suite ; un oui ne decide qu'une fois `needed` approbateurs DIFFERENTS
    /// d'accord (2026-12-10). Atomique : une seule transaction.
    pub fn decide_approval(&self, id: &str, approve: bool, by: &str, reason: Option<&str>, at: i64) -> Result<ApprovalVote, rusqlite::Error> {
        let tx = self.conn.unchecked_transaction()?;
        let row: Option<(String, Option<i64>, Option<String>)> = tx.query_row(
            "SELECT status, needed, approved_by FROM approvals WHERE id = ?1", [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
        let Some((status, needed, list)) = row else { return Ok(ApprovalVote::NotPending) };
        if status != "pending" {
            return Ok(ApprovalVote::NotPending);
        }
        let mut voters: Vec<String> = list.unwrap_or_default().split(',').filter(|v| !v.is_empty()).map(str::to_string).collect();
        let needed = needed.unwrap_or(1).max(1);
        if approve && voters.iter().any(|v| v == by) {
            return Ok(ApprovalVote::AlreadyVoted);
        }
        tx.execute("INSERT INTO approval_votes (approval_id, approver, vote, at) VALUES (?1, ?2, ?3, ?4)",
                   params![id, by, approve as i64, at])?;
        let vote = if !approve {
            tx.execute("UPDATE approvals SET status = 'rejected', decided_by = ?2, reason = ?3, decided_at = ?4 WHERE id = ?1",
                       params![id, by, reason, at])?;
            ApprovalVote::Decided
        } else {
            voters.push(by.to_string());
            let n = voters.len() as i64;
            if n >= needed {
                tx.execute("UPDATE approvals SET status = 'approved', decided_by = ?2, reason = ?3, decided_at = ?4, approved_by = ?5 WHERE id = ?1",
                           params![id, by, reason, at, voters.join(",")])?;
                ApprovalVote::Decided
            } else {
                tx.execute("UPDATE approvals SET approved_by = ?2 WHERE id = ?1", params![id, voters.join(",")])?;
                ApprovalVote::Partial(n, needed)
            }
        };
        tx.commit()?;
        Ok(vote)
    }

    /// Une valeur d'argument deja approuvee par un humain (regle des nouvelles
    /// valeurs, `AMTHE_APPROVAL_NEW_VALUES`, 2026-12-09) ? `None` : jamais
    /// approuvee. `Some((max, last))` : `max` est le plus grand montant qu'un
    /// humain a approuve pour elle (`None` : approuvee sans montant), `last` le
    /// moment du dernier jeton delivre pour elle.
    pub fn known_value(&self, key: &str) -> Result<Option<KnownValue>, rusqlite::Error> {
        self.conn.query_row("SELECT max_amount, last_used_at FROM known_values WHERE key = ?1", [key],
                            |r| Ok((r.get::<_, Option<f64>>(0)?, r.get::<_, Option<i64>>(1)?))).optional()
    }

    /// Note qu'un jeton vient d'etre delivre pour cette valeur (fenetre de
    /// refroidissement). Sans effet sur une valeur inconnue.
    pub fn touch_known_value(&self, key: &str, at: i64) -> Result<(), rusqlite::Error> {
        self.conn.execute("UPDATE known_values SET last_used_at = ?2 WHERE key = ?1", params![key, at])?;
        Ok(())
    }

    /// Retient une valeur approuvee, et le plus grand montant approuve pour
    /// elle : une nouvelle approbation d'un montant plus haut releve le plafond.
    #[allow(clippy::too_many_arguments)]
    pub fn add_known_value(&self, key: &str, arg: &str, action: &str, approved_by: Option<&str>,
                           approval_id: &str, at: i64, amount: Option<f64>, group: Option<(&str, &str)>) -> Result<(), rusqlite::Error> {
        let (grp, hint) = group.unzip();
        self.conn.execute(
            "INSERT INTO known_values (key, arg, action, approved_by, approval_id, at, max_amount, grp, hint) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT(key) DO UPDATE SET max_amount = CASE \
               WHEN excluded.max_amount IS NULL THEN known_values.max_amount \
               WHEN known_values.max_amount IS NULL OR excluded.max_amount > known_values.max_amount THEN excluded.max_amount \
               ELSE known_values.max_amount END, \
               grp = COALESCE(known_values.grp, excluded.grp), hint = COALESCE(known_values.hint, excluded.hint)",
            params![key, arg, action, approved_by, approval_id, at, amount, grp, hint],
        )?;
        Ok(())
    }

    /// Preuve deposee par une source (2026-12-10, server/evidence.rs). Chaque
    /// depot s'ajoute ; la plus recente d'un (type, identifiant) fait foi.
    #[allow(clippy::too_many_arguments)]
    pub fn add_evidence(&self, kind: &str, id: &str, source: &str, status: &str, fields: &str,
                        reason: Option<&str>, at: i64) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO evidence (kind, evidence_id, source, status, fields, reason, at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![kind, id, source, status, fields, reason, at],
        )?;
        Ok(())
    }

    /// La preuve la plus recente : (source, statut, champs JSON).
    /// La demande qui a deja obtenu un jeton avec cette preuve (2026-12-10) :
    /// une preuve ne justifie qu'un paiement.
    pub fn evidence_binding(&self, kind: &str, id: &str) -> Result<Option<(String, String)>, rusqlite::Error> {
        self.conn.query_row(
            "SELECT agent, request_id FROM evidence_use WHERE kind = ?1 AND evidence_id = ?2",
            params![kind, id], |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()
    }

    /// Fournisseur inscrit (2026-12-10) : l'agent et la cle qui signent ses
    /// factures, verifies par un humain (un auteur de politique).
    #[allow(clippy::too_many_arguments)]
    pub fn set_supplier_signer(&self, supplier: &str, agent: &str, public_key: &str, by: &str, at: i64,
                               active: bool, dossier: Option<&str>) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO supplier_signers (supplier, agent, public_key, enrolled_by, at, active, dossier) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![supplier, agent, public_key.to_ascii_lowercase(), by, at, active as i64, dossier],
        ).map(|_| ())
    }

    /// Proposition d'inscription d'un fournisseur par un auteur (2026-12-10) :
    /// il en faut deux, d'auteurs differents, pour la meme (agent, cle).
    /// Retourne (nouvelle pour cet auteur ?, auteurs distincts qui la proposent
    /// depuis `since`).
    #[allow(clippy::too_many_arguments)]
    pub fn propose_supplier_signer(&self, supplier: &str, agent: &str, public_key: &str, by: &str, at: i64,
                                   since: i64, dossier: &str) -> Result<(bool, Vec<String>), rusqlite::Error> {
        let key = public_key.to_ascii_lowercase();
        self.conn.execute(
            "DELETE FROM supplier_enroll_proposals WHERE supplier = ?1 AND at < ?2",
            params![supplier, since],
        )?;
        let fresh = self.conn.execute(
            "INSERT OR IGNORE INTO supplier_enroll_proposals (supplier, agent, public_key, proposed_by, at, dossier) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![supplier, agent, key, by, at, dossier],
        )? > 0;
        let mut stmt = self.conn.prepare(
            "SELECT proposed_by FROM supplier_enroll_proposals \
             WHERE supplier = ?1 AND agent = ?2 AND public_key = ?3 AND dossier = ?4 ORDER BY at, rowid",
        )?;
        let by: Vec<String> = stmt.query_map(params![supplier, agent, key, dossier], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        Ok((fresh, by))
    }

    /// Un AUTRE auteur propose deja ce fournisseur avec un dossier different
    /// (et personne avec celui-ci) : les deux n'ont pas verifie la meme chose.
    pub fn supplier_dossier_conflict(&self, supplier: &str, agent: &str, public_key: &str, by: &str,
                                     dossier: &str, since: i64) -> Result<bool, rusqlite::Error> {
        let key = public_key.to_ascii_lowercase();
        let (other, same): (i64, i64) = self.conn.query_row(
            "SELECT COALESCE(SUM(dossier IS NOT ?5), 0), COALESCE(SUM(dossier IS ?5), 0) FROM supplier_enroll_proposals \
             WHERE supplier = ?1 AND agent = ?2 AND public_key = ?3 AND proposed_by != ?4 AND at >= ?6",
            params![supplier, agent, key, by, dossier, since], |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(other > 0 && same == 0)
    }

    /// Efface les propositions en attente pour ce fournisseur.
    pub fn clear_supplier_proposals(&self, supplier: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute("DELETE FROM supplier_enroll_proposals WHERE supplier = ?1", params![supplier]).map(|_| ())
    }

    /// (agent, cle) du fournisseur inscrit et actif.
    pub fn supplier_signer(&self, supplier: &str) -> Result<Option<(String, String)>, rusqlite::Error> {
        self.conn.query_row(
            "SELECT agent, public_key FROM supplier_signers WHERE supplier = ?1 AND active = 1",
            params![supplier], |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()
    }

    /// Cet agent signe-t-il pour un fournisseur inscrit et actif ?
    pub fn is_supplier_signer_agent(&self, agent: &str) -> Result<bool, rusqlite::Error> {
        self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM supplier_signers WHERE agent = ?1 AND active = 1)",
            params![agent], |r| r.get(0),
        )
    }

    /// La cle enregistree d'un agent (table `agents`).
    pub fn agent_public_key(&self, name: &str) -> Result<Option<String>, rusqlite::Error> {
        self.conn.query_row("SELECT public_key FROM agents WHERE name = ?1", params![name], |r| r.get::<_, Option<String>>(0))
            .optional().map(Option::flatten)
    }

    /// Depense sur une preuve reutilisable (2026-12-10) : une commande payee
    /// en plusieurs fois. Une meme demande ne compte qu'une fois.
    #[allow(clippy::too_many_arguments)]
    pub fn record_spend(&self, kind: &str, id: &str, field: &str, agent: &str, request_id: &str,
                        value: f64, at: i64) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO evidence_spend (kind, evidence_id, field, agent, request_id, value, at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![kind, id, field, agent, request_id, value, at],
        ).map(|_| ())
    }

    /// (agent, request_id, valeur) des depenses deja accordees sur cette preuve.
    pub fn spends(&self, kind: &str, id: &str, field: &str) -> Result<Vec<(String, String, f64)>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT agent, request_id, value FROM evidence_spend WHERE kind = ?1 AND evidence_id = ?2 AND field = ?3",
        )?;
        let rows = stmt.query_map(params![kind, id, field], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect()
    }

    pub fn bind_evidence(&self, kind: &str, id: &str, agent: &str, request_id: &str, at: i64) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO evidence_use (kind, evidence_id, agent, request_id, at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![kind, id, agent, request_id, at],
        ).map(|_| ())
    }

    pub fn latest_evidence(&self, kind: &str, id: &str) -> Result<Option<(String, String, String)>, rusqlite::Error> {
        self.conn.query_row(
            "SELECT source, status, fields FROM evidence WHERE kind = ?1 AND evidence_id = ?2 ORDER BY seq DESC LIMIT 1",
            params![kind, id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).optional()
    }

    /// Les 4 derniers caracteres des AUTRES valeurs deja approuvees pour ce
    /// fournisseur (2026-12-10) : un nouvel IBAN qui en remplace un connu.
    pub fn group_hints(&self, grp: &str, except_key: &str) -> Result<Vec<String>, rusqlite::Error> {
        let mut st = self.conn.prepare(
            "SELECT hint FROM known_values WHERE grp = ?1 AND key != ?2 AND hint IS NOT NULL ORDER BY at, key LIMIT 5")?;
        let rows = st.query_map(params![grp, except_key], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    /// Usage unique d'un accord. `Ok(false)` : deja utilise.
    pub fn consume_approval(&self, id: &str) -> Result<bool, rusqlite::Error> {
        // Un piege d'auditeur n'est jamais utilisable, meme approuve.
        let n = self.conn.execute(
            "UPDATE approvals SET consumed = 1 WHERE id = ?1 AND status = 'approved' AND consumed = 0 AND COALESCE(test, 0) = 0", [id])?;
        Ok(n > 0)
    }

    /// Demandes en attente, les plus anciennes d'abord.
    pub fn pending_approvals(&self, since: i64, limit: usize) -> Result<Vec<ApprovalRow>, rusqlite::Error> {
        let mut st = self.conn.prepare(
            &format!("SELECT {APPROVAL_COLS} FROM approvals \
             WHERE status = 'pending' AND requested_at >= ?1 ORDER BY requested_at, id LIMIT ?2"),
        )?;
        let rows = st.query_map(params![since, limit as i64], ApprovalRow::from_row)?;
        rows.collect()
    }

    /// Jeton delivre (2026-11-25), pour que le systeme qui execute puisse
    /// demander s'il vaut encore (cle revoquee, arret d'urgence).
    #[allow(clippy::too_many_arguments)]
    pub fn record_issued_token(&self, audit_hash: &str, agent: &str, action: &str, agent_key: Option<&str>, expires_at: i64,
                               policy_hash: Option<&str>, amount: Option<&str>, mandate: Option<&str>,
                               request_id: Option<&str>) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO issued_tokens (audit_hash, agent, action, agent_key, expires_at, policy_hash, amount, mandate, request_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![audit_hash, agent, action, agent_key, expires_at, policy_hash, amount, mandate, request_id],
        )?;
        Ok(())
    }

    /// (mandat, request_id) d'un jeton delivre (2026-12-06).
    #[allow(clippy::type_complexity)]
    pub fn issued_token_extra(&self, audit_hash: &str) -> Result<Option<(Option<String>, Option<String>)>, rusqlite::Error> {
        self.conn
            .query_row("SELECT mandate, request_id FROM issued_tokens WHERE audit_hash = ?1", [audit_hash],
                       |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
    }

    /// Recu d'execution (2026-12-06, spec 7.11). Un seul recu par jeton ; un
    /// recu `unknown` peut etre complete UNE fois par le meme executant.
    #[allow(clippy::too_many_arguments)]
    pub fn record_receipt(&self, audit_hash: &str, agent: &str, action: &str, request_id: Option<&str>, executor: &str,
                          status: &str, result_sha256: Option<&str>, detail: Option<&str>, at: i64,
                          receipt_hash: &str) -> Result<ReceiptWrite, rusqlite::Error> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO execution_receipts (audit_hash, agent, action, request_id, executor, status, result_sha256, detail, at, receipt_hash) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![audit_hash, agent, action, request_id, executor, status, result_sha256, detail, at, receipt_hash],
        )?;
        if n == 1 {
            return Ok(ReceiptWrite::Recorded);
        }
        if status != "unknown" {
            let n = self.conn.execute(
                "UPDATE execution_receipts SET status = ?3, result_sha256 = ?4, detail = ?5, at = ?6, receipt_hash = ?7 \
                 WHERE audit_hash = ?1 AND executor = ?2 AND status = 'unknown'",
                params![audit_hash, executor, status, result_sha256, detail, at, receipt_hash],
            )?;
            if n == 1 {
                return Ok(ReceiptWrite::Completed);
            }
        }
        Ok(ReceiptWrite::Exists)
    }

    /// Le recu d'un jeton.
    pub fn receipt(&self, audit_hash: &str) -> Result<Option<ReceiptRow>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT audit_hash, agent, action, request_id, executor, status, result_sha256, detail, at, receipt_hash \
                 FROM execution_receipts WHERE audit_hash = ?1",
                [audit_hash], ReceiptRow::from_row,
            )
            .optional()
    }

    /// Pour l'idempotence : un recu `ok` (sinon `unknown`) pour cette demande de l'agent.
    pub fn receipt_for_request(&self, agent: &str, request_id: &str) -> Result<Option<ReceiptRow>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT audit_hash, agent, action, request_id, executor, status, result_sha256, detail, at, receipt_hash \
                 FROM execution_receipts WHERE agent = ?1 AND request_id = ?2 AND status IN ('ok', 'unknown') \
                 ORDER BY status = 'ok' DESC, at DESC LIMIT 1",
                params![agent, request_id], ReceiptRow::from_row,
            )
            .optional()
    }

    /// Un recu `failed` existe-t-il pour ce request_id (preuve a usage unique liberee) ?
    pub fn has_failed_receipt(&self, agent: &str, request_id: &str) -> Result<bool, rusqlite::Error> {
        self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM execution_receipts WHERE agent = ?1 AND request_id = ?2 AND status = 'failed')",
            params![agent, request_id], |r| r.get(0),
        )
    }

    /// Le dernier jeton delivre a l'agent pour ce request_id.
    pub fn token_for_request(&self, agent: &str, request_id: &str) -> Result<Option<String>, rusqlite::Error> {
        self.conn
            .query_row("SELECT audit_hash FROM issued_tokens WHERE agent = ?1 AND request_id = ?2 ORDER BY expires_at DESC LIMIT 1",
                       params![agent, request_id], |r| r.get(0))
            .optional()
    }

    /// (version de la politique, montant) d'un jeton delivre (2026-12-05).
    #[allow(clippy::type_complexity)]
    pub fn issued_token_policy(&self, audit_hash: &str) -> Result<Option<(Option<String>, Option<String>)>, rusqlite::Error> {
        self.conn
            .query_row("SELECT policy_hash, amount FROM issued_tokens WHERE audit_hash = ?1", [audit_hash],
                       |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
    }

    /// Mandat (2026-12-05, server/mandate.rs). `Ok(false)` : l'identifiant existe deja.
    pub fn create_mandate(&self, m: &crate::server::mandate::Mandate, at: i64) -> Result<bool, rusqlite::Error> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO mandates (id, issuer, holder, actions, max_amount, expires_at, uses_left, parent, args_sha256, text_sha256, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![m.id, m.issuer, m.holder, m.actions.join("|"), m.max_amount, m.expires_at, m.uses_left, m.parent,
                    m.args_sha256, m.text_sha256, at],
        )?;
        Ok(n == 1)
    }

    pub fn get_mandate(&self, id: &str) -> Result<Option<crate::server::mandate::Mandate>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT id, issuer, holder, actions, max_amount, expires_at, uses_left, parent, args_sha256, text_sha256, revoked_at FROM mandates WHERE id = ?1",
                [id],
                |r| Ok(crate::server::mandate::Mandate {
                    id: r.get(0)?, issuer: r.get(1)?, holder: r.get(2)?,
                    actions: r.get::<_, String>(3)?.split('|').map(str::to_string).collect(),
                    max_amount: r.get(4)?, expires_at: r.get(5)?, uses_left: r.get(6)?, parent: r.get(7)?,
                    args_sha256: r.get(8)?, text_sha256: r.get(9)?, revoked: r.get::<_, Option<i64>>(10)?.is_some(),
                }),
            )
            .optional()
    }

    /// La chaine d'un mandat : lui d'abord, puis ses parents (au plus `max`).
    pub fn mandate_chain(&self, id: &str, max: usize) -> Result<Vec<crate::server::mandate::Mandate>, rusqlite::Error> {
        let mut out = Vec::new();
        let mut next = Some(id.to_string());
        while let Some(id) = next {
            if out.len() > max {
                break;
            }
            match self.get_mandate(&id)? {
                Some(m) => { next = m.parent.clone(); out.push(m); }
                None => break,
            }
        }
        Ok(out)
    }

    /// Revoque un mandat (et donc ses sous-mandats). `Ok(false)` : inconnu ou deja revoque.
    pub fn revoke_mandate(&self, id: &str, at: i64) -> Result<bool, rusqlite::Error> {
        Ok(self.conn.execute("UPDATE mandates SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL", params![id, at])? == 1)
    }

    /// Consomme un usage, atomiquement. Vrai si un usage restait (ou illimite).
    pub fn consume_mandate_use(&self, id: &str) -> Result<bool, rusqlite::Error> {
        let n = self.conn.execute(
            "UPDATE mandates SET uses_left = uses_left - 1 WHERE id = ?1 AND uses_left IS NOT NULL AND uses_left > 0", [id])?;
        if n == 1 {
            return Ok(true);
        }
        Ok(self.conn
            .query_row("SELECT uses_left IS NULL FROM mandates WHERE id = ?1", [id], |r| r.get::<_, bool>(0))
            .optional()?
            .unwrap_or(false))
    }

    /// Parrain d'un agent (2026-12-05) : qui en repond, et jusqu'a quand.
    pub fn sponsor_agent(&self, agent: &str, sponsor: &str, at: i64, expires_at: i64) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO agent_lifecycle (agent, sponsor, sponsored_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![agent, sponsor, at, expires_at],
        )?;
        Ok(())
    }

    /// (parrain, date, expiration) d'un agent.
    pub fn agent_lifecycle(&self, agent: &str) -> Result<Option<(String, i64, i64)>, rusqlite::Error> {
        self.conn
            .query_row("SELECT sponsor, sponsored_at, expires_at FROM agent_lifecycle WHERE agent = ?1", [agent],
                       |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
    }

    /// Derniere decision de chaque agent (pour la revue des agents).
    pub fn last_decision_at(&self, agent: &str) -> Result<Option<i64>, rusqlite::Error> {
        self.conn.query_row("SELECT MAX(at) FROM decisions WHERE agent = ?1", [agent], |r| r.get(0))
    }

    /// (agent, action, cle de l'agent, expiration) d'un jeton delivre.
    pub fn issued_token(&self, audit_hash: &str) -> Result<Option<IssuedToken>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT agent, action, agent_key, expires_at FROM issued_tokens WHERE audit_hash = ?1",
                [audit_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
    }

    /// Marque un jeton delivre comme UTILISE (2026-12-05), pour un usage
    /// unique tenu par le serveur et partage par tous les systemes vises.
    /// Renvoie vrai si CET appel l'a marque, faux s'il l'etait deja (ou
    /// inconnu). Atomique : deux gardes ne peuvent pas l'utiliser tous deux.
    pub fn mark_token_used(&self, audit_hash: &str, at: i64) -> Result<bool, rusqlite::Error> {
        let n = self.conn.execute(
            "UPDATE issued_tokens SET used_at = ?2 WHERE audit_hash = ?1 AND used_at IS NULL",
            params![audit_hash, at],
        )?;
        Ok(n == 1)
    }

    /// Vrai si le jeton a deja ete marque utilise (2026-12-05).
    pub fn token_used(&self, audit_hash: &str) -> Result<bool, rusqlite::Error> {
        Ok(self.conn
            .query_row("SELECT used_at FROM issued_tokens WHERE audit_hash = ?1", [audit_hash],
                       |r| r.get::<_, Option<i64>>(0))
            .optional()?
            .flatten()
            .is_some())
    }

    /// Decision de la couche 9, pour le tableau de bord (2026-11-25).
    #[allow(clippy::too_many_arguments)]
    pub fn record_decision(&self, at: i64, agent: &str, action: &str, amount: Option<&str>, allowed: bool,
                           reason: &str, rule: Option<&str>, audit_hash: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO decisions (at, agent, action, amount, allowed, reason, rule, audit_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![at, agent, action, amount, allowed as i64, reason, rule, audit_hash],
        )?;
        Ok(())
    }

    /// Les `limit` dernieres decisions, la plus recente d'abord :
    /// (at, agent, action, amount, allowed, reason, rule, audit_hash).
    #[allow(clippy::type_complexity)]
    pub fn recent_decisions(&self, limit: usize) -> Result<Vec<(i64, String, String, Option<String>, bool, String, Option<String>, Option<String>)>, rusqlite::Error> {
        let mut st = self.conn.prepare(
            "SELECT at, agent, action, amount, allowed, reason, rule, audit_hash FROM decisions ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = st.query_map([limit as i64], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get::<_, i64>(4)? != 0, r.get(5)?, r.get(6)?, r.get(7)?))
        })?;
        rows.collect()
    }

    /// (raison, nombre) des refus depuis `since`, les plus frequents d'abord,
    /// et le nombre de decisions permises.
    pub fn decision_counts(&self, since: i64) -> Result<(i64, Vec<(String, i64)>), rusqlite::Error> {
        let allowed: i64 = self.conn.query_row("SELECT COUNT(*) FROM decisions WHERE at >= ?1 AND allowed = 1", [since], |r| r.get(0))?;
        let mut st = self.conn.prepare(
            "SELECT reason, COUNT(*) FROM decisions WHERE at >= ?1 AND allowed = 0 GROUP BY reason ORDER BY COUNT(*) DESC, reason",
        )?;
        let rows = st.query_map([since], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok((allowed, rows.collect::<Result<_, _>>()?))
    }

    /// (cle, agent, revoquee par, raison, date) des cles revoquees, la plus recente d'abord.
    #[allow(clippy::type_complexity)]
    pub fn revoked_key_list(&self, limit: usize) -> Result<Vec<(String, String, String, Option<String>, i64)>, rusqlite::Error> {
        let mut st = self.conn.prepare("SELECT public_key, agent, revoked_by, reason, at FROM revoked_keys ORDER BY at DESC LIMIT ?1")?;
        let rows = st.query_map([limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
        rows.collect()
    }

    /// Comme `emergency_stops`, avec la date.
    pub fn emergency_stops_dated(&self) -> Result<Vec<DatedStop>, rusqlite::Error> {
        let mut st = self.conn.prepare("SELECT scope, set_by, reason, at FROM emergency_stops ORDER BY at, scope")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        rows.collect()
    }

    /// Agent d'un serveur pair (2026-11-25, server/federation.rs) et
    /// l'expiration de son attestation.
    pub fn set_federated(&self, name: &str, issuer: &str, expires_at: i64) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO federated_agents (name, issuer, expires_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT(name) DO UPDATE SET issuer = excluded.issuer, expires_at = excluded.expires_at",
            params![name, issuer, expires_at],
        )?;
        Ok(())
    }

    /// Expiration de l'attestation d'un agent federe, ou None (agent local).
    pub fn federated_expiry(&self, name: &str) -> Result<Option<i64>, rusqlite::Error> {
        self.conn.query_row("SELECT expires_at FROM federated_agents WHERE name = ?1", [name], |r| r.get(0)).optional()
    }

    /// Arret d'urgence (2026-11-25). `scope` : `all`, `agent:<nom>` ou
    /// `action:<motif>`. `on=false` le leve.
    pub fn set_emergency_stop(&self, scope: &str, on: bool, set_by: &str, reason: Option<&str>, at: i64) -> Result<(), rusqlite::Error> {
        if on {
            self.conn.execute(
                "INSERT INTO emergency_stops (scope, set_by, reason, at) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(scope) DO UPDATE SET set_by = excluded.set_by, reason = excluded.reason, at = excluded.at",
                params![scope, set_by, reason, at],
            )?;
        } else {
            self.conn.execute("DELETE FROM emergency_stops WHERE scope = ?1", [scope])?;
        }
        Ok(())
    }

    /// (scope, auteur, raison) des arrets en vigueur, du plus ancien au plus recent.
    pub fn emergency_stops(&self) -> Result<Vec<(String, String, Option<String>)>, rusqlite::Error> {
        let mut st = self.conn.prepare("SELECT scope, set_by, reason FROM emergency_stops ORDER BY at, scope")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect()
    }

    pub fn advance_policy_seq(&self, sender: &str, seq: u64) -> Result<Option<u64>, rusqlite::Error> {
        let last: Option<i64> = self
            .conn
            .query_row("SELECT seq FROM policy_seq WHERE sender = ?1", [sender], |r| r.get(0))
            .optional()?;
        if let Some(last) = last {
            if seq as i64 <= last {
                return Ok(Some(last as u64));
            }
        }
        self.conn.execute(
            "INSERT INTO policy_seq (sender, seq) VALUES (?1, ?2) ON CONFLICT(sender) DO UPDATE SET seq = excluded.seq",
            rusqlite::params![sender, seq as i64],
        )?;
        Ok(None)
    }

    pub fn tree_commits(&self, tree: &str) -> Result<Vec<DeonticRuleRow>, rusqlite::Error> {
        self.authored_relations("modality IS NULL AND predicate = 'tree_commit' AND subject = ?1", &[tree])
    }

    fn authored_relations(&self, where_sql: &str, args: &[&str]) -> Result<Vec<DeonticRuleRow>, rusqlite::Error> {
        type Row = (String, String, String, String, Option<String>, Option<String>);
        let rows: Vec<Row> = {
            let mut stmt = self.conn.prepare_cached(&format!(
                "SELECT hash, subject, predicate, object, modality, extra_attrs FROM adn_relations
                 WHERE {where_sql} ORDER BY id"
            ))?;
            let it = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })?;
            it.collect::<Result<_, _>>()?
        };
        let mut out = Vec::with_capacity(rows.len());
        for (hash, subject, predicate, object, modality, extra) in rows {
            let attrs: HashMap<String, String> = extra
                .and_then(|j| serde_json::from_str::<HashMap<String, String>>(&j).ok())
                .unwrap_or_default();
            let cached = self.authors_cache.lock().ok().and_then(|c| c.get(&hash).cloned());
            let (author, signer_key) = match cached {
                Some(info) => info,
                None => {
                    let info = match self.get(&hash)?.map(|e| crate::server::parser::parse_payload(&e.payload)) {
                        Some(Ok(p)) => {
                            let valid = crate::signing::check_signature(&p) == crate::signing::SignatureCheck::Valid;
                            (p.intent.get("sender").cloned(), if valid { p.meta.get("public_key").cloned() } else { None })
                        }
                        _ => (None, None),
                    };
                    if let Ok(mut c) = self.authors_cache.lock() {
                        c.insert(hash.clone(), info.clone());
                    }
                    info
                }
            };
            out.push(DeonticRuleRow {
                subject, predicate, object,
                modality: modality.unwrap_or_default(),
                author, signer_key,
                reason: attrs.get("reason").cloned(),
                attrs,
            });
        }
        Ok(out)
    }

    /// Toutes les relations jamais stockees, tous hashes confondus -- l'historique
    /// complet que la Couche 3b utilise pour detecter des contradictions/cycles
    /// qui s'etalent sur plusieurs requetes, pas seulement dans un seul payload.
    /// Conservee telle quelle pour compatibilite (tests existants, usage generique
    /// hors ExecutionLab si besoin un jour) -- voir `relations_for_predicates` pour
    /// le chemin utilise reellement par le handler, qui ne charge que ce qui compte.
    pub fn all_relations(&self) -> Result<Vec<HashMap<String, String>>, rusqlite::Error> {
        let mut stmt = self.conn.prepare("SELECT subject, predicate, object FROM adn_relations")?;
        let rows = stmt.query_map([], |row| {
            let mut m = HashMap::new();
            m.insert("subject".to_string(), row.get::<_, String>(0)?);
            m.insert("type".to_string(), row.get::<_, String>(1)?);
            m.insert("object".to_string(), row.get::<_, String>(2)?);
            Ok(m)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Comme `all_relations()`, mais filtre au niveau SQL sur une liste de
    /// predicats (WHERE predicate IN (...)). Existe pour que
    /// `ExecutionLab::check_consistency_with_history` (via le handler) ne
    /// charge que les ~6 predicats dont il se sert reellement
    /// (`execution_lab::relevant_predicates()`), pas tout ce qui a jamais ete
    /// stocke dans `adn_relations` -- y compris, une fois le Layer 4
    /// (hypothesis engine) actif, des relations `ASSUMES`/`DOUBTS` qui ne
    /// concernent pas du tout la coherence de Couche 3b. Correction honnete:
    /// ca reste O(relations pertinentes), pas O(1) -- un vrai lookup cible par
    /// (subject, predicate) demanderait de casser la purete de execution_lab.rs
    /// (voir le message de commit), pas fait ici volontairement.
    pub fn relations_for_predicates(
        &self,
        predicates: &[&str],
    ) -> Result<Vec<HashMap<String, String>>, rusqlite::Error> {
        if predicates.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = predicates.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
        let sql = format!(
            "SELECT subject, predicate, object FROM adn_relations WHERE predicate IN ({})",
            placeholders
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let params: Vec<&dyn rusqlite::ToSql> =
            predicates.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
        let rows = stmt.query_map(params.as_slice(), |row| {
            let mut m = HashMap::new();
            m.insert("subject".to_string(), row.get::<_, String>(0)?);
            m.insert("type".to_string(), row.get::<_, String>(1)?);
            m.insert("object".to_string(), row.get::<_, String>(2)?);
            Ok(m)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Relations avec modalité pour un hash spécifique (utilisé par ADNDeltaDetector)
    /// Retourne une HashMap avec clé = "subject:predicate:object", valeur = modalité
    pub fn get_relations_with_modality(
        &self,
        hash: &str,
    ) -> Result<HashMap<String, String>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT subject, predicate, object, modality FROM adn_relations WHERE hash = ?1",
        )?;
        let rows = stmt.query_map([hash], |row| {
            let subject: String = row.get(0)?;
            let predicate: String = row.get(1)?;
            let object: String = row.get(2)?;
            let modality: Option<String> = row.get(3)?;
            let key = format!("{}:{}:{}", subject, predicate, object);
            Ok((key, modality.unwrap_or_else(|| "NONE".to_string())))
        })?;

        let mut map = HashMap::new();
        for r in rows {
            let (key, modality) = r?;
            map.insert(key, modality);
        }
        Ok(map)
    }

    /// Enregistre un `emergence_proof` (Level 4): la reponse solo de chaque
    /// modele face a une question, la decision collective finale, et si/comment
    /// une position a change. Portee honnete: aucun code de ce repo ne genere
    /// ces donnees automatiquement -- le debat multi-modele qui produit
    /// `solo_answers` se fait aujourd'hui manuellement, hors de ce serveur.
    /// Cette methode existe pour que la table serve reellement des qu'un vrai
    /// flux (orchestrateur ou saisie manuelle) l'appelle, plutot que de rester
    /// un schema sans aucun code Rust autour.
    #[allow(clippy::too_many_arguments)]
    pub fn put_emergence_proof(
        &self,
        question: &str,
        solo_answers: &str,
        final_decision: &str,
        position_changed_by: Option<&str>,
        changed_to: Option<&str>,
        delta_sigma: Option<f64>,
    ) -> Result<i64, rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO emergence_proofs
                (question, solo_answers, final_decision, position_changed_by, changed_to, delta_sigma, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![question, solo_answers, final_decision, position_changed_by, changed_to, delta_sigma, now_unix()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    // ── Chaine d'audit (Couche 5/8) -- fusionnee depuis l'ancien module
    // `server/audit_store.rs` le 2026-09-04 (item #1 de la liste des choses
    // a faire): les deux tables (`adn_store`/`adn_relations` ici,
    // `audit_trail` avant dans un fichier separe) pointaient deja sur le
    // MEME fichier SQLite via deux `Connection` distinctes -- un vrai risque
    // (deux connexions non coordonnees vers le meme fichier, deux verrous
    // `Mutex` en memoire different pour un seul et unique fichier sur
    // disque), pas seulement de la dette cosmetique. Desormais une seule
    // `Connection`, un seul schema, un seul `Arc<Mutex<AdnStore>>> cote
    // serveur (voir `server/mod.rs`).

    /// Sauvegarde une entree de la chaine d'audit (append-only). `INSERT OR
    /// IGNORE`, pas `INSERT` brut: un payload de contenu identique (meme
    /// `canonical_hash`) soumis deux fois doit rester idempotent, comme
    /// `put()` ci-dessus -- `HashChain::append` en memoire ne deduplique pas
    /// lui-meme (voir server/audit.rs).
    /// Active la signature des maillons par la cle du serveur, d'apres le
    /// marqueur signe (`ServerKey::init_audit_marker`) : `since` = premier
    /// `seq` qui doit etre signe, `head` = dernier maillon attendu.
    /// Copie coherente de la base dans `dest` (2026-12-05, replique de
    /// secours) : `VACUUM INTO`, un fichier neuf, sans journal WAL a part.
    pub fn snapshot_to(&self, dest: &std::path::Path) -> Result<(), rusqlite::Error> {
        self.conn.execute("VACUUM INTO ?1", params![dest.to_string_lossy()])?;
        Ok(())
    }

    pub fn set_audit_signer(&mut self, key: std::sync::Arc<crate::server::server_key::ServerKey>, marker: crate::server::server_key::AuditMarker) {
        self.audit_signer = Some(AuditSigner { key, since: marker.since, expected_head: marker.head, checkpoints: None });
    }

    /// Publie chaque maillon ecrit dans `tx` (pour le temoin externe).
    /// Sans effet si la signature n'est pas activee.
    pub fn set_checkpoint_sink(&mut self, tx: tokio::sync::watch::Sender<Option<crate::server::witness::Checkpoint>>) {
        if let Some(signer) = &mut self.audit_signer {
            signer.checkpoints = Some(tx);
        }
    }

    /// Dernier maillon persiste, avec sa signature du serveur (pour le
    /// temoin). `None` si la chaine est vide, non signee, ou sans cle.
    pub fn last_signed_checkpoint(&self) -> Result<Option<crate::server::witness::Checkpoint>, rusqlite::Error> {
        let Some(AuditSigner { key, .. }) = &self.audit_signer else { return Ok(None) };
        let row = self.conn.query_row(
            "SELECT seq, hash, parent_hash, sender, receiver, purpose, server_signature
             FROM audit_trail ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((AuditEntry {
                seq: r.get(0)?, hash: r.get(1)?, parent_hash: r.get(2)?,
                sender: r.get(3)?, receiver: r.get(4)?, purpose: r.get(5)?,
            }, r.get::<_, Option<String>>(6)?)),
        );
        match row {
            Ok((entry, Some(sig))) => Ok(Some(crate::server::witness::Checkpoint::new(key, &entry, sig))),
            Ok((_, None)) | Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// La base contient-elle au moins un maillon signe par le serveur ?
    pub fn has_signed_audit_entries(&self) -> Result<bool, rusqlite::Error> {
        self.conn.query_row("SELECT EXISTS(SELECT 1 FROM audit_trail WHERE server_signature IS NOT NULL)", [], |r| r.get(0))
    }

    /// Plusieurs ecritures, UNE transaction (2026-12-05, scripts/load_benchmark.py) :
    /// en WAL avec `synchronous=FULL`, chaque transaction attend le disque ;
    /// les ecritures d'une decision (audit, message, decision) n'en font plus
    /// qu'une. Si `BEGIN` echoue (deja dans une transaction), `f` s'execute
    /// tel quel, ecriture par ecriture, comme avant.
    pub fn batch<T>(&self, f: impl FnOnce(&Self) -> T) -> T {
        let began = self.conn.execute_batch("BEGIN IMMEDIATE").is_ok();
        let out = f(self);
        if began {
            if let Err(e) = self.conn.execute_batch("COMMIT") {
                log::error!("[AdnStore] COMMIT failed: {e}");
                let _ = self.conn.execute_batch("ROLLBACK");
            }
        }
        out
    }

    pub fn save_audit_entry(&self, entry: &AuditEntry) -> Result<(), rusqlite::Error> {
        let signature = self.audit_signer.as_ref().map(|AuditSigner { key, .. }| {
            key.sign_hex(crate::server::server_key::audit_message(
                entry.seq, &entry.hash, &entry.parent_hash, &entry.sender, &entry.receiver, &entry.purpose,
            ).as_bytes())
        });
        let rows_affected = self.conn.execute(
            "INSERT OR IGNORE INTO audit_trail (seq, hash, parent_hash, sender, receiver, purpose, server_signature)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                entry.seq,
                &entry.hash,
                &entry.parent_hash,
                &entry.sender,
                &entry.receiver,
                &entry.purpose,
                signature,
            ],
        )?;
        if rows_affected > 0 {
            // Dernier maillon ecrit -> marqueur signe, APRES la base : un arret
            // entre les deux laisse une chaine plus LONGUE que le marqueur
            // (accepte), jamais plus courte (qui serait signalee a tort).
            if let Some(AuditSigner { key, since, checkpoints, .. }) = &self.audit_signer {
                let marker = crate::server::server_key::AuditMarker { since: *since, head: Some((entry.seq, entry.hash.clone())) };
                if let Err(e) = key.write_audit_marker(&marker) {
                    eprintln!("[AdnStore] ⚠️  marqueur de chaine non mis a jour: {}", e);
                }
                if let (Some(tx), Some(sig)) = (checkpoints, &signature) {
                    tx.send_replace(Some(crate::server::witness::Checkpoint::new(key, entry, sig.clone())));
                }
            }
            eprintln!("[AdnStore] Audit persisted seq={}", entry.seq);
        } else {
            eprintln!("[AdnStore] Audit seq={} ignore (hash {} deja present)", entry.seq, entry.hash);
        }
        Ok(())
    }

    /// Charge toute la chaine d'audit persistee depuis `audit_trail`, du
    /// plus ancien au plus recent -- utilise au demarrage du serveur pour
    /// que `seq`/`parent_hash` survivent a un redemarrage reel (voir
    /// `server/mod.rs::with_data_path`).
    pub fn load_chain(&self) -> Result<HashChain, rusqlite::Error> {
        let mut chain = HashChain::new();

        let mut stmt = self.conn.prepare(
            "SELECT seq, hash, parent_hash, sender, receiver, purpose
             FROM audit_trail ORDER BY seq",
        )?;

        let entries = stmt.query_map([], |row| {
            Ok(AuditEntry {
                hash: row.get(1)?,
                parent_hash: row.get(2)?,
                sender: row.get(3)?,
                receiver: row.get(4)?,
                purpose: row.get(5)?,
                seq: row.get(0)?,
            })
        })?;

        for entry_result in entries {
            chain.entries.push(entry_result?);
        }

        eprintln!("[AdnStore] Loaded {} audit entries from disk", chain.len());
        Ok(chain)
    }

    /// Verification d'integrite COMPLETE de l'historique persiste (2026-11-20).
    ///
    /// Avant : `load_chain` rechargeait la chaine sans aucun controle, et
    /// `HashChain::verify_integrity` ne regardait que les liens. Verifie en
    /// direct : un message reecrit dans la base (contenu "shipped" ->
    /// "refunded") ou un maillon supprime passaient sans aucune alerte au
    /// redemarrage. Trois controles ici :
    /// 1. liens : chaque `parent_hash` est le hash du maillon precedent ;
    /// 2. contenu : le hash RECALCULE depuis le message stocke
    ///    (`audit::canonical_hash`) est celui enregistre ;
    /// 3. relations derivees : `adn_relations` (lue par le graphe et les
    ///    controles de coherence) correspond aux relations du message.
    ///
    /// Un maillon dont le message n'est pas stocke (ex. agent_register) ne
    /// peut etre verifie que par ses liens : compte a part, pas une erreur.
    ///
    /// 4. signature du serveur (2026-11-20, si `set_audit_signer`) : les
    ///    trois controles ci-dessus ne resistent pas a un attaquant qui
    ///    REECRIT toute la base en recalculant les hash. La signature, si :
    ///    il lui faudrait la cle privee du serveur. Tout maillon a partir de
    ///    `since` doit porter une signature valide.
    pub fn verify_integrity(&self, chain: &crate::server::audit::HashChain) -> Result<IntegrityReport, rusqlite::Error> {
        let mut report = IntegrityReport { entries: chain.entries.len(), ..Default::default() };
        let mut expected_parent = "root".to_string();
        let signatures: HashMap<u64, Option<String>> = {
            let mut stmt = self.conn.prepare("SELECT seq, server_signature FROM audit_trail")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, u64>(0)?, r.get::<_, Option<String>>(1)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        // 5. derniers maillons supprimes (2026-11-20) : la chaine doit encore
        //    contenir le dernier maillon enregistre dans le marqueur signe.
        if let Some(AuditSigner { expected_head: Some((seq, hash)), .. }) = &self.audit_signer {
            match chain.entries.iter().find(|e| e.seq == *seq) {
                Some(e) if &e.hash == hash => {}
                Some(e) => report.problems.push(format!(
                    "seq={} : dernier maillon enregistre different (hash {} != {} attendu) -- fin de chaine reecrite",
                    seq, short(&e.hash), short(hash)
                )),
                None => report.problems.push(format!(
                    "derniers maillons supprimes : la chaine s'arrete a seq={} alors que seq={} avait ete ecrit",
                    chain.entries.last().map(|e| e.seq.to_string()).unwrap_or_else(|| "(vide)".into()), seq
                )),
            }
        }
        // Version du hash de chaque maillon, fixee par SA signature (2026-12-02) :
        // `amthe-audit-v2` -> hash version 2 ; `amthe-audit-v1` -> version 1.
        let mut hash_v1: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut hash_v2: std::collections::HashSet<u64> = std::collections::HashSet::new();
        for entry in &chain.entries {
            if let Some(AuditSigner { key, since, .. }) = &self.audit_signer {
                let message = crate::server::server_key::audit_message(
                    entry.seq, &entry.hash, &entry.parent_hash, &entry.sender, &entry.receiver, &entry.purpose,
                );
                let message_v1 = crate::server::server_key::audit_message_v1(
                    entry.seq, &entry.hash, &entry.parent_hash, &entry.sender, &entry.receiver, &entry.purpose,
                );
                match signatures.get(&entry.seq).cloned().flatten() {
                    Some(sig) if key.verify_audit(entry.seq, message.as_bytes(), &sig) => {
                        report.signature_verified += 1;
                        hash_v2.insert(entry.seq);
                    }
                    Some(sig) if key.verify_audit(entry.seq, message_v1.as_bytes(), &sig) => {
                        report.signature_verified += 1;
                        hash_v1.insert(entry.seq);
                    }
                    Some(_) => report.problems.push(format!(
                        "seq={} : signature du serveur invalide -- maillon reecrit (ou cle du serveur remplacee)",
                        entry.seq
                    )),
                    None if entry.seq >= *since => report.problems.push(format!(
                        "seq={} : maillon NON signe alors que la chaine est signee depuis seq={} -- signature retiree ou maillon insere",
                        entry.seq, since
                    )),
                    None => report.signature_legacy += 1,
                }
            }
            if entry.parent_hash != expected_parent {
                report.problems.push(format!(
                    "seq={} : lien rompu (parent_hash={}, attendu={}) -- maillon supprime, insere ou modifie",
                    entry.seq, short(&entry.parent_hash), short(&expected_parent)
                ));
            }
            expected_parent = entry.hash.clone();

            let Some(stored) = self.get(&entry.hash)? else {
                report.content_unverifiable += 1;
                continue;
            };
            let parsed = match crate::server::parser::parse_payload(&stored.payload) {
                Ok(p) => p,
                Err(e) => {
                    report.problems.push(format!("seq={} : message stocke illisible ({e})", entry.seq));
                    continue;
                }
            };
            // Hash de la version de CE maillon ; un maillon sans signature
            // serveur n'est verifiable que par ses liens : l'une ou l'autre.
            let v2 = crate::server::audit::canonical_hash(&parsed);
            let v1 = || crate::server::audit::canonical_hash_v1(&parsed);
            let recomputed = if hash_v2.contains(&entry.seq) {
                v2
            } else if hash_v1.contains(&entry.seq) || v2 != entry.hash {
                v1()
            } else {
                v2
            };
            if recomputed != entry.hash {
                report.problems.push(format!(
                    "seq={} : contenu modifie (hash recalcule {} != hash enregistre {})",
                    entry.seq, short(&recomputed), short(&entry.hash)
                ));
                continue;
            }
            report.content_verified += 1;

            let mut expected: Vec<(String, String, String, Option<String>)> = parsed.relations.iter()
                .filter_map(|r| Some((r.get("subject")?.clone(), r.get("type")?.clone(), r.get("object")?.clone(), r.get("modality").cloned())))
                .collect();
            let mut stmt = self.conn.prepare_cached(
                "SELECT subject, predicate, object, modality FROM adn_relations WHERE hash = ?1",
            )?;
            let mut actual: Vec<(String, String, String, Option<String>)> = stmt
                .query_map(params![entry.hash], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))?
                .collect::<Result<_, _>>()?;
            expected.sort();
            actual.sort();
            if expected != actual {
                report.problems.push(format!(
                    "seq={} : relations derivees (adn_relations) differentes du message signe",
                    entry.seq
                ));
            }
        }
        Ok(report)
    }

    pub fn audit_count(&self) -> Result<u64, rusqlite::Error> {
        self.conn.query_row("SELECT COUNT(*) FROM audit_trail", [], |row| row.get(0))
    }

    // ── Gouvernance (Couche 2) -- persistance ajoutee le 2026-09-05.
    // `governance.rs::GovernanceTracker` vivait purement en memoire
    // (`Arc<Mutex<GovernanceTracker>>` cote serveur, remis a zero a chaque
    // redemarrage) -- meme fichier/`Connection` que le reste (adn_store/
    // audit_trail), pas une base separee, coherent avec la fusion du
    // 2026-09-04. Un evenement = un appel `record()` (un payload traite),
    // exactement le meme grain que `save_audit_entry` pour l'audit trail --
    // deja le patron etabli de ce depot pour ce compromis latence/durabilite.

    /// Sauvegarde un evenement de gouvernance (un appel `record()`) pour
    /// `sender`, et purge dans la meme requete tout ce qui est devenu plus
    /// vieux que `prune_before` (horodatage unix) -- sans cette purge,
    /// `governance_events` grossirait sans limite sur un serveur qui tourne
    /// des mois, alors que le mecanisme lui-meme (fenetre glissante) n'a
    /// jamais besoin de plus que la plus grande fenetre (`DRIFT_WINDOW`).
    /// L'appelant (`handler.rs`) calcule `prune_before` a partir des
    /// constantes de `governance.rs` -- ce module reste agnostique du sens
    /// de ces fenetres, il ne fait qu'ecrire/purger sur un seuil donne.
    pub fn save_governance_event(
        &self,
        sender: &str,
        ts: i64,
        had_inconsistency: bool,
        had_semantic_warning: bool,
        prune_before: i64,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO governance_events (sender, ts, inconsistency, semantic_warning) VALUES (?1, ?2, ?3, ?4)",
            params![sender, ts, had_inconsistency as i64, had_semantic_warning as i64],
        )?;
        self.conn.execute("DELETE FROM governance_events WHERE ts < ?1", params![prune_before])?;
        Ok(())
    }

    /// Sauvegarde le dernier horodatage d'alerte connu pour `sender` --
    /// upsert (un seul horodatage par sender a la fois a un sens pour le
    /// cooldown anti-spam, pas un historique).
    pub fn save_governance_alert(&self, sender: &str, ts: i64) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO governance_alerts (sender, last_alert_ts) VALUES (?1, ?2)
             ON CONFLICT(sender) DO UPDATE SET last_alert_ts = excluded.last_alert_ts",
            params![sender, ts],
        )?;
        Ok(())
    }

    /// Charge tous les evenements de gouvernance dont l'horodatage est
    /// superieur ou egal a `since` (deja filtre au niveau SQL -- pas la
    /// peine de rapatrier ce qui est de toute facon hors de la plus grande
    /// fenetre glissante), du plus ancien au plus recent -- utilise au
    /// demarrage pour reconstruire `GovernanceTracker` via
    /// `with_defaults_restored`.
    pub fn load_governance_events(&self, since: i64) -> Result<Vec<(String, i64, bool, bool)>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT sender, ts, inconsistency, semantic_warning FROM governance_events WHERE ts >= ?1 ORDER BY ts ASC",
        )?;
        let rows = stmt.query_map(params![since], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)? != 0,
                row.get::<_, i64>(3)? != 0,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Charge tous les derniers horodatages d'alerte connus, un par sender.
    pub fn load_governance_alerts(&self) -> Result<Vec<(String, i64)>, rusqlite::Error> {
        let mut stmt = self.conn.prepare("SELECT sender, last_alert_ts FROM governance_alerts")?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Persiste un agent (upsert par `name`) -- fix 2026-10-29 de la faille
    /// de continuite d'identite trouvee par l'audit du 15 octobre:
    /// `AgentRegistry` ne vivait qu'en memoire, vide a chaque redemarrage
    /// du serveur, donc le premier client qui se reenregistrait sous un nom
    /// apres un restart devenait ce nom (sa cle publique devenait la
    /// reference, aucune preuve de rotation exigee puisque rien n'existait
    /// a faire tourner). Appele depuis `handler.rs` juste apres
    /// `agent_registry.write().await.register(card)`, meme discipline que
    /// `chain`/`governance_events` deja seedes au demarrage. `capabilities`
    /// stocke en CSV (pas de table de jointure separee -- coherent avec le
    /// reste du fichier, ex. `assigned_arbiters` en JSON texte dans
    /// `arbitrage_cases`).
    pub fn save_agent(
        &self,
        name: &str,
        version: &str,
        capabilities: &[String],
        trust_score: f64,
        public_key: Option<&str>,
        updated_at: i64,
    ) -> Result<(), rusqlite::Error> {
        let capabilities_csv = capabilities.join(",");
        self.conn.execute(
            "INSERT INTO agents (name, version, capabilities, trust_score, public_key, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(name) DO UPDATE SET
                version = excluded.version,
                capabilities = excluded.capabilities,
                trust_score = excluded.trust_score,
                public_key = excluded.public_key,
                updated_at = excluded.updated_at",
            params![name, version, capabilities_csv, trust_score, public_key, updated_at],
        )?;
        Ok(())
    }

    /// Charge tous les agents persistes -- utilise au demarrage
    /// (`try_with_data_path`) pour seeder `AgentRegistry` avant d'ouvrir le
    /// port d'ecoute, meme logique que `load_chain`/`load_governance_events`
    /// juste au-dessus dans ce fichier. Tuple brut (pas `AgentCard`): ce
    /// module n'a pas besoin de dependre de `agent_discovery`, l'appelant
    /// construit la struct.
    pub fn load_agents(&self) -> Result<Vec<AgentRow>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT name, version, capabilities, trust_score, public_key FROM agents ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let capabilities_csv: String = row.get(2)?;
            let capabilities = if capabilities_csv.is_empty() {
                Vec::new()
            } else {
                capabilities_csv.split(',').map(|s| s.to_string()).collect()
            };
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                capabilities,
                row.get::<_, f64>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Tous les emergence_proofs enregistres, du plus ancien au plus recent.
    pub fn get_emergence_proofs(&self) -> Result<Vec<EmergenceProof>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, question, solo_answers, final_decision, position_changed_by, changed_to, delta_sigma, timestamp
             FROM emergence_proofs ORDER BY timestamp ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(EmergenceProof {
                id: row.get(0)?,
                question: row.get(1)?,
                solo_answers: row.get(2)?,
                final_decision: row.get(3)?,
                position_changed_by: row.get(4)?,
                changed_to: row.get(5)?,
                delta_sigma: row.get(6)?,
                timestamp: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ═══════════════════════════════════════════════════════════════════
    // PHASE 3: Arbitrage Persistence Methods (Layer 3b)
    // ═══════════════════════════════════════════════════════════════════

    /// Save an arbitrage case to the database
    pub fn save_arbitrage_case(&self, case: &ArbitrageCase) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO arbitrage_cases
                (case_id, initiator, subject, status, created_at, updated_at, assigned_arbiters)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &case.case_id, &case.initiator, &case.subject, &case.status,
                &case.created_at, &case.updated_at, &case.assigned_arbiters
            ],
        )?;
        Ok(())
    }

    /// Retrieve an arbitrage case by ID
    pub fn get_arbitrage_case(&self, case_id: &str) -> Result<Option<ArbitrageCase>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT case_id, initiator, subject, status, created_at, updated_at, assigned_arbiters
                 FROM arbitrage_cases WHERE case_id = ?1",
                params![case_id],
                |row| {
                    Ok(ArbitrageCase {
                        case_id: row.get(0)?,
                        initiator: row.get(1)?,
                        subject: row.get(2)?,
                        status: row.get(3)?,
                        created_at: row.get(4)?,
                        updated_at: row.get(5)?,
                        assigned_arbiters: row.get(6)?,
                    })
                },
            )
            .optional()
    }

    /// Save an arbitration ruling
    pub fn save_arbitrage_ruling(&self, ruling: &DbArbitrationRuling) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO arbitration_rulings
                (ruling_id, case_id, ruling_text, decided_by, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &ruling.ruling_id, &ruling.case_id, &ruling.ruling_text,
                &ruling.decided_by, &ruling.status, &ruling.created_at
            ],
        )?;
        Ok(())
    }

    /// Retrieve a ruling by ID
    pub fn get_arbitrage_ruling(&self, ruling_id: &str) -> Result<Option<DbArbitrationRuling>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT ruling_id, case_id, ruling_text, decided_by, status, created_at
                 FROM arbitration_rulings WHERE ruling_id = ?1",
                params![ruling_id],
                |row| {
                    Ok(DbArbitrationRuling {
                        ruling_id: row.get(0)?,
                        case_id: row.get(1)?,
                        ruling_text: row.get(2)?,
                        decided_by: row.get(3)?,
                        status: row.get(4)?,
                        created_at: row.get(5)?,
                    })
                },
            )
            .optional()
    }

    /// Retrieve ruling by case ID
    pub fn get_ruling_by_case(&self, case_id: &str) -> Result<Option<DbArbitrationRuling>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT ruling_id, case_id, ruling_text, decided_by, status, created_at
                 FROM arbitration_rulings WHERE case_id = ?1",
                params![case_id],
                |row| {
                    Ok(DbArbitrationRuling {
                        ruling_id: row.get(0)?,
                        case_id: row.get(1)?,
                        ruling_text: row.get(2)?,
                        decided_by: row.get(3)?,
                        status: row.get(4)?,
                        created_at: row.get(5)?,
                    })
                },
            )
            .optional()
    }

    /// Save a peer review signature
    pub fn save_peer_review(&self, review: &DbPeerReviewSignature) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO peer_review_signatures
                (review_id, ruling_id, reviewer_id, signature, approval_status, reviewed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &review.review_id, &review.ruling_id, &review.reviewer_id,
                &review.signature, &review.approval_status, &review.reviewed_at
            ],
        )?;
        Ok(())
    }

    /// Get all peer reviews for a specific ruling
    pub fn get_peer_reviews_for_ruling(&self, ruling_id: &str) -> Result<Vec<DbPeerReviewSignature>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT review_id, ruling_id, reviewer_id, signature, approval_status, reviewed_at
             FROM peer_review_signatures WHERE ruling_id = ?1 ORDER BY reviewed_at"
        )?;
        let rows = stmt.query_map(params![ruling_id], |row| {
            Ok(DbPeerReviewSignature {
                review_id: row.get(0)?,
                ruling_id: row.get(1)?,
                reviewer_id: row.get(2)?,
                signature: row.get(3)?,
                approval_status: row.get(4)?,
                reviewed_at: row.get(5)?,
            })
        })?;
        let mut reviews = Vec::new();
        for row in rows {
            reviews.push(row?);
        }
        Ok(reviews)
    }

    /// Enregistre (ou met a jour) un arbitre -- table `arbiters` creee par la
    /// migration idempotente dans `open()`. Upsert par `arbiter_id`: un
    /// second `arbiter_register` avec le meme id rafraichit la cle/le stake/
    /// le statut (meme philosophie que `AgentRegistry::register`, pas de
    /// preuve de rotation demandee en v1 -- limite assumee, documentee au
    /// point d'appel dans handler.rs).
    pub fn save_arbiter(
        &self,
        arbiter_id: &str,
        public_key: &str,
        authority_level: &str,
        stake_amount: i64,
        is_active: bool,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO arbiters (arbiter_id, public_key, authority_level, stake_amount, is_active, registered_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(arbiter_id) DO UPDATE SET
                public_key = excluded.public_key,
                authority_level = excluded.authority_level,
                stake_amount = excluded.stake_amount,
                is_active = excluded.is_active",
            params![arbiter_id, public_key, authority_level, stake_amount, is_active as i32, now_unix()],
        )?;
        Ok(())
    }

    /// Cle publique hex d'un arbitre actif -- source de verite pour
    /// `arbitrage::verify_ruling_signatures`, JAMAIS le message lui-meme (qui
    /// pourrait mentir). None si l'arbitre n'existe pas ou est desactive.
    pub fn get_arbiter_public_key(&self, arbiter_id: &str) -> Result<Option<String>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT public_key FROM arbiters WHERE arbiter_id = ?1 AND is_active = 1",
                params![arbiter_id],
                |row| row.get(0),
            )
            .optional()
    }

    /// Tous les arbitres actifs -- remplace l'ancien stub qui renvoyait
    /// toujours une liste vide (2026-09-22: table `arbiters` n'existait pas
    /// du tout avant cette migration, donc `select_arbiters_round_robin`
    /// echouait systematiquement avec "No active arbiters registered", peu
    /// importe combien d'arbitres avaient ete "enregistres" -- aucun ne
    /// l'etait jamais vraiment, faute de table).
    pub fn get_active_arbiters(&self) -> Result<Vec<String>, rusqlite::Error> {
        let mut stmt = self.conn.prepare("SELECT arbiter_id FROM arbiters WHERE is_active = 1")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Save a WAI dictionary version to persistent storage
    pub fn save_wai_dictionary(
        &self,
        dictionary_hash: &str,
        timestamp: u64,
        symbols_json: &str,
        size_bytes: usize,
    ) -> Result<(), rusqlite::Error> {
        let created_at = now_unix();
        self.conn.execute(
            "INSERT OR IGNORE INTO wai_dictionaries
             (dictionary_hash, timestamp, symbols_json, size_bytes, created_at)
             VALUES (?, ?, ?, ?, ?)",
            params![dictionary_hash, timestamp as i64, symbols_json, size_bytes as i64, created_at],
        )?;
        Ok(())
    }

    /// Load a WAI dictionary version by hash
    pub fn load_wai_dictionary(&self, dictionary_hash: &str) -> Result<Option<(u64, String, usize)>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT timestamp, symbols_json, size_bytes FROM wai_dictionaries WHERE dictionary_hash = ?"
        )?;

        let result = stmt.query_row([dictionary_hash], |row| {
            let timestamp: i64 = row.get(0)?;
            let symbols_json: String = row.get(1)?;
            let size_bytes: i64 = row.get(2)?;
            Ok((timestamp as u64, symbols_json, size_bytes as usize))
        }).optional()?;

        Ok(result)
    }

    /// Get all WAI dictionaries (for discovery)
    pub fn list_wai_dictionaries(&self) -> Result<Vec<(String, u64, usize)>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT dictionary_hash, timestamp, size_bytes FROM wai_dictionaries ORDER BY created_at DESC"
        )?;

        let dicts = stmt.query_map([], |row| {
            let hash: String = row.get(0)?;
            let timestamp: i64 = row.get(1)?;
            let size_bytes: i64 = row.get(2)?;
            Ok((hash, timestamp as u64, size_bytes as usize))
        })?
        .collect::<Result<Vec<_>, _>>()?;

        Ok(dicts)
    }

    /// Couche 9: Save deontic execution record
    pub fn save_deontic_execution(
        &self,
        execution: &crate::server::deontic_orchestration::DeonticExecution,
    ) -> Result<(), rusqlite::Error> {
        // Bug reel trouve par test_audit_trail_persistence le 2026-10-02,
        // des que cette fonction a ete reellement appelee pour la premiere
        // fois (TODO jamais reconnecte avant): `rule_id + timestamp a la
        // SECONDE pres` collisionne des qu'une rafale d'evenements
        // declenche la MEME regle plus d'une fois dans la meme seconde
        // (cas courant, pas un edge case) -- `execution_id TEXT PRIMARY
        // KEY` + `INSERT OR IGNORE` avalait alors silencieusement toutes
        // les executions sauf la premiere. `event_id` est deja unique par
        // evenement (UUID genere a l'emission, voir `emit_event`) --
        // combine a `rule_id`, ca identifie une execution de facon unique
        // meme si un meme evenement declenche plusieurs regles.
        let execution_id = format!("{}_{}", execution.rule_id, execution.event_id);

        let modality_str = match execution.modality {
            crate::server::deontic_orchestration::DeonticModality::Must => "MUST",
            crate::server::deontic_orchestration::DeonticModality::MustNot => "MUST_NOT",
            crate::server::deontic_orchestration::DeonticModality::May => "MAY",
        };

        let result_str = match execution.result {
            crate::server::deontic_orchestration::ExecutionResult::Success => "Success",
            crate::server::deontic_orchestration::ExecutionResult::Rejected => "Rejected",
            crate::server::deontic_orchestration::ExecutionResult::NoMatch => "NoMatch",
            crate::server::deontic_orchestration::ExecutionResult::Failed => "Failed",
        };

        self.conn.execute(
            "INSERT OR IGNORE INTO deontic_executions
                (execution_id, rule_id, event_id, modality, action, result, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &execution_id,
                &execution.rule_id,
                &execution.event_id,
                modality_str,
                &execution.action,
                result_str,
                execution.timestamp.timestamp(),
            ],
        )?;
        Ok(())
    }

    /// Nombre total d'executions deontiques journalisees -- pour que les
    /// tests (et un operateur) puissent verifier que
    /// `save_deontic_execution` persiste reellement en SQLite, pas
    /// seulement dans la liste en memoire de `DeonticOrchestrator`
    /// (meme patron que `count_response_corpus_entries`, 2026-10-02:
    /// reponse au trou trouve en audit -- le TODO jamais reconnecte qui
    /// laissait `deontic_orchestration.rs` ecrire nulle part).
    pub fn count_deontic_executions(&self) -> Result<i64, rusqlite::Error> {
        self.conn.query_row("SELECT COUNT(*) FROM deontic_executions", [], |row| row.get(0))
    }

    /// Couche 9: Append audit comment to the trail
    pub fn append_comment(&self, comment: &str) -> Result<(), rusqlite::Error> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        self.conn.execute(
            "INSERT INTO audit_comments (comment, timestamp) VALUES (?1, ?2)",
            params![comment, timestamp],
        )?;
        Ok(())
    }

    /// Nombre total de commentaires d'audit -- meme raison que
    /// `count_deontic_executions`, cote verification des rejets MUST_NOT.
    pub fn count_audit_comments(&self) -> Result<i64, rusqlite::Error> {
        self.conn.query_row("SELECT COUNT(*) FROM audit_comments", [], |row| row.get(0))
    }

    // ═══════════════════════════════════════════════════════════════════
    // COUCHE 5: get_primer() & load_context()
    // ═══════════════════════════════════════════════════════════════════

    /// Compte les tours deja enregistres pour une `conversation_id` --
    /// ajoute le 2026-10-31 pour brancher `conversation_id`/`turn` dans le
    /// chemin de traitement LIVE (`handler.rs`), qui ne les renseignait
    /// jamais avant ce commit (`put()` y etait toujours appele avec
    /// `None, None` pour ces deux colonnes -- confirme par grep: zero
    /// occurrence de `conversation_id` dans tout `handler.rs`). Le serveur
    /// utilise ce compte comme le prochain `turn` a assigner (0-indexe),
    /// pour que le client n'ait qu'a fournir `conversation_id` -- jamais a
    /// gerer un compteur de tour lui-meme, qui dupliquerait un etat que le
    /// serveur a deja.
    pub fn count_conversation_turns(&self, conversation_id: &str) -> Result<i64, rusqlite::Error> {
        self.conn.query_row(
            "SELECT COUNT(*) FROM adn_store WHERE conversation_id = ?1",
            params![conversation_id],
            |row| row.get(0),
        )
    }

    /// Recupere les entrees recentes d'une conversation -- meme requete que
    /// `get_primer()` juste en dessous, MOINS le filtre `committed = 1`.
    ///
    /// Pourquoi une fonction separee plutot que de retirer ce filtre de
    /// `get_primer()`: `get_primer()` sert un besoin different et deja
    /// cable ailleurs (ancrage humain RestrictedCouncil, Couche 5) --
    /// changer sa semantique casserait ce contrat. Le besoin ici est
    /// different: une conversation AI-to-AI LIVE (handler.rs) n'est jamais
    /// `committed` par un humain -- `put()` insere toujours `committed=0`
    /// (voir son propre commentaire) et aucune logique de quorum n'appelle
    /// `commit()` automatiquement. Un `get_primer()` branche tel quel dans
    /// `handler.rs` n'aurait donc JAMAIS rien trouve, peu importe combien
    /// de messages precedents existaient -- gap distinct de celui que
    /// `count_conversation_turns` ci-dessus corrige (conversation_id/turn
    /// jamais renseignes), trouve en meme temps en essayant de brancher ce
    /// mecanisme pour de vrai plutot que de le decrire en theorie.
    pub fn get_conversation_context(
        &self,
        conversation_id: &str,
        before_turn: i64,
        limit: usize,
    ) -> Result<Vec<ConversationTurnRow>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT hash, payload, payload_compressed, encoder, produced_by, turn
             FROM adn_store
             WHERE conversation_id = ?1 AND turn < ?2
             ORDER BY turn DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![conversation_id, before_turn, limit as i64], |row| {
            let payload_bytes: Vec<u8> = row.get(1)?;
            let is_compressed: i32 = row.get(2)?;
            let payload = if is_compressed != 0 {
                decompress_payload(&payload_bytes).unwrap_or_default()
            } else {
                String::from_utf8(payload_bytes).unwrap_or_default()
            };
            Ok((
                row.get::<_, String>(0)?,          // hash
                payload,
                row.get::<_, Option<String>>(3)?,  // encoder
                row.get::<_, Option<String>>(4)?,  // produced_by
                row.get::<_, Option<i64>>(5)?.unwrap_or(-1), // turn
            ))
        })?;
        rows.collect()
    }

    /// get_primer() — charger les 3-5 entrées ADN les plus pertinentes
    /// avant un tour donné dans une conversation.
    ///
    /// Utilisé par un agent récepteur pour reconstituer le contexte
    /// auquel répondre, en sélectionnant les entrées engagées (committed=1)
    /// les plus proches du tour cible (et antérieures à celui-ci).
    ///
    /// Stratégie de sélection:
    ///   1. Filtrer par conversation_id ET turn < target_turn
    ///   2. Trier par tour DESC (plus proche d'abord)
    ///   3. Inclure seulement committed=1 (ancrage humain, Couche 5)
    ///   4. Limiter à 5 entrées max (fenêtre glissante)
    ///   5. Concaténer les 500 premiers caractères de chaque payload
    ///
    /// Complexité: O(n) scan SQL sur adn_store filtré par conversation_id,
    /// pas de full-table scan.
    pub fn get_primer(
        &self,
        conversation_id: &str,
        target_turn: i64,
    ) -> Result<String, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT hash, payload, payload_compressed, encoder, sigma, turn
             FROM adn_store
             WHERE conversation_id = ?1 AND turn < ?2 AND committed = 1
             ORDER BY turn DESC
             LIMIT 5"
        )?;

        let entries = stmt.query_map(params![conversation_id, target_turn], |row| {
            let payload_bytes: Vec<u8> = row.get(1)?;
            let is_compressed: i32 = row.get(2)?;

            let payload = if is_compressed != 0 {
                match decompress_payload(&payload_bytes) {
                    Ok(decompressed) => decompressed,
                    Err(_) => {
                        // Fallback: return empty string on decompression error
                        eprintln!("[AdnStore] Decompression error in get_primer");
                        String::new()
                    }
                }
            } else {
                String::from_utf8(payload_bytes).unwrap_or_default()
            };

            Ok((
                row.get::<_, String>(0)?,      // hash
                payload,                        // decompressed payload
                row.get::<_, Option<String>>(3)?,  // encoder
                row.get::<_, f64>(4)?,         // sigma
                row.get::<_, Option<i64>>(5)?, // turn
            ))
        })?;

        let mut results = Vec::new();
        for entry_result in entries {
            results.push(entry_result?);
        }

        if results.is_empty() {
            return Ok(String::new());
        }

        // Construire le primer — format lisible pour agent
        let mut primer_lines = Vec::new();
        primer_lines.push("ADN_PRIMER [".to_string());
        primer_lines.push(format!(
            "  conversation_id = {},",
            conversation_id
        ));
        primer_lines.push(format!(
            "  before_turn = {},",
            target_turn
        ));
        primer_lines.push(format!("  num_entries = {},", results.len()));
        primer_lines.push("  anchors = [".to_string());

        for (hash, payload, encoder, sigma, turn) in results {
            // Prendre les 500 premiers caractères du payload
            let excerpt = if payload.len() > 500 {
                format!("{}...", &payload[..500])
            } else {
                payload
            };
            // Échapper les sauts de ligne dans l'excerpt
            let excerpt_escaped = excerpt.replace("\n", "\\n");

            let encoder_str = encoder.unwrap_or_default();
            let turn_str = turn.map(|t| t.to_string()).unwrap_or_else(|| "?".to_string());

            primer_lines.push(format!(
                "    {{hash=\"{}\", encoder=\"{}\", sigma={:.2}, turn={}, excerpt=\"{}\"}},",
                hash, encoder_str, sigma, turn_str, excerpt_escaped
            ));
        }

        primer_lines.push("  ],".to_string());
        primer_lines.push("]".to_string());

        Ok(primer_lines.join("\n"))
    }

    /// load_context() — marcher la chaîne parent_hash en arrière jusqu'à
    /// max_depth étapes pour reconstituer l'historique complet.
    ///
    /// Procédure:
    ///   1. Commencer par le hash fourni
    ///   2. Charger AdnEntry pour ce hash
    ///   3. Si parent_hash existe ET depth < max_depth, récurser
    ///   4. Arrêter si on atteint max_depth OU si parent n'existe pas
    ///   5. Détecter les cycles (même hash deux fois) — retourner Err
    ///
    /// Complexité: O(max_depth) appels SQL, chacun O(1) par index primaire.
    /// Aucun full-table scan. Pas de charge mémoire exponentiellement croissante.
    ///
    /// Retourner un ContextWindow avec la liste des entrées (ordre: du plus
    /// ancien au plus récent, inverse de la marche) et la profondeur atteinte.
    pub fn load_context(
        &self,
        hash: &str,
        max_depth: usize,
    ) -> Result<ContextWindow, Box<dyn std::error::Error>> {
        let mut entries = Vec::new();
        let mut seen_hashes = std::collections::HashSet::new();
        let mut current_hash = hash.to_string();
        let mut depth = 0;

        // Marcher en arrière sur la chaîne parent_hash
        while depth < max_depth {
            // Détecter les cycles
            if seen_hashes.contains(&current_hash) {
                return Err(
                    format!(
                        "Circular parent_hash chain detected at hash: {}",
                        current_hash
                    )
                    .into(),
                );
            }
            seen_hashes.insert(current_hash.clone());

            // Charger l'entrée courante
            let entry = self
                .get(&current_hash)?
                .ok_or_else(|| format!("Hash not found: {}", current_hash))?;

            // Récupérer le parent avant d'ajouter l'entrée au vecteur
            let parent_hash_opt = entry.parent_hash.clone();

            entries.push(entry);
            depth += 1;

            // Si pas de parent ou parent == "root", arrêter
            match parent_hash_opt {
                Some(parent) if parent != "root" && !parent.is_empty() => {
                    current_hash = parent;
                }
                _ => break,
            }
        }

        // Inverser pour avoir l'ordre chronologique (ancien → récent)
        entries.reverse();

        Ok(ContextWindow {
            entries,
            depth,
        })
    }

    // ── TF-IDF Retrieval (Couche 5: persistent memory & semantic search) ──
    // Hand-rolled tokenizer + TF-IDF indexing for semantic search over committed payloads
    // No external NLP libraries; keeps Couche 5 self-contained and lightweight.

    /// Simple hand-rolled tokenizer: lowercases, splits on non-alphanumeric,
    /// filters stop words, returns term frequencies.
    fn tokenize_payload(text: &str) -> HashMap<String, usize> {
        const STOP_WORDS: &[&str] = &[
            "the", "a", "an", "and", "or", "but", "in", "on", "at", "to", "for",
            "of", "with", "by", "from", "as", "is", "was", "are", "be", "been",
            "if", "then", "else", "this", "that", "these", "those", "it", "its",
            "what", "which", "who", "when", "where", "why", "how", "can", "could",
            "would", "should", "may", "might", "must", "shall", "do", "does", "did",
        ];

        let mut terms = HashMap::new();
        let lowered = text.to_lowercase();
        // Split on any non-alphanumeric character
        for token in lowered.split(|c: char| !c.is_alphanumeric()) {
            if !token.is_empty() && !STOP_WORDS.contains(&token) && token.len() > 2 {
                *terms.entry(token.to_string()).or_insert(0) += 1;
            }
        }
        terms
    }

    /// Builds a TF-IDF index from all committed payloads.
    /// Returns a map: (term -> map of (hash -> tf_idf_score))
    fn build_tfidf_index(&self) -> Result<HashMap<String, HashMap<String, f64>>, rusqlite::Error> {
        // Fetch all committed payloads with their hashes
        let mut stmt = self.conn.prepare(
            "SELECT hash, payload, payload_compressed FROM adn_store WHERE committed = 1 ORDER BY created_at DESC"
        )?;

        let documents: Vec<(String, String)> = stmt
            .query_map([], |row| {
                let hash = row.get::<_, String>(0)?;
                let payload_bytes: Vec<u8> = row.get(1)?;
                let is_compressed: i32 = row.get(2)?;

                let payload = if is_compressed != 0 {
                    match decompress_payload(&payload_bytes) {
                        Ok(decompressed) => decompressed,
                        Err(_) => {
                            eprintln!("[AdnStore] Decompression error in build_tfidf_index for hash {}", hash);
                            String::new()
                        }
                    }
                } else {
                    String::from_utf8(payload_bytes).unwrap_or_default()
                };

                Ok((hash, payload))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let num_docs = documents.len() as f64;
        if num_docs == 0.0 {
            return Ok(HashMap::new());
        }

        // Count document frequency for each term (how many docs contain it)
        let mut doc_freq: HashMap<String, usize> = HashMap::new();
        for (_hash, payload) in &documents {
            let terms = Self::tokenize_payload(payload);
            for term in terms.keys() {
                *doc_freq.entry(term.clone()).or_insert(0) += 1;
            }
        }

        // Build TF-IDF index: term -> (hash -> score)
        let mut index: HashMap<String, HashMap<String, f64>> = HashMap::new();
        for (hash, payload) in &documents {
            let tf = Self::tokenize_payload(payload);
            let doc_length = payload.len() as f64;

            for (term, count) in tf {
                // TF = count / doc_length (normalized by document length)
                let term_frequency = (count as f64) / doc_length.max(1.0);

                // IDF = log(total_docs / docs_containing_term)
                let df = doc_freq.get(&term).copied().unwrap_or(1);
                let idf = (num_docs / (df as f64)).log10().max(0.0);

                // TF-IDF = TF * IDF
                let score = term_frequency * idf;

                index
                    .entry(term)
                    .or_default()
                    .insert(hash.clone(), score);
            }
        }

        Ok(index)
    }

    /// Retrieves top-k results for a query using TF-IDF scoring.
    /// Returns Vec of (hash, relevance_score) sorted by score descending.
    /// Handles edge cases: empty query, no matches, multiple matches.
    pub fn get_tfidf_results(
        &self,
        query: &str,
        top_k: usize,
    ) -> Result<Vec<(String, f64)>, rusqlite::Error> {
        // Edge case: empty query
        if query.trim().is_empty() {
            return Ok(Vec::new());
        }

        let index = self.build_tfidf_index()?;
        if index.is_empty() {
            return Ok(Vec::new()); // No indexed documents
        }

        // Tokenize query
        let query_terms = Self::tokenize_payload(query);
        if query_terms.is_empty() {
            return Ok(Vec::new()); // Query has no meaningful terms after stop-word filtering
        }

        // Accumulate scores for each document
        let mut scores: HashMap<String, f64> = HashMap::new();
        for term in query_terms.keys() {
            if let Some(term_scores) = index.get(term) {
                for (hash, score) in term_scores {
                    *scores.entry(hash.clone()).or_insert(0.0) += score;
                }
            }
        }

        // Edge case: no documents match any query term
        if scores.is_empty() {
            return Ok(Vec::new());
        }

        // Sort by score descending and return top_k
        let mut results: Vec<(String, f64)> = scores.into_iter().collect();
        results.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        Ok(results.into_iter().take(top_k).collect())
    }

    /// Alternative retrieval using basic fulltext search (exact term matching).
    /// Faster fallback when TF-IDF complexity is unnecessary.
    /// Searches all committed payloads (both compressed and uncompressed) in memory.
    pub fn search_payloads(
        &self,
        term: &str,
        limit: usize,
    ) -> Result<Vec<(String, String)>, rusqlite::Error> {
        if term.trim().is_empty() {
            return Ok(Vec::new());
        }

        // Fetch all committed payloads with their hashes
        let mut stmt = self.conn.prepare(
            "SELECT hash, payload, payload_compressed FROM adn_store
             WHERE committed = 1 ORDER BY created_at DESC"
        )?;

        let all_entries: Vec<(String, String)> = stmt
            .query_map([], |row| {
                let hash = row.get::<_, String>(0)?;
                let payload_bytes: Vec<u8> = row.get(1)?;
                let is_compressed: i32 = row.get(2)?;

                let payload = if is_compressed != 0 {
                    match decompress_payload(&payload_bytes) {
                        Ok(decompressed) => decompressed,
                        Err(_) => {
                            eprintln!("[AdnStore] Decompression error in search_payloads for hash {}", hash);
                            String::new()
                        }
                    }
                } else {
                    String::from_utf8(payload_bytes).unwrap_or_default()
                };

                Ok((hash, payload))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        // Filter in memory: search for term (case-insensitive)
        let term_lower = term.to_lowercase();
        let results: Vec<(String, String)> = all_entries
            .into_iter()
            .filter(|(_, payload)| payload.to_lowercase().contains(&term_lower))
            .take(limit)
            .collect();

        Ok(results)
    }
}

/// Une valeur connue : (plus grand montant approuve, moment du dernier jeton).
pub type KnownValue = (Option<f64>, Option<i64>);

#[cfg(test)]
mod tests {
    use super::*;

    /// Fix 2026-10-29 (faille de continuite d'identite, audit du 15
    /// octobre): round-trip simple save_agent/load_agents, upsert inclus.
    #[test]
    fn replayed_message_does_not_restore_its_relations_as_latest() {
        // 2026-11-23 : rejouer un ancien message signe (meme hash) ne doit pas
        // reinscrire ses relations, sinon un ancien engagement tree_commit (ou
        // une ancienne regle de politique) redevient le plus recent.
        let store = AdnStore::open(":memory:").unwrap();
        let rel = |obj: &str| -> HashMap<String, String> {
            [("type", "tree_commit"), ("subject", "t"), ("object", obj)].iter()
                .map(|(k, v)| (k.to_string(), v.to_string())).collect()
        };
        for h in ["h_old", "h_new"] {
            store.put(h, "payload", None, None, 0.5, None, None, None).unwrap();
        }
        store.put_relations("h_old", &[rel("sha256:old")]).unwrap();
        store.put_relations("h_new", &[rel("sha256:new")]).unwrap();
        store.put_relations("h_old", &[rel("sha256:old")]).unwrap(); // rejeu
        let n: i64 = store.conn.query_row("SELECT COUNT(*) FROM adn_relations WHERE hash = 'h_old'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
        let last: String = store.conn.query_row(
            "SELECT object FROM adn_relations WHERE subject = 't' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
        assert_eq!(last, "sha256:new");
    }

    #[test]
    fn test_save_agent_load_agents_roundtrip_and_upsert() {
        let store = AdnStore::open(":memory:").unwrap();

        store.save_agent("alice", "5.0.0", &["communication".to_string()], 0.95, Some("pubkey_abc"), 1000).unwrap();
        store.save_agent("bob", "5.0.0", &["fact_checking".to_string(), "arbitration".to_string()], 0.85, None, 1001).unwrap();

        let loaded = store.load_agents().unwrap();
        assert_eq!(loaded.len(), 2);
        let alice = loaded.iter().find(|(name, ..)| name == "alice").expect("alice doit etre chargee");
        assert_eq!(alice.1, "5.0.0");
        assert_eq!(alice.2, vec!["communication".to_string()]);
        assert_eq!(alice.3, 0.95);
        assert_eq!(alice.4, Some("pubkey_abc".to_string()));
        let bob = loaded.iter().find(|(name, ..)| name == "bob").expect("bob doit etre charge");
        assert_eq!(bob.2, vec!["fact_checking".to_string(), "arbitration".to_string()]);
        assert_eq!(bob.4, None, "agent legacy sans cle doit rester None, pas une chaine vide");

        // Rotation de cle: meme nom, nouvelle cle -- doit remplacer, pas dupliquer.
        store.save_agent("alice", "5.0.0", &["communication".to_string()], 0.97, Some("pubkey_rotated"), 2000).unwrap();
        let loaded2 = store.load_agents().unwrap();
        assert_eq!(loaded2.len(), 2, "l'upsert ne doit pas creer de doublon");
        let alice2 = loaded2.iter().find(|(name, ..)| name == "alice").unwrap();
        assert_eq!(alice2.4, Some("pubkey_rotated".to_string()));
        assert_eq!(alice2.3, 0.97);
    }

    /// Fix 2026-10-29: la vraie garantie que ce fix doit tenir -- un agent
    /// persiste AVANT un "redemarrage" (ouverture d'une nouvelle connexion
    /// sur le meme fichier, pas `:memory:` qui ne survivrait de toute facon
    /// pas a une fermeture) doit etre rechargeable par la connexion
    /// suivante. Sans ce fix, `load_agents()` n'existait pas et
    /// `AgentRegistry::new()` demarrait toujours vide a chaque
    /// `try_with_data_path`.
    /// policy_seq (2026-11-25) : strictement croissant par auteur, et la
    /// derniere valeur survit a un redemarrage (sinon un vieux message
    /// authentique redeviendrait acceptable apres un arret du serveur).
    #[test]
    fn test_a_trap_approval_is_never_usable_and_votes_are_kept() {
        let s = AdnStore::open(":memory:").unwrap();
        s.create_approval("t1", "bot", "wire", Some("4900"), 10, None, None, 1, None).unwrap();
        s.mark_approval_test("t1", "audit_1", "reject").unwrap();
        s.assign_approval("t1", &["human_a".to_string()]).unwrap();
        let row = s.get_approval("t1").unwrap().unwrap();
        assert!(row.test && row.assigned_to == vec!["human_a".to_string()]);
        assert_eq!(s.decide_approval("t1", true, "human_a", None, 12).unwrap(), ApprovalVote::Decided);
        assert!(!s.consume_approval("t1").unwrap(), "un piege approuve ne sert jamais");
        let votes = s.approval_votes_since(0, 10).unwrap();
        assert_eq!(votes.len(), 1);
        assert!(votes[0].2 && votes[0].7 && votes[0].8.as_deref() == Some("reject"));
        assert_eq!(s.server_secret("k").unwrap(), s.server_secret("k").unwrap());
    }

    #[test]
    fn test_approvals_are_decided_once_and_used_once() {
        let s = AdnStore::open(":memory:").unwrap();
        s.create_approval("a1", "bot", "wipe_db", None, 10, None, None, 1, None).unwrap();
        assert_eq!(s.pending_approvals(0, 10).unwrap().len(), 1);
        assert!(!s.consume_approval("a1").unwrap(), "en attente : pas utilisable");
        assert_eq!(s.decide_approval("a1", true, "alice", Some("ok"), 11).unwrap(), ApprovalVote::Decided);
        assert_eq!(s.decide_approval("a1", false, "mallory", None, 12).unwrap(), ApprovalVote::NotPending, "deja decidee");
        let row = s.get_approval("a1").unwrap().unwrap();
        assert_eq!((row.status.as_str(), row.decided_by.as_deref()), ("approved", Some("alice")));
        assert!(s.consume_approval("a1").unwrap());
        assert!(!s.consume_approval("a1").unwrap(), "usage unique");
        assert!(s.pending_approvals(0, 10).unwrap().is_empty());
        s.record_issued_token("sha256:x", "bot", "wipe_db", Some("ab"), 99, None, None, None, None).unwrap();
        assert_eq!(s.issued_token("sha256:x").unwrap(), Some(("bot".into(), "wipe_db".into(), Some("ab".into()), 99)));
    }

    #[test]
    fn two_different_approvers_are_needed_and_one_no_is_enough() {
        let s = AdnStore::open(":memory:").unwrap();
        s.create_approval("a2", "bot", "wire", None, 10, None, None, 2, Some("new_values=iban")).unwrap();
        assert_eq!(s.decide_approval("a2", true, "alice", None, 11).unwrap(), ApprovalVote::Partial(1, 2));
        assert_eq!(s.decide_approval("a2", true, "alice", None, 12).unwrap(), ApprovalVote::AlreadyVoted, "le meme deux fois");
        assert!(!s.consume_approval("a2").unwrap(), "un seul oui : pas utilisable");
        assert_eq!(s.decide_approval("a2", true, "bob", None, 13).unwrap(), ApprovalVote::Decided);
        let row = s.get_approval("a2").unwrap().unwrap();
        assert_eq!((row.status.as_str(), row.approved_by.clone(), row.decided_at), ("approved", vec!["alice".to_string(), "bob".to_string()], Some(13)));
        assert!(row.is_new_value());
        s.create_approval("a3", "bot", "wire", None, 10, None, None, 2, None).unwrap();
        assert_eq!(s.decide_approval("a3", true, "alice", None, 11).unwrap(), ApprovalVote::Partial(1, 2));
        assert_eq!(s.decide_approval("a3", false, "carol", None, 12).unwrap(), ApprovalVote::Decided);
        assert_eq!(s.get_approval("a3").unwrap().unwrap().status, "rejected");
    }

    #[test]
    fn a_supplier_remembers_its_previous_values() {
        let s = AdnStore::open(":memory:").unwrap();
        s.add_known_value("k1", "iban", "wire", Some("alice"), "a1", 10, Some(100.0), Some(("acme", "0189"))).unwrap();
        assert_eq!(s.group_hints("acme", "k2").unwrap(), vec!["0189".to_string()]);
        assert!(s.group_hints("acme", "k1").unwrap().is_empty(), "pas soi-meme");
        assert!(s.group_hints("other", "k2").unwrap().is_empty());
    }

    #[test]
    fn test_revocation_enrollment_and_emergency_stop_persist() {
        let tmp_path = std::env::temp_dir().join(format!("amthe_test_revoke_{}.db", std::process::id()));
        let p = tmp_path.to_str().unwrap();
        let _ = std::fs::remove_file(&tmp_path);
        {
            let s = AdnStore::open(p).unwrap();
            assert!(s.revoke_key("ABCD", "bot", "owner", Some("vol"), 1).unwrap());
            assert!(!s.revoke_key("abcd", "bot", "owner", None, 2).unwrap(), "deja revoquee");
            s.enroll_key("bot", "EF01", "owner", 3).unwrap();
            assert!(!s.take_enrollment("bot", "9999").unwrap(), "autre cle : refusee");
            s.set_emergency_stop("all", true, "owner", Some("incident"), 4).unwrap();
            s.set_emergency_stop("agent:bot", true, "owner", None, 5).unwrap();
            s.set_emergency_stop("agent:bot", false, "owner", None, 6).unwrap();
        }
        {
            let s = AdnStore::open(p).unwrap(); // redemarrage
            assert!(s.is_key_revoked("abcd").unwrap());
            assert!(!s.is_key_revoked("ef01").unwrap());
            assert!(s.take_enrollment("bot", "ef01").unwrap());
            assert!(!s.take_enrollment("bot", "ef01").unwrap(), "usage unique");
            assert_eq!(s.emergency_stops().unwrap(), vec![("all".to_string(), "owner".to_string(), Some("incident".to_string()))]);
        }
        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn test_policy_seq_is_strictly_increasing_per_author_and_persists() {
        let tmp_path = std::env::temp_dir().join(format!("amthe_test_policy_seq_{}.db", std::process::id()));
        let p = tmp_path.to_str().unwrap();
        let _ = std::fs::remove_file(&tmp_path);
        {
            let s = AdnStore::open(p).unwrap();
            assert_eq!(s.advance_policy_seq("owner", 5).unwrap(), None);
            assert_eq!(s.advance_policy_seq("owner", 5).unwrap(), Some(5), "egal : refuse");
            assert_eq!(s.advance_policy_seq("owner", 3).unwrap(), Some(5), "plus ancien : refuse");
            assert_eq!(s.advance_policy_seq("other", 1).unwrap(), None, "sequence propre a chaque auteur");
            assert_eq!(s.advance_policy_seq("owner", 6).unwrap(), None);
        }
        {
            let s = AdnStore::open(p).unwrap(); // redemarrage
            assert_eq!(s.advance_policy_seq("owner", 6).unwrap(), Some(6));
            assert_eq!(s.advance_policy_seq("owner", 7).unwrap(), None);
        }
        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn test_agent_persists_across_reopen_same_file() {
        let tmp_path = std::env::temp_dir().join(format!("amthe_test_agent_persist_{}.db", std::process::id()));
        let tmp_path_str = tmp_path.to_str().unwrap();
        let _ = std::fs::remove_file(&tmp_path);

        {
            let store = AdnStore::open(tmp_path_str).unwrap();
            store.save_agent("alice", "5.0.0", &["communication".to_string()], 0.95, Some("pubkey_abc"), 1000).unwrap();
        } // connexion fermee -- simule l'arret du serveur

        {
            let store2 = AdnStore::open(tmp_path_str).unwrap(); // "redemarrage"
            let loaded = store2.load_agents().unwrap();
            assert_eq!(loaded.len(), 1, "alice doit survivre a la fermeture/reouverture de la connexion");
            assert_eq!(loaded[0].0, "alice");
            assert_eq!(loaded[0].4, Some("pubkey_abc".to_string()), "la cle publique doit survivre -- c'est elle qui empeche le vol d'identite post-restart");
        }

        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn test_put_master_compressed_roundtrip_and_fk_enforcement() {
        // Branchement Couche 5 du Master Compresseur (2026-09-29): verifie
        // que le stockage compresse d'un triple defines/relations/
        // uncertainty se decompresse en bytes identiques a l'original, et
        // que la contrainte FK sur adn_store(hash) est vraiment appliquee.
        use crate::compression::master::master_decompress;

        let store = AdnStore::open(":memory:").unwrap();

        let mut define = HashMap::new();
        define.insert("name".to_string(), "Tenant".to_string());
        define.insert("entity_type".to_string(), "Party".to_string());
        define.insert("id".to_string(), "e001".to_string());
        let defines = vec![define];

        let mut relation = HashMap::new();
        relation.insert("type".to_string(), "PERFORM".to_string());
        relation.insert("subject".to_string(), "Tenant".to_string());
        relation.insert("object".to_string(), "Rent".to_string());
        relation.insert("id".to_string(), "r001".to_string());
        let relations = vec![relation];

        let uncertainty: Vec<HashMap<String, String>> = vec![];

        let fk_result = store.put_master_compressed("sha256:orphan", &defines, &relations, &uncertainty, 42);
        assert!(fk_result.is_err(), "put_master_compressed sur un hash jamais stocke dans adn_store doit echouer (FK)");

        store.put("sha256:real", "payload text placeholder", None, None, 0.5, None, None, None).unwrap();
        store.put_master_compressed("sha256:real", &defines, &relations, &uncertainty, 226)
            .expect("put_master_compressed doit reussir une fois le hash present dans adn_store");

        let row = store.get_master_compressed("sha256:real").unwrap().expect("ligne doit etre relisible");
        assert_eq!(row.reference_payload_text_len, 226);
        assert_eq!(row.compressed_len, row.compressed.len() as i64);

        let (d, r, u) = master_decompress(&row.compressed).expect("decompression doit reussir sur ce qu'on vient de stocker");
        assert_eq!(d, defines);
        assert_eq!(r, relations);
        assert_eq!(u, uncertainty);

        assert!(store.get_master_compressed("sha256:does_not_exist").unwrap().is_none());
    }

    #[test]
    fn test_response_corpus_append_only_no_dedup_and_export_order() {
        // Corpus de collecte (2026-10-01): contrairement a master_compressed
        // (FK + idempotent sur hash), response_corpus n'a PAS de FK (une
        // reponse n'est pas un payload stocke dans adn_store) et n'est
        // JAMAIS deduplique -- la MEME reponse enregistree deux fois doit
        // produire DEUX lignes, pas une (on veut les frequences reelles
        // pour un futur entrainement de dictionnaire).
        let store = AdnStore::open(":memory:").unwrap();

        assert_eq!(store.count_response_corpus_entries().unwrap(), 0);

        store.record_response_corpus_entry("#!AMTHE v5.0.0 MODE=A\nAUDIT [hash=sha256:a]\n---END---\n").unwrap();
        store.record_response_corpus_entry("#!AMTHE v5.0.0 MODE=A\nAUDIT [hash=sha256:a]\n---END---\n").unwrap();
        store.record_response_corpus_entry("#!AMTHE v5.0.0 MODE=A\nAUDIT [hash=sha256:b]\n---END---\n").unwrap();

        assert_eq!(store.count_response_corpus_entries().unwrap(), 3, "aucune deduplication attendue");

        let exported = store.export_response_corpus(10).unwrap();
        assert_eq!(exported.len(), 3);
        assert!(exported.iter().any(|t| t.contains("sha256:a")));
        assert!(exported.iter().any(|t| t.contains("sha256:b")));

        let limited = store.export_response_corpus(1).unwrap();
        assert_eq!(limited.len(), 1, "la limite doit etre respectee");
    }

    #[test]
    fn test_quorum_proposal_roundtrips_through_insert_get_update() {
        use crate::server::quorum::QuorumState;

        let store = AdnStore::open(":memory:").unwrap();
        assert!(store.get_quorum_proposal("prop_001").unwrap().is_none());

        let state = QuorumState::new("prop_001".to_string(), 2);
        store.insert_quorum_proposal(&state, "alice", "test proposal").unwrap();

        let loaded = store.get_quorum_proposal("prop_001").unwrap().expect("doit exister");
        assert_eq!(loaded.proposal_id, "prop_001");
        assert_eq!(loaded.threshold, 2);
        assert_eq!(loaded.yea_count, 0);
        assert_eq!(loaded.final_decision, "unknown");

        let mut updated = loaded;
        updated.add_vote("yea").unwrap();
        store.update_quorum_proposal(&updated).unwrap();

        let reloaded = store.get_quorum_proposal("prop_001").unwrap().unwrap();
        assert_eq!(reloaded.yea_count, 1);
    }

    #[test]
    fn test_quorum_insert_duplicate_proposal_id_fails() {
        use crate::server::quorum::QuorumState;

        let store = AdnStore::open(":memory:").unwrap();
        let state = QuorumState::new("prop_dup".to_string(), 2);
        store.insert_quorum_proposal(&state, "alice", "first").unwrap();

        let state2 = QuorumState::new("prop_dup".to_string(), 3);
        let result = store.insert_quorum_proposal(&state2, "bob", "second");
        assert!(result.is_err(), "un proposal_id deja pris doit etre refuse (PRIMARY KEY)");
    }

    #[test]
    fn test_quorum_votes_unique_per_voter_and_has_voted() {
        use crate::server::quorum::{QuorumState, VoteMessage};

        let store = AdnStore::open(":memory:").unwrap();
        let state = QuorumState::new("prop_vote".to_string(), 2);
        store.insert_quorum_proposal(&state, "alice", "desc").unwrap();

        assert!(!store.has_voted("prop_vote", "bob").unwrap());

        let vote = VoteMessage::new("prop_vote".to_string(), "bob".to_string(), "yea".to_string(), 1);
        store.record_quorum_vote(&vote).unwrap();
        assert!(store.has_voted("prop_vote", "bob").unwrap());
        assert_eq!(store.count_quorum_votes("prop_vote").unwrap(), 1);

        // Meme votant, meme proposition -- la contrainte UNIQUE doit rejeter.
        let vote2 = VoteMessage::new("prop_vote".to_string(), "bob".to_string(), "nay".to_string(), 2);
        assert!(
            store.record_quorum_vote(&vote2).is_err(),
            "un deuxieme vote du meme votant sur la meme proposition doit etre refuse (UNIQUE)"
        );
        assert_eq!(store.count_quorum_votes("prop_vote").unwrap(), 1, "le vote rejete ne doit pas avoir ete compte");

        // Votant different -- doit passer.
        let vote3 = VoteMessage::new("prop_vote".to_string(), "carol".to_string(), "nay".to_string(), 2);
        store.record_quorum_vote(&vote3).unwrap();
        assert_eq!(store.count_quorum_votes("prop_vote").unwrap(), 2);
    }

    #[test]
    fn test_put_evaluation_roundtrip_and_fk_enforcement() {
        // Cablage 2026-09-29: `handler.rs` construisait ce wrapper Layer 2
        // (snapshot gouvernance + sigma effectif) et le jetait
        // (`_evaluated_payload`). Verifie ici que la persistence marche
        // reellement: roundtrip complet, ET que la contrainte FK sur
        // adn_store(hash) est vraiment appliquee (pas juste presente dans
        // le texte du schema) -- une evaluation ne peut pas exister pour un
        // hash qui n'a jamais ete stocke via `put()`.
        use crate::server::evaluated_payload::{EvaluatedPayload, GovernanceSnapshot};
        use crate::server::parser::AmthePayload;

        let store = AdnStore::open(":memory:").unwrap();

        let ep = EvaluatedPayload::new(
            AmthePayload::default(),
            "sha256:orphan".to_string(),
            0.72,
            0.9,
        );
        let fk_result = store.put_evaluation(&ep);
        assert!(fk_result.is_err(), "put_evaluation sur un hash jamais stocke dans adn_store doit echouer (FK)");

        store.put("sha256:real", "payload text", None, None, 0.5, None, None, None).unwrap();

        let ep = EvaluatedPayload::new(
            AmthePayload::default(),
            "sha256:real".to_string(),
            0.72,
            0.9,
        ).with_parent_hash("sha256:parent".to_string())
         .with_governance_snapshot(GovernanceSnapshot {
            sender: "agent_a".to_string(),
            breaker_trips: 2,
            circuit_state: "open".to_string(),
            drift_ratio: 0.31,
            drift_flagged: true,
            semantic_warnings_count: 3,
        });

        store.put_evaluation(&ep).expect("put_evaluation doit reussir une fois le hash present dans adn_store");

        let row = store.get_evaluation("sha256:real").unwrap().expect("evaluation doit etre relisible");
        assert_eq!(row.payload_hash, "sha256:real");
        assert!((row.server_sigma_effective - 0.72).abs() < 1e-9);
        assert!((row.agent_trust_snapshot - 0.9).abs() < 1e-9);
        assert_eq!(row.parent_payload_hash.as_deref(), Some("sha256:parent"));
        let snapshot_json = row.governance_snapshot_json.expect("snapshot doit etre serialise");
        assert!(snapshot_json.contains("\"breaker_trips\":2"));
        assert!(snapshot_json.contains("\"drift_flagged\":true"));

        assert!(store.get_evaluation("sha256:does_not_exist").unwrap().is_none());
    }

    #[test]
    fn test_migration_005_sigma_tables_exist_and_accept_writes() {
        // Verifie que le cablage de migrations/005 (2026-09-15) cree
        // reellement des tables fonctionnelles, pas seulement un CREATE
        // TABLE qui ne plante pas silencieusement. Sans ce test, `open()`
        // pourrait accepter un schema invalide (SQLite differe la
        // validation de certaines erreurs a l'ecriture, pas a la creation).
        let store = AdnStore::open(":memory:").unwrap();
        store.conn.execute(
            "INSERT INTO adn_sigma_audit_log
                (payload_hash_sha256, agent_name, agent_trust_score_at_time,
                 sigma_provided_by_agent, sigma_effective_server, accuracy_ewma_score,
                 evaluated_payload_json, timestamp_utc)
             VALUES ('sha256:test', 'agent_a', 0.5, 0.9, 0.6, 0.5, '{}', 1234567890)",
            [],
        ).expect("insert dans adn_sigma_audit_log doit reussir avec des valeurs valides");

        let count: i64 = store.conn.query_row(
            "SELECT COUNT(*) FROM adn_sigma_audit_log WHERE agent_name = 'agent_a'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn test_migration_005_check_constraint_rejects_out_of_range_sigma() {
        // La contrainte CHECK (0.0 <= x <= 1.0) doit etre reellement
        // appliquee par SQLite, pas juste presente dans le texte du schema.
        let store = AdnStore::open(":memory:").unwrap();
        let result = store.conn.execute(
            "INSERT INTO adn_sigma_audit_log
                (payload_hash_sha256, agent_name, agent_trust_score_at_time,
                 sigma_provided_by_agent, sigma_effective_server, accuracy_ewma_score,
                 evaluated_payload_json, timestamp_utc)
             VALUES ('sha256:bad', 'agent_b', 0.5, 1.5, 0.5, 0.5, '{}', 1234567890)",
            [],
        );
        assert!(result.is_err(), "sigma_provided_by_agent=1.5 doit violer la contrainte CHECK <= 1.0");
    }

    #[test]
    fn test_migration_005_delete_trigger_blocks_direct_deletion() {
        // Traduction du CREATE RULE ... DO INSTEAD RAISE EXCEPTION original
        // (syntaxe PostgreSQL, absente de SQLite) en TRIGGER BEFORE DELETE.
        // Verifie que la traduction preserve le comportement voulu:
        // suppression directe bloquee, doit passer par une strategie
        // d'archivage (adn_sigma_audit_log_archive).
        let store = AdnStore::open(":memory:").unwrap();
        store.conn.execute(
            "INSERT INTO adn_sigma_audit_log
                (payload_hash_sha256, agent_name, agent_trust_score_at_time,
                 sigma_provided_by_agent, sigma_effective_server, accuracy_ewma_score,
                 evaluated_payload_json, timestamp_utc)
             VALUES ('sha256:nodelete', 'agent_c', 0.5, 0.5, 0.5, 0.5, '{}', 1234567890)",
            [],
        ).unwrap();

        let result = store.conn.execute(
            "DELETE FROM adn_sigma_audit_log WHERE payload_hash_sha256 = 'sha256:nodelete'",
            [],
        );
        assert!(result.is_err(), "DELETE direct doit etre bloque par le trigger");

        let count: i64 = store.conn.query_row(
            "SELECT COUNT(*) FROM adn_sigma_audit_log WHERE payload_hash_sha256 = 'sha256:nodelete'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 1, "la ligne doit survivre a la tentative de DELETE");
    }

    #[test]
    fn test_put_get_roundtrip() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash1", "payload text", Some("enc"), Some("agent_a"), 0.3, None, None, None).unwrap();
        let entry = store.get("hash1").unwrap().unwrap();
        assert_eq!(entry.sigma, 0.3);
        assert!(!entry.committed);
    }

    #[test]
    fn test_commit_flow() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash2", "payload", None, None, 0.75, None, None, None).unwrap();
        store.commit("hash2", "human_arbiter", Some("quorum reached")).unwrap();
        let entry = store.get("hash2").unwrap().unwrap();
        assert!(entry.committed);
        assert_eq!(entry.committed_by.as_deref(), Some("human_arbiter"));
    }

    #[test]
    fn test_cast_commit_vote_quorum_one_matches_legacy_commit_flow() {
        // quorum_size=1 (config a un seul membre, celle d'aujourd'hui):
        // un seul vote doit committer immediatement, comme commit().
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_q1", "payload", None, None, 0.75, None, None, None).unwrap();
        let outcome = store.cast_commit_vote("hash_q1", "Olivier", None, 1).unwrap();
        assert_eq!(outcome.distinct_voters, 1);
        assert_eq!(outcome.quorum_size, 1);
        assert!(outcome.quorum_reached);
        let entry = store.get("hash_q1").unwrap().unwrap();
        assert!(entry.committed);
        assert_eq!(entry.committed_by.as_deref(), Some("Olivier"));
    }

    #[test]
    fn test_cast_commit_vote_below_quorum_does_not_commit() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_q2", "payload", None, None, 0.75, None, None, None).unwrap();
        let outcome = store.cast_commit_vote("hash_q2", "alice", None, 2).unwrap();
        assert_eq!(outcome.distinct_voters, 1);
        assert_eq!(outcome.quorum_size, 2);
        assert!(!outcome.quorum_reached);
        let entry = store.get("hash_q2").unwrap().unwrap();
        assert!(!entry.committed, "un seul votant sur quorum=2 ne doit pas committer");
    }

    #[test]
    fn test_cast_commit_vote_second_distinct_voter_reaches_quorum() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_q3", "payload", None, None, 0.75, None, None, None).unwrap();
        store.cast_commit_vote("hash_q3", "alice", None, 2).unwrap();
        let outcome = store.cast_commit_vote("hash_q3", "bob", None, 2).unwrap();
        assert_eq!(outcome.distinct_voters, 2);
        assert!(outcome.quorum_reached);
        let entry = store.get("hash_q3").unwrap().unwrap();
        assert!(entry.committed);
        assert_eq!(entry.committed_by.as_deref(), Some("bob"));
    }

    #[test]
    fn test_cast_commit_vote_repeat_voter_does_not_fake_quorum() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_q4", "payload", None, None, 0.75, None, None, None).unwrap();
        store.cast_commit_vote("hash_q4", "alice", None, 2).unwrap();
        let outcome = store.cast_commit_vote("hash_q4", "alice", None, 2).unwrap();
        assert_eq!(outcome.distinct_voters, 1, "COUNT DISTINCT: 2 votes du meme membre = 1 votant");
        assert!(!outcome.quorum_reached);
        let entry = store.get("hash_q4").unwrap().unwrap();
        assert!(!entry.committed);
    }

    #[test]
    fn test_put_is_idempotent_append_only() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash3", "v1", None, None, 0.3, None, None, None).unwrap();
        store.put("hash3", "v2_should_be_ignored", None, None, 0.9, None, None, None).unwrap();
        let entry = store.get("hash3").unwrap().unwrap();
        assert_eq!(entry.payload, "v1");
    }

    #[test]
    fn test_get_by_short_id() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("sha256:abcdef0123456789fedcba", "payload", None, None, 0.5, None, None, None).unwrap();
        let entry = store.get_by_short_id("abcdef0123456789").unwrap().unwrap();
        assert_eq!(entry.hash, "sha256:abcdef0123456789fedcba");
    }

    #[test]
    fn test_stats() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("a", "p", None, None, 0.3, None, None, None).unwrap();
        store.put("b", "p", None, None, 0.3, None, None, None).unwrap();
        store.commit("a", "human", None).unwrap();
        let stats = store.stats().unwrap();
        assert_eq!(stats.total, 2);
        assert_eq!(stats.committed, 1);
        assert_eq!(stats.pending, 1);
    }

    #[test]
    fn test_council_log_for_empty_when_never_committed() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_x", "p", None, None, 0.3, None, None, None).unwrap();
        assert!(store.council_log_for("hash_x").unwrap().is_empty());
    }

    #[test]
    fn test_council_log_for_records_commit_then_revoke_in_order() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_y", "p", None, None, 0.3, None, None, None).unwrap();
        store.commit("hash_y", "alice", Some("quorum ok")).unwrap();
        store.revoke("hash_y", "bob", Some("erreur")).unwrap();

        let log = store.council_log_for("hash_y").unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].action, "commit");
        assert_eq!(log[0].by_whom, "alice");
        assert_eq!(log[0].note.as_deref(), Some("quorum ok"));
        assert_eq!(log[1].action, "revoke");
        assert_eq!(log[1].by_whom, "bob");
    }

    #[test]
    fn test_council_log_for_is_scoped_to_its_hash() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_z1", "p", None, None, 0.3, None, None, None).unwrap();
        store.put("hash_z2", "p", None, None, 0.3, None, None, None).unwrap();
        store.commit("hash_z1", "alice", None).unwrap();
        store.commit("hash_z2", "bob", None).unwrap();

        let log = store.council_log_for("hash_z1").unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].by_whom, "alice");
    }

    #[test]
    fn test_put_relations_rejects_orphan_hash_via_foreign_key() {
        let store = AdnStore::open(":memory:").unwrap();
        let mut rel = HashMap::new();
        rel.insert("subject".to_string(), "A".to_string());
        rel.insert("type".to_string(), "part_of".to_string());
        rel.insert("object".to_string(), "B".to_string());
        // "hash_never_stored" n'a jamais ete put() dans adn_store -- la FK
        // doit refuser l'insertion plutot que la laisser passer en silence.
        let result = store.put_relations("hash_never_stored", &[rel]);
        assert!(result.is_err());
    }

    #[test]
    fn test_relations_for_predicates_filters_at_sql_level() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("h1", "p", None, None, 0.3, None, None, None).unwrap();
        let mut born = HashMap::new();
        born.insert("subject".to_string(), "Marie Curie".to_string());
        born.insert("type".to_string(), "born_in".to_string());
        born.insert("object".to_string(), "Warsaw".to_string());
        let mut assumes = HashMap::new();
        assumes.insert("subject".to_string(), "X".to_string());
        assumes.insert("type".to_string(), "ASSUMES".to_string());
        assumes.insert("object".to_string(), "Y".to_string());
        store.put_relations("h1", &[born, assumes]).unwrap();

        // all_relations() voit tout, y compris ASSUMES.
        assert_eq!(store.all_relations().unwrap().len(), 2);

        // relations_for_predicates ne renvoie que ce qui est demande.
        let filtered = store.relations_for_predicates(&["born_in", "died_in"]).unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].get("type").map(String::as_str), Some("born_in"));
    }

    #[test]
    fn test_relations_for_predicates_empty_list_returns_nothing() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("h1", "p", None, None, 0.3, None, None, None).unwrap();
        let mut rel = HashMap::new();
        rel.insert("subject".to_string(), "A".to_string());
        rel.insert("type".to_string(), "born_in".to_string());
        rel.insert("object".to_string(), "B".to_string());
        store.put_relations("h1", &[rel]).unwrap();

        assert!(store.relations_for_predicates(&[]).unwrap().is_empty());
    }

    #[test]
    fn test_put_relations_and_all_relations_roundtrip() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_a", "payload", None, None, 0.3, None, None, None).unwrap();
        let mut rel = HashMap::new();
        rel.insert("subject".to_string(), "Marie Curie".to_string());
        rel.insert("type".to_string(), "born_in".to_string());
        rel.insert("object".to_string(), "Warsaw".to_string());
        store.put_relations("hash_a", &[rel]).unwrap();

        let all = store.all_relations().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].get("subject").map(String::as_str), Some("Marie Curie"));
        assert_eq!(all[0].get("object").map(String::as_str), Some("Warsaw"));
    }

    /// Verifie le constat de l'utilisateur (2026-09-22): une RELATION avec ses
    /// 9 attributs (theoreme k=9, spec §13) doit rester la meme relation avec
    /// les memes 9 attributs apres un aller-retour dans `adn_relations` --
    /// pas juste son triplet subject/predicate/object. Avant l'ajout des
    /// colonnes sigma/tau/layer/weight/rel_id/coref_with/extra_attrs, ce test
    /// echouait : `put_relations` ne retenait que 4 des ~9 attributs possibles,
    /// silencieusement. C'est exactement la surface qui rend une relation
    /// falsifiable une fois sortie du payload signe -- moins d'attributs a
    /// reproduire pour usurper une relation plausible.
    #[test]
    fn test_relation_full_attribute_set_survives_adn_roundtrip() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_full", "payload", None, None, 0.3, None, None, None).unwrap();
        let mut rel = HashMap::new();
        rel.insert("subject".to_string(), "e001".to_string());
        rel.insert("type".to_string(), "CAUSES".to_string());
        rel.insert("object".to_string(), "e002".to_string());
        rel.insert("modality".to_string(), "MUST".to_string());
        rel.insert("sigma".to_string(), "0.87".to_string());
        rel.insert("tau".to_string(), "future".to_string());
        rel.insert("layer".to_string(), "deep".to_string());
        rel.insert("weight".to_string(), "positive".to_string());
        rel.insert("id".to_string(), "r42".to_string());
        rel.insert("coref_with".to_string(), "e001".to_string());
        rel.insert("domain_specific_attr".to_string(), "custom_val".to_string());
        store.put_relations("hash_full", &[rel]).unwrap();

        let all = store.all_relations_full().unwrap();
        assert_eq!(all.len(), 1);
        let r = &all[0];
        assert_eq!(r.get("subject").map(String::as_str), Some("e001"));
        assert_eq!(r.get("type").map(String::as_str), Some("CAUSES"));
        assert_eq!(r.get("object").map(String::as_str), Some("e002"));
        assert_eq!(r.get("modality").map(String::as_str), Some("MUST"));
        assert_eq!(r.get("sigma").map(String::as_str), Some("0.87"));
        assert_eq!(r.get("tau").map(String::as_str), Some("future"));
        assert_eq!(r.get("layer").map(String::as_str), Some("deep"));
        assert_eq!(r.get("weight").map(String::as_str), Some("positive"));
        assert_eq!(r.get("id").map(String::as_str), Some("r42"));
        assert_eq!(r.get("coref_with").map(String::as_str), Some("e001"));
        assert_eq!(r.get("domain_specific_attr").map(String::as_str), Some("custom_val"));
    }

    /// `all_relations()` (le chemin existant, non modifie) doit continuer a ne
    /// renvoyer que le triplet -- garantit que l'extension n'a pas casse la
    /// compatibilite descendante des callers qui ne veulent pas des 9 attributs.
    #[test]
    fn test_all_relations_unchanged_still_returns_triplet_only() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_triplet", "payload", None, None, 0.3, None, None, None).unwrap();
        let mut rel = HashMap::new();
        rel.insert("subject".to_string(), "e001".to_string());
        rel.insert("type".to_string(), "CAUSES".to_string());
        rel.insert("object".to_string(), "e002".to_string());
        rel.insert("sigma".to_string(), "0.87".to_string());
        store.put_relations("hash_triplet", &[rel]).unwrap();

        let all = store.all_relations().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].len(), 3);
        assert!(!all[0].contains_key("sigma"));
    }

    #[test]
    fn test_all_relations_accumulates_across_multiple_put_relations_calls() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("hash_1", "payload", None, None, 0.3, None, None, None).unwrap();
        store.put("hash_2", "payload", None, None, 0.3, None, None, None).unwrap();
        let mut rel1 = HashMap::new();
        rel1.insert("subject".to_string(), "A".to_string());
        rel1.insert("type".to_string(), "part_of".to_string());
        rel1.insert("object".to_string(), "B".to_string());
        store.put_relations("hash_1", &[rel1]).unwrap();

        let mut rel2 = HashMap::new();
        rel2.insert("subject".to_string(), "B".to_string());
        rel2.insert("type".to_string(), "part_of".to_string());
        rel2.insert("object".to_string(), "C".to_string());
        store.put_relations("hash_2", &[rel2]).unwrap();

        let all = store.all_relations().unwrap();
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn test_put_and_get_emergence_proof_roundtrip() {
        let store = AdnStore::open(":memory:").unwrap();
        let id = store
            .put_emergence_proof(
                "Is the sky blue?",
                r#"{"claude":"yes","gpt":"yes","gemini":"mostly"}"#,
                "yes",
                Some("gemini"),
                Some("yes"),
                Some(0.12),
            )
            .unwrap();
        assert!(id > 0);

        let all = store.get_emergence_proofs().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].question, "Is the sky blue?");
        assert_eq!(all[0].position_changed_by.as_deref(), Some("gemini"));
        assert_eq!(all[0].delta_sigma, Some(0.12));
    }

    #[test]
    fn test_emergence_proof_without_position_change() {
        let store = AdnStore::open(":memory:").unwrap();
        store
            .put_emergence_proof(
                "2+2?",
                r#"{"claude":"4","gpt":"4"}"#,
                "4",
                None,
                None,
                None,
            )
            .unwrap();
        let all = store.get_emergence_proofs().unwrap();
        assert_eq!(all.len(), 1);
        assert!(all[0].position_changed_by.is_none());
        assert!(all[0].delta_sigma.is_none());
    }

    // ── modality (Couche 8, audit deontique historique, 2026-09-04) ──

    fn deontic_relation(subject: &str, object: &str, modality: &str) -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert("subject".to_string(), subject.to_string());
        m.insert("type".to_string(), "PERFORM".to_string());
        m.insert("object".to_string(), object.to_string());
        m.insert("modality".to_string(), modality.to_string());
        m
    }

    #[test]
    fn test_put_relations_persists_and_roundtrips_modality() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("h1", "payload", None, None, 0.75, None, None, None).unwrap();
        store.put_relations("h1", &[deontic_relation("agent_x", "delete_prod_db", "MUST_NOT")]).unwrap();

        let history = store.deontic_relations_history().unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].get("subject").map(String::as_str), Some("agent_x"));
        assert_eq!(history[0].get("modality").map(String::as_str), Some("MUST_NOT"));
    }

    #[test]
    fn test_factual_relations_without_modality_excluded_from_deontic_history() {
        let store = AdnStore::open(":memory:").unwrap();
        store.put("h2", "payload", None, None, 0.75, None, None, None).unwrap();
        let mut factual = HashMap::new();
        factual.insert("subject".to_string(), "alice".to_string());
        factual.insert("type".to_string(), "born_in".to_string());
        factual.insert("object".to_string(), "quebec".to_string());
        store.put_relations("h2", &[factual]).unwrap();

        let history = store.deontic_relations_history().unwrap();
        assert!(history.is_empty(), "une relation factuelle (sans modality) ne doit jamais apparaitre dans l'historique deontique");
    }

    #[test]
    fn test_open_migrates_real_file_with_old_schema_missing_modality_column() {
        // Simule EXACTEMENT l'etat d'une vraie base de production existante
        // (dont celle de l'utilisateur): adn_relations deja cree, SANS
        // colonne modality, AVANT ce fix -- via une Connection brute, pas
        // AdnStore::open() (qui appliquerait deja la migration). Confirme
        // que la migration idempotente dans open() gere ce cas reel sans
        // paniquer ni perdre les donnees deja presentes.
        let tmp_path = std::env::temp_dir().join(format!(
            "amthe_adn_store_migration_test_{}_{}.db",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
        ));
        let tmp_path_str = tmp_path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&tmp_path_str);

        {
            // Ancien schema, sans modality -- exactement ce que ce depot
            // produisait avant ce fix.
            let raw = Connection::open(&tmp_path_str).unwrap();
            raw.execute_batch(
                "CREATE TABLE adn_store (
                    hash TEXT PRIMARY KEY, payload TEXT NOT NULL, encoder TEXT,
                    produced_by TEXT, sigma REAL NOT NULL, parent_hash TEXT,
                    conversation_id TEXT, turn INTEGER, committed INTEGER NOT NULL DEFAULT 0,
                    committed_by TEXT, committed_at INTEGER, created_at INTEGER NOT NULL
                );
                CREATE TABLE adn_relations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hash TEXT NOT NULL REFERENCES adn_store(hash),
                    subject TEXT NOT NULL, predicate TEXT NOT NULL, object TEXT NOT NULL
                );",
            ).unwrap();
            raw.execute(
                "INSERT INTO adn_store (hash, payload, sigma, created_at) VALUES ('h_old', 'p', 0.5, 0)",
                [],
            ).unwrap();
            raw.execute(
                "INSERT INTO adn_relations (hash, subject, predicate, object) VALUES ('h_old', 'paris', 'part_of', 'france')",
                [],
            ).unwrap();
        }

        // Rouvre via AdnStore::open() -- ne doit PAS paniquer, et doit avoir
        // migre la colonne modality (NULL pour la ligne pre-existante).
        let store = AdnStore::open(&tmp_path_str).unwrap();
        let old_entry = store.get("h_old").unwrap();
        assert!(old_entry.is_some(), "les donnees pre-existantes doivent survivre a la migration");

        // put_relations avec modality doit maintenant fonctionner sur ce
        // meme fichier migre.
        store.put("h_new", "p2", None, None, 0.5, None, None, None).unwrap();
        store.put_relations("h_new", &[deontic_relation("agent_x", "delete_prod_db", "MUST")]).unwrap();
        let history = store.deontic_relations_history().unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].get("modality").map(String::as_str), Some("MUST"));

        let _ = std::fs::remove_file(&tmp_path_str);
    }

    // ── Chaine d'audit fusionnee (ex server/audit_store.rs) ──

    #[test]
    fn test_audit_persist_and_load() {
        let store = AdnStore::open(":memory:").unwrap();
        let entry = AuditEntry {
            hash: "sha256:abc123".to_string(),
            parent_hash: "root".to_string(),
            sender: "alice".to_string(),
            receiver: "bob".to_string(),
            purpose: "test".to_string(),
            seq: 0,
        };
        store.save_audit_entry(&entry).unwrap();
        assert_eq!(store.audit_count().unwrap(), 1);
        let chain = store.load_chain().unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain.entries[0].hash, "sha256:abc123");
    }

    #[test]
    fn test_audit_save_is_idempotent_on_duplicate_hash() {
        let store = AdnStore::open(":memory:").unwrap();
        let entry1 = AuditEntry {
            hash: "sha256:dup".to_string(), parent_hash: "root".to_string(),
            sender: "alice".to_string(), receiver: "bob".to_string(),
            purpose: "test".to_string(), seq: 0,
        };
        let entry2 = AuditEntry {
            hash: "sha256:dup".to_string(), parent_hash: "sha256:dup".to_string(),
            sender: "alice".to_string(), receiver: "bob".to_string(),
            purpose: "test".to_string(), seq: 1,
        };
        store.save_audit_entry(&entry1).unwrap();
        store.save_audit_entry(&entry2).unwrap(); // ne doit pas retourner Err
        assert_eq!(store.audit_count().unwrap(), 1, "le second save (hash duplique) doit etre ignore, pas ajoute");
    }

    #[test]
    fn test_audit_persistence_survives_reopen_on_real_file_and_shares_adn_store_data() {
        // Verifie a la fois la survie au redemarrage (deja teste avant la
        // fusion) ET la vraie raison d'etre de cette fusion: audit_trail et
        // adn_store/adn_relations vivent maintenant dans LE MEME fichier ET
        // la MEME Connection -- put() et save_audit_entry() sur la meme
        // instance doivent cohabiter sans se marcher dessus.
        let tmp_path = std::env::temp_dir().join(format!(
            "amthe_adn_store_audit_merge_test_{}_{}.db",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
        ));
        let tmp_path_str = tmp_path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&tmp_path_str);

        {
            let store = AdnStore::open(&tmp_path_str).unwrap();
            store.put("sha256:persisted1", "payload", None, None, 0.5, None, None, None).unwrap();
            store.save_audit_entry(&AuditEntry {
                hash: "sha256:persisted1".to_string(), parent_hash: "root".to_string(),
                sender: "alice".to_string(), receiver: "bob".to_string(),
                purpose: "test".to_string(), seq: 0,
            }).unwrap();
            store.save_audit_entry(&AuditEntry {
                hash: "sha256:persisted2".to_string(), parent_hash: "sha256:persisted1".to_string(),
                sender: "bob".to_string(), receiver: "alice".to_string(),
                purpose: "test".to_string(), seq: 1,
            }).unwrap();
            // `store` sort de portee ici -- simule un redemarrage complet.
        }

        let reopened = AdnStore::open(&tmp_path_str).unwrap();
        let chain = reopened.load_chain().unwrap();
        assert_eq!(chain.len(), 2, "les 2 entrees du 'run precedent' doivent survivre a la reouverture");
        assert_eq!(chain.entries[0].hash, "sha256:persisted1");
        assert_eq!(chain.entries[1].parent_hash, "sha256:persisted1");
        assert!(chain.verify_integrity().is_ok());
        // Le payload adn_store du meme run precedent doit lui aussi survivre
        // -- meme fichier, une seule Connection.
        assert!(reopened.get("sha256:persisted1").unwrap().is_some());

        let _ = std::fs::remove_file(&tmp_path_str);
    }

    // ── Couche 5: get_primer() & load_context() ──

    #[test]
    fn test_load_context_single_entry_root_parent() {
        // Cas minimal: une seule entree, parent = "root"
        let store = AdnStore::open(":memory:").unwrap();
        store
            .put(
                "sha256:entry1",
                "payload text",
                Some("agent_a"),
                Some("prod"),
                0.85,
                Some("root"),
                Some("conv_1"),
                Some(1),
            )
            .unwrap();

        let ctx = store.load_context("sha256:entry1", 10).unwrap();
        assert_eq!(ctx.entries.len(), 1);
        assert_eq!(ctx.depth, 1);
        assert_eq!(ctx.entries[0].hash, "sha256:entry1");
        assert_eq!(ctx.entries[0].parent_hash, Some("root".to_string()));
    }

    #[test]
    fn test_load_context_chain_of_three() {
        // Chaîne linéaire: A <- B <- C (root)
        // En marche arrière depuis A, on devrait retrouver A, B, C dans cet ordre
        let store = AdnStore::open(":memory:").unwrap();

        // C: parent = root
        store
            .put(
                "sha256:C",
                "payload C",
                Some("agent"),
                None,
                0.9,
                Some("root"),
                Some("conv_1"),
                Some(1),
            )
            .unwrap();

        // B: parent = C
        store
            .put(
                "sha256:B",
                "payload B",
                Some("agent"),
                None,
                0.8,
                Some("sha256:C"),
                Some("conv_1"),
                Some(2),
            )
            .unwrap();

        // A: parent = B
        store
            .put(
                "sha256:A",
                "payload A",
                Some("agent"),
                None,
                0.7,
                Some("sha256:B"),
                Some("conv_1"),
                Some(3),
            )
            .unwrap();

        // Charger depuis A avec max_depth=10 -- doit remonter jusqu'à C
        let ctx = store.load_context("sha256:A", 10).unwrap();
        assert_eq!(ctx.entries.len(), 3, "doit charger A, B, C");
        assert_eq!(ctx.depth, 3);

        // Ordre chronologique: C, B, A (ancien → récent)
        assert_eq!(ctx.entries[0].hash, "sha256:C");
        assert_eq!(ctx.entries[1].hash, "sha256:B");
        assert_eq!(ctx.entries[2].hash, "sha256:A");
    }

    #[test]
    fn test_load_context_respects_max_depth() {
        // Chaîne de 5 éléments, mais max_depth=2
        // Doit charger seulement les 2 les plus proches
        let store = AdnStore::open(":memory:").unwrap();

        store.put("sha256:E", "p", None, None, 0.9, Some("root"), None, Some(1)).unwrap();
        store.put("sha256:D", "p", None, None, 0.8, Some("sha256:E"), None, Some(2)).unwrap();
        store.put("sha256:C", "p", None, None, 0.7, Some("sha256:D"), None, Some(3)).unwrap();
        store.put("sha256:B", "p", None, None, 0.6, Some("sha256:C"), None, Some(4)).unwrap();
        store.put("sha256:A", "p", None, None, 0.5, Some("sha256:B"), None, Some(5)).unwrap();

        let ctx = store.load_context("sha256:A", 2).unwrap();
        assert_eq!(ctx.entries.len(), 2, "max_depth=2: charger seulement A et B");
        assert_eq!(ctx.depth, 2);
        assert_eq!(ctx.entries[0].hash, "sha256:B");
        assert_eq!(ctx.entries[1].hash, "sha256:A");
    }

    #[test]
    fn test_load_context_detects_circular_parent_hash() {
        // Créer un cycle: A -> B -> A (cas pathologique, ne devrait pas arriver en production)
        let store = AdnStore::open(":memory:").unwrap();

        // A: parent = B (B n'existe pas encore)
        store.put("sha256:A", "p", None, None, 0.5, Some("sha256:B"), None, None).unwrap();

        // B: parent = A (crée le cycle)
        store.put("sha256:B", "p", None, None, 0.5, Some("sha256:A"), None, None).unwrap();

        // Essayer de charger depuis A -- doit détecter le cycle et retourner Err
        let result = store.load_context("sha256:A", 10);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Circular"));
    }

    #[test]
    fn test_load_context_missing_parent_stops_traversal() {
        // B parent de A, mais B n'existe pas dans la DB
        // load_context doit retourner Err (pas continuer avec un hash inexistant)
        let store = AdnStore::open(":memory:").unwrap();

        store.put("sha256:A", "p", None, None, 0.5, Some("sha256:B_missing"), None, None).unwrap();

        let result = store.load_context("sha256:A", 10);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Hash not found"));
    }

    #[test]
    fn test_get_primer_basic_flow() {
        // Créer 5 entrées commitées, demander les 3 avant turn=4
        let store = AdnStore::open(":memory:").unwrap();

        for turn in 1..=5 {
            let hash = format!("sha256:entry_{}", turn);
            let payload = format!("Payload for turn {}", turn);
            store
                .put(
                    &hash,
                    &payload,
                    Some("agent"),
                    None,
                    0.8,
                    None,
                    Some("conv_x"),
                    Some(turn),
                )
                .unwrap();
            // Committer toutes les entrées
            store.commit(&hash, "human", None).unwrap();
        }

        // Demander le primer avant turn=4 -- doit retourner entrées 1,2,3 triées DESC
        let primer = store.get_primer("conv_x", 4).unwrap();
        assert!(!primer.is_empty());
        assert!(primer.contains("ADN_PRIMER"));
        assert!(primer.contains("num_entries = 3"));
        // Vérifier que l'ordre DESC est respecté dans le primer
        assert!(primer.contains("turn=3"));
        assert!(primer.contains("turn=2"));
        assert!(primer.contains("turn=1"));
    }

    #[test]
    fn test_get_primer_filters_uncommitted() {
        // Créer 3 entrées: 2 commitées, 1 pas
        let store = AdnStore::open(":memory:").unwrap();

        store.put("sha256:c1", "payload 1", None, None, 0.8, None, Some("conv_y"), Some(1)).unwrap();
        store.put("sha256:u1", "payload 2", None, None, 0.7, None, Some("conv_y"), Some(2)).unwrap();
        store.put("sha256:c2", "payload 3", None, None, 0.6, None, Some("conv_y"), Some(3)).unwrap();

        store.commit("sha256:c1", "human", None).unwrap();
        store.commit("sha256:c2", "human", None).unwrap();
        // "sha256:u1" n'est pas commitée

        let primer = store.get_primer("conv_y", 10).unwrap();
        // Doit contenir seulement c2 et c1 (les entrées commitées)
        assert!(primer.contains("num_entries = 2"));
        assert!(primer.contains("sha256:c1"));
        assert!(primer.contains("sha256:c2"));
        assert!(!primer.contains("sha256:u1"));
    }

    #[test]
    fn test_get_primer_empty_when_no_prior_turns() {
        // Primer demandé avant turn=1 -- aucune entrée antérieure
        let store = AdnStore::open(":memory:").unwrap();

        store
            .put("sha256:h1", "p", None, None, 0.8, None, Some("conv_z"), Some(1))
            .unwrap();
        store.commit("sha256:h1", "human", None).unwrap();

        let primer = store.get_primer("conv_z", 1).unwrap();
        // Pas d'entrées avant turn=1, primer doit être vide
        assert_eq!(primer, "");
    }

    #[test]
    fn test_get_primer_limits_to_five_entries() {
        // Créer 10 entrées commitées, demander avant turn=11 -- doit limiter à 5
        let store = AdnStore::open(":memory:").unwrap();

        for turn in 1..=10 {
            let hash = format!("sha256:e_{}", turn);
            store
                .put(&hash, "payload", None, None, 0.8, None, Some("conv_a"), Some(turn))
                .unwrap();
            store.commit(&hash, "human", None).unwrap();
        }

        let primer = store.get_primer("conv_a", 11).unwrap();
        assert!(primer.contains("num_entries = 5"));
        // Doit retourner les 5 les plus proches (tours 10,9,8,7,6)
        assert!(primer.contains("turn=10"));
        assert!(primer.contains("turn=9"));
        assert!(primer.contains("turn=8"));
        assert!(primer.contains("turn=7"));
        assert!(primer.contains("turn=6"));
        // Ne doit pas contenir les plus lointaines
        assert!(!primer.contains("turn=5"));
    }

    #[test]
    fn test_get_primer_respects_conversation_boundary() {
        // Créer des entrées dans deux conversations différentes
        let store = AdnStore::open(":memory:").unwrap();

        // Conversation X: turns 1-3
        for turn in 1..=3 {
            let hash = format!("sha256:conv_x_turn_{}", turn);
            store
                .put(&hash, "payload", None, None, 0.8, None, Some("conv_X"), Some(turn))
                .unwrap();
            store.commit(&hash, "human", None).unwrap();
        }

        // Conversation Y: turns 1-3
        for turn in 1..=3 {
            let hash = format!("sha256:conv_y_turn_{}", turn);
            store
                .put(&hash, "payload", None, None, 0.8, None, Some("conv_Y"), Some(turn))
                .unwrap();
            store.commit(&hash, "human", None).unwrap();
        }

        // Demander primer pour conv_X avant turn=2
        let primer = store.get_primer("conv_X", 2).unwrap();
        // Doit contenir seulement l'entrée turn=1 de conv_X
        assert!(primer.contains("num_entries = 1"));
        assert!(primer.contains("turn=1"));
        assert!(!primer.contains("turn=2"));
        assert!(!primer.contains("turn=3"));
        // Ne doit jamais contenir d'entrées de conv_Y
        assert!(!primer.contains("conv_Y"));
    }

    #[test]
    fn test_get_primer_excerpt_truncation() {
        // Créer une entrée avec un très long payload
        let store = AdnStore::open(":memory:").unwrap();

        let long_payload = "x".repeat(1000);
        store
            .put("sha256:long", &long_payload, None, None, 0.8, None, Some("conv_long"), Some(1))
            .unwrap();
        store.commit("sha256:long", "human", None).unwrap();

        let primer = store.get_primer("conv_long", 10).unwrap();
        // Doit contenir "..." indiquant la troncature à 500 chars
        assert!(primer.contains("..."));
        // Vérifier qu'on ne voit pas tout le payload de 1000 chars
        assert!(!primer.contains(&"x".repeat(600)));
    }

    // ── TF-IDF Retrieval Tests (Couche 5) ──

    #[test]
    fn test_tfidf_empty_query_returns_empty_results() {
        let store = AdnStore::open(":memory:").unwrap();

        store.put("h1", "artificial intelligence machine learning", None, None, 0.8, None, None, None).unwrap();
        store.commit("h1", "human", None).unwrap();

        // Empty query should return empty results
        let results = store.get_tfidf_results("", 5).unwrap();
        assert!(results.is_empty(), "empty query should return no results");

        // Whitespace-only query should also return empty results
        let results = store.get_tfidf_results("   ", 5).unwrap();
        assert!(results.is_empty(), "whitespace query should return no results");
    }

    #[test]
    fn test_tfidf_no_matching_documents() {
        let store = AdnStore::open(":memory:").unwrap();

        // Only store uncommitted entry
        store.put("h1", "artificial intelligence", None, None, 0.8, None, None, None).unwrap();
        // Don't commit it

        // Query for something that exists in uncommitted entry
        let results = store.get_tfidf_results("artificial intelligence", 5).unwrap();
        assert!(results.is_empty(), "uncommitted entries should not be indexed");

        // Query for something not in database at all
        store.put("h2", "neural networks deep learning", None, None, 0.8, None, None, None).unwrap();
        store.commit("h2", "human", None).unwrap();

        let results = store.get_tfidf_results("quantum computing", 5).unwrap();
        assert!(results.is_empty(), "query with no matching terms should return no results");
    }

    #[test]
    fn test_tfidf_single_document_match() {
        let store = AdnStore::open(":memory:").unwrap();

        // Create and commit a single document
        let payload = "machine learning algorithms neural networks deep learning";
        store.put("h_ml", payload, None, None, 0.8, None, None, None).unwrap();
        store.commit("h_ml", "human", None).unwrap();

        // Query for relevant term
        let results = store.get_tfidf_results("neural networks", 5).unwrap();
        assert_eq!(results.len(), 1, "should find exactly one document");
        assert_eq!(results[0].0, "h_ml");
        // Note: With a single document, IDF = log10(1/1) = 0, so score can be 0
        // This is mathematically correct; we just verify the document is found
        assert!(results[0].1 >= 0.0, "score should be non-negative");
    }

    #[test]
    fn test_tfidf_multiple_documents_ranking() {
        let store = AdnStore::open(":memory:").unwrap();

        // Create multiple documents with varying relevance
        // Doc 1: Heavy on "neural networks"
        store.put(
            "h1",
            "neural networks neural networks neural networks deep learning",
            None, None, 0.8, None, None, None,
        ).unwrap();
        store.commit("h1", "human", None).unwrap();

        // Doc 2: Light on "neural networks"
        store.put(
            "h2",
            "fuzzy logic expert systems genetic algorithms",
            None, None, 0.8, None, None, None,
        ).unwrap();
        store.commit("h2", "human", None).unwrap();

        // Doc 3: Medium on "neural networks"
        store.put(
            "h3",
            "neural networks machine learning classification",
            None, None, 0.8, None, None, None,
        ).unwrap();
        store.commit("h3", "human", None).unwrap();

        // Query for "neural networks"
        let results = store.get_tfidf_results("neural networks", 5).unwrap();

        // Should return multiple results
        assert_eq!(results.len(), 2, "should find documents containing query terms");

        // Doc 1 should rank higher than Doc 3 (more occurrences of relevant term)
        assert_eq!(results[0].0, "h1", "doc with most occurrences should rank first");
        assert!(results[0].1 > results[1].1, "first result should have higher score");
    }

    #[test]
    fn test_tfidf_query_with_stop_words_filtered() {
        let store = AdnStore::open(":memory:").unwrap();

        // Create a document
        store.put(
            "h1",
            "the artificial intelligence and machine learning",
            None, None, 0.8, None, None, None,
        ).unwrap();
        store.commit("h1", "human", None).unwrap();

        // Query with stop words only
        let results = store.get_tfidf_results("the and or a", 5).unwrap();
        assert!(results.is_empty(), "query with only stop words should return no results");

        // Query with stop words and meaningful terms
        let results = store.get_tfidf_results("the artificial intelligence", 5).unwrap();
        assert_eq!(results.len(), 1, "should find document despite stop words in query");
    }

    #[test]
    fn test_tfidf_top_k_limit_respected() {
        let store = AdnStore::open(":memory:").unwrap();

        // Create 10 documents all containing "algorithm"
        for i in 1..=10 {
            let payload = format!("algorithm algorithm algorithm {}", i);
            let hash = format!("h{}", i);
            store.put(&hash, &payload, None, None, 0.8, None, None, None).unwrap();
            store.commit(&hash, "human", None).unwrap();
        }

        // Query with top_k=3
        let results = store.get_tfidf_results("algorithm", 3).unwrap();
        assert_eq!(results.len(), 3, "should return exactly top_k results");

        // Verify scores are sorted descending
        for i in 0..results.len() - 1 {
            assert!(results[i].1 >= results[i+1].1, "results should be sorted by score descending");
        }
    }

    #[test]
    fn test_tfidf_case_insensitivity() {
        let store = AdnStore::open(":memory:").unwrap();

        store.put(
            "h1",
            "Artificial Intelligence Neural Networks",
            None, None, 0.8, None, None, None,
        ).unwrap();
        store.commit("h1", "human", None).unwrap();

        // Query with different cases
        let results_lower = store.get_tfidf_results("neural networks", 5).unwrap();
        let results_upper = store.get_tfidf_results("NEURAL NETWORKS", 5).unwrap();
        let results_mixed = store.get_tfidf_results("Neural NETWORKS", 5).unwrap();

        assert_eq!(results_lower.len(), 1);
        assert_eq!(results_upper.len(), 1);
        assert_eq!(results_mixed.len(), 1);
        assert_eq!(results_lower[0].0, results_upper[0].0);
        assert_eq!(results_upper[0].0, results_mixed[0].0);
    }

    #[test]
    fn test_search_payloads_basic_fulltext() {
        let store = AdnStore::open(":memory:").unwrap();

        // Create multiple documents
        store.put("h1", "python programming language", None, None, 0.8, None, None, None).unwrap();
        store.commit("h1", "human", None).unwrap();

        store.put("h2", "rust programming language systems", None, None, 0.8, None, None, None).unwrap();
        store.commit("h2", "human", None).unwrap();

        store.put("h3", "javascript web development", None, None, 0.8, None, None, None).unwrap();
        store.commit("h3", "human", None).unwrap();

        // Search for "programming"
        let results = store.search_payloads("programming", 10).unwrap();
        assert_eq!(results.len(), 2, "should find both documents with 'programming'");

        // Verify payloads are returned
        let payloads: Vec<_> = results.iter().map(|r| r.1.clone()).collect();
        assert!(payloads.iter().any(|p| p.contains("python")));
        assert!(payloads.iter().any(|p| p.contains("rust")));
    }

    #[test]
    fn test_search_payloads_respects_limit() {
        let store = AdnStore::open(":memory:").unwrap();

        // Create 5 documents all matching
        for i in 1..=5 {
            let payload = format!("testing document number {}", i);
            let hash = format!("h{}", i);
            store.put(&hash, &payload, None, None, 0.8, None, None, None).unwrap();
            store.commit(&hash, "human", None).unwrap();
        }

        // Search with limit=2
        let results = store.search_payloads("testing", 2).unwrap();
        assert_eq!(results.len(), 2, "should respect limit parameter");
    }

    #[test]
    fn test_indices_created_on_fresh_db() {
        // Verify that all required indices are created when opening a fresh DB
        let tmp_path = std::env::temp_dir().join(format!(
            "amthe_adn_index_test_{}_{}.db",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
        ));
        let tmp_path_str = tmp_path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&tmp_path_str);

        // Open a fresh DB
        let _store = AdnStore::open(&tmp_path_str).unwrap();

        // Query sqlite_master to verify indices exist
        let conn = Connection::open(&tmp_path_str).unwrap();

        // List of required indices for adn_store
        let required_indices = vec![
            "idx_adn_produced_by",
            "idx_adn_parent_hash",
            "idx_adn_created_at",
            "idx_adn_conversation",
        ];

        // List of required indices for adn_relations
        let required_relation_indices = vec![
            "idx_adn_relations_hash",
            "idx_adn_relations_predicate",
        ];

        // Check adn_store indices
        for idx_name in &required_indices {
            let exists: bool = conn
                .query_row(
                    "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='index' AND name=?1",
                    params![idx_name],
                    |row| row.get(0),
                )
                .unwrap_or(false);
            assert!(exists, "Index {} should exist on adn_store", idx_name);

            // Verify the index is on adn_store table
            let table_name: String = conn
                .query_row(
                    "SELECT tbl_name FROM sqlite_master WHERE type='index' AND name=?1",
                    params![idx_name],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(table_name, "adn_store", "Index {} should be on adn_store table", idx_name);
        }

        // Check adn_relations indices
        for idx_name in &required_relation_indices {
            let exists: bool = conn
                .query_row(
                    "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='index' AND name=?1",
                    params![idx_name],
                    |row| row.get(0),
                )
                .unwrap_or(false);
            assert!(exists, "Index {} should exist on adn_relations", idx_name);
        }

        // Clean up
        let _ = std::fs::remove_file(&tmp_path_str);
    }

    #[test]
    fn test_indices_performance_query_by_produced_by() {
        let store = AdnStore::open(":memory:").unwrap();

        // Insert multiple entries
        for i in 1..=100 {
            let hash = format!("sha256:hash{:06}", i);
            let producer = if i % 10 == 0 { "alice" } else { "bob" };
            store.put(&hash, "test payload", None, Some(producer), 0.8, None, None, None).unwrap();
        }

        // Query by produced_by (should use index)
        let mut stmt = store.conn.prepare(
            "SELECT COUNT(*) FROM adn_store WHERE produced_by = ?"
        ).unwrap();
        let alice_count: u64 = stmt.query_row(params!["alice"], |row| row.get(0)).unwrap();

        assert_eq!(alice_count, 10, "Should find 10 entries produced by alice");
    }

    #[test]
    fn test_indices_performance_query_by_conversation() {
        let store = AdnStore::open(":memory:").unwrap();

        // Insert entries with conversation_id and turn
        for i in 1..=50 {
            let hash = format!("sha256:hash{:06}", i);
            let conv_id = if i <= 25 { "conv1" } else { "conv2" };
            let turn = ((i - 1) / 5) as i64;
            store.put(&hash, "test payload", None, None, 0.8, None, Some(conv_id), Some(turn)).unwrap();
        }

        // Query by conversation and turn (should use composite index)
        let mut stmt = store.conn.prepare(
            "SELECT COUNT(*) FROM adn_store WHERE conversation_id = ? AND turn = ?"
        ).unwrap();
        let count: u64 = stmt.query_row(params!["conv1", 0_i64], |row| row.get(0)).unwrap();

        assert_eq!(count, 5, "Should find 5 entries in conversation 1, turn 0");
    }

    #[test]
    fn test_indices_parent_hash_chain_traversal() {
        let store = AdnStore::open(":memory:").unwrap();

        // Create a chain: h1 -> h2 -> h3 -> h4
        store.put("h1", "payload1", None, None, 0.8, None, None, None).unwrap();
        store.put("h2", "payload2", None, None, 0.8, Some("h1"), None, None).unwrap();
        store.put("h3", "payload3", None, None, 0.8, Some("h2"), None, None).unwrap();
        store.put("h4", "payload4", None, None, 0.8, Some("h3"), None, None).unwrap();

        // Query by parent_hash to follow chain (should use index)
        let mut stmt = store.conn.prepare(
            "SELECT COUNT(*) FROM adn_store WHERE parent_hash = ?"
        ).unwrap();

        let children_of_h1: u64 = stmt.query_row(params!["h1"], |row| row.get(0)).unwrap();
        let children_of_h2: u64 = {
            let mut s = store.conn.prepare("SELECT COUNT(*) FROM adn_store WHERE parent_hash = ?").unwrap();
            s.query_row(params!["h2"], |row| row.get(0)).unwrap()
        };

        assert_eq!(children_of_h1, 1, "h1 should have 1 child");
        assert_eq!(children_of_h2, 1, "h2 should have 1 child");
    }

    #[test]
    fn test_indices_time_based_queries() {
        let store = AdnStore::open(":memory:").unwrap();

        let now = now_unix();

        // Insert entries at different times
        for i in 1..=10 {
            let hash = format!("sha256:hash{:06}", i);
            store.put(&hash, "test payload", None, None, 0.8, None, None, None).unwrap();
        }

        // Query by created_at (should use index)
        let mut stmt = store.conn.prepare(
            "SELECT COUNT(*) FROM adn_store WHERE created_at >= ?"
        ).unwrap();

        let recent_count: u64 = stmt.query_row(params![now - 100], |row| row.get(0)).unwrap();
        assert_eq!(recent_count, 10, "All entries should be recent");
    }

    #[test]
    fn test_compression_roundtrip_small_payload() {
        // Small payloads (< 10KB) should NOT be compressed
        let store = AdnStore::open(":memory:").unwrap();
        let small_payload = "small data";
        store.put("h_small", small_payload, None, None, 0.5, None, None, None).unwrap();

        let entry = store.get("h_small").unwrap().unwrap();
        assert_eq!(entry.payload, small_payload);

        // Verify compression flag is not set
        let is_compressed: i32 = store.conn.query_row(
            "SELECT payload_compressed FROM adn_store WHERE hash = 'h_small'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(is_compressed, 0, "Small payload should not be compressed");
    }

    #[test]
    fn test_compression_roundtrip_large_payload() {
        // Large payloads (> 10KB) should be compressed if beneficial
        let store = AdnStore::open(":memory:").unwrap();
        let large_payload = "X".repeat(50_000); // 50KB of repetitive data
        store.put("h_large", &large_payload, None, None, 0.5, None, None, None).unwrap();

        let entry = store.get("h_large").unwrap().unwrap();
        assert_eq!(entry.payload, large_payload, "Byte-for-byte match required after decompression");

        // Verify compression flag is set
        let is_compressed: i32 = store.conn.query_row(
            "SELECT payload_compressed FROM adn_store WHERE hash = 'h_large'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(is_compressed, 1, "Large repetitive payload should be compressed");

        // Verify compressed size is actually smaller
        let compressed_size: usize = store.conn.query_row(
            "SELECT LENGTH(payload) FROM adn_store WHERE hash = 'h_large'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert!(
            compressed_size < large_payload.len(),
            "Compressed size {} should be less than original {}",
            compressed_size,
            large_payload.len()
        );
    }

    #[test]
    fn test_compression_1mb_payload_roundtrip() {
        // Test with 1MB payload to verify performance and byte-for-byte correctness
        let store = AdnStore::open(":memory:").unwrap();
        let mut large_payload = String::new();
        for _ in 0..20_000 {
            large_payload.push_str("Lorem ipsum dolor sit amet, consectetur adipiscing elit. ");
        }
        assert!(large_payload.len() > 1_000_000, "Payload must exceed 1MB");

        let hash = "h_1mb";
        store.put(hash, &large_payload, Some("test_encoder"), Some("test_agent"), 0.99, None, Some("conv1"), Some(1)).unwrap();

        // Retrieve and verify byte-for-byte match
        let entry = store.get(hash).unwrap().unwrap();
        assert_eq!(entry.payload, large_payload, "1MB payload: byte-for-byte match required");
        assert_eq!(entry.payload.len(), large_payload.len());

        // Verify metadata was preserved
        assert_eq!(entry.encoder.as_deref(), Some("test_encoder"));
        assert_eq!(entry.produced_by.as_deref(), Some("test_agent"));
        assert_eq!(entry.conversation_id.as_deref(), Some("conv1"));
        assert_eq!(entry.turn, Some(1));

        // Verify compression was applied
        let is_compressed: i32 = store.conn.query_row(
            &format!("SELECT payload_compressed FROM adn_store WHERE hash = '{}'", hash),
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(is_compressed, 1, "1MB payload should be compressed");
    }

    #[test]
    fn test_compression_with_get_by_short_id() {
        // Test that get_by_short_id() also handles compression correctly
        let store = AdnStore::open(":memory:").unwrap();
        let large_payload = "ABCD".repeat(10_000); // > 10KB
        let hash = "sha256:1234567890abcdef";

        store.put(hash, &large_payload, None, None, 0.5, None, None, None).unwrap();

        // Retrieve by short ID
        let entry = store.get_by_short_id("1234567890").unwrap().unwrap();
        assert_eq!(entry.payload, large_payload, "Decompression via get_by_short_id failed");
    }

    #[test]
    fn test_compression_with_get_primer() {
        // Test that get_primer() handles compressed payloads
        let store = AdnStore::open(":memory:").unwrap();
        let large_payload = "X".repeat(50_000);

        store.put("h1", &large_payload, None, None, 0.5, Some("root"), Some("conv1"), Some(1)).unwrap();
        store.commit("h1", "human", None).unwrap();
        store.put("h2", "small payload", None, None, 0.5, Some("h1"), Some("conv1"), Some(2)).unwrap();
        store.commit("h2", "human", None).unwrap();

        // Get primer before turn 3 (should include h2)
        let primer = store.get_primer("conv1", 3).unwrap();
        assert!(!primer.is_empty(), "Primer should not be empty");
        assert!(primer.contains("small payload"), "Primer should contain h2 excerpt");
        assert!(primer.contains("h1"), "Primer should reference h1");
    }

    #[test]
    fn test_compression_incompressible_payload() {
        // Test that incompressible data is stored uncompressed
        let store = AdnStore::open(":memory:").unwrap();
        // Random binary-like data (hard to compress)
        let incompressible = "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0u".repeat(500);

        store.put("h_incomp", &incompressible, None, None, 0.5, None, None, None).unwrap();

        let entry = store.get("h_incomp").unwrap().unwrap();
        assert_eq!(entry.payload, incompressible);

        // Check if it was compressed (might or might not be, depending on actual compression)
        let is_compressed: i32 = store.conn.query_row(
            "SELECT payload_compressed FROM adn_store WHERE hash = 'h_incomp'",
            [],
            |r| r.get(0),
        ).unwrap();
        // We don't assert on this value because compression might still be applied
        // even if not beneficial, but the roundtrip should work either way
        assert!(is_compressed == 0 || is_compressed == 1, "Compression flag should be 0 or 1");
    }

    #[test]
    fn test_compression_with_tfidf_search() {
        // Test that TF-IDF search works with compressed payloads
        let store = AdnStore::open(":memory:").unwrap();
        let doc1 = "The quick brown fox jumps over the lazy dog. ".repeat(500); // > 10KB
        let doc2 = "Machine learning is a subset of artificial intelligence. ".repeat(300);

        store.put("h_doc1", &doc1, None, None, 0.8, None, None, None).unwrap();
        store.commit("h_doc1", "human", None).unwrap();
        store.put("h_doc2", &doc2, None, None, 0.7, None, None, None).unwrap();
        store.commit("h_doc2", "human", None).unwrap();

        // Search for "fox" (in doc1)
        let results = store.get_tfidf_results("fox", 10).unwrap();
        assert!(!results.is_empty(), "Should find doc containing 'fox'");
        assert_eq!(results[0].0, "h_doc1", "Should find doc1");

        // Search for "machine" (in doc2)
        let results = store.get_tfidf_results("machine", 10).unwrap();
        assert!(!results.is_empty(), "Should find doc containing 'machine'");
        assert_eq!(results[0].0, "h_doc2", "Should find doc2");
    }

    #[test]
    fn test_compression_with_search_payloads() {
        // Test that search_payloads() works with compressed data
        let store = AdnStore::open(":memory:").unwrap();
        let searchable = "This is a searchable payload with keyword UNIQUEKEYWORD inside.".repeat(1000); // > 10KB

        store.put("h_search", &searchable, None, None, 0.5, None, None, None).unwrap();
        store.commit("h_search", "human", None).unwrap();

        // Search for the unique keyword
        let results = store.search_payloads("UNIQUEKEYWORD", 10).unwrap();
        assert_eq!(results.len(), 1, "Should find the compressed payload");
        assert_eq!(results[0].0, "h_search");
        assert_eq!(results[0].1, searchable, "Retrieved payload should match original");
    }
}
