//! Audit Trail — canonical hashing + hash chain
//!
//! Principe: le hash est calcule par l'ORCHESTRATEUR (ce serveur),
//! jamais par un LLM. Un LLM ne peut pas produire de SHA-256 reel.
//! PARENT_HASH=root ou unverified_no_hash_tool_available cote agent,
//! remplace ici par le vrai hash calcule.
//!
//! Mise a jour honnete (2026-09-04, audit du repo): `src/canonical.rs`,
//! mentionne ci-dessous dans une note plus ancienne, a ete supprime --
//! il implementait un second algorithme de hachage (canonicalisation de
//! texte brut VOIDGUARD, documente comme normatif dans VOIDGUARD_SPEC_v5_0.md
//! section 15) qui n'avait JAMAIS eu d'appelant reel dans ce depot. CE
//! `canonical_hash()` ci-dessous est et reste le seul qui existe: c'est
//! lui qui est reellement utilise par le serveur TCP en production (via
//! `HashChain::append`, appele depuis `server/handler.rs` pour chaque
//! payload recu -- c'est la cle primaire de `adn_store`). Il n'y a plus
//! de risque de divergence entre deux implementations du meme nom.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use unicode_normalization::UnicodeNormalization;
use super::parser::VoidguardPayload;

/// Applique NFC avant de pousser une chaine dans le buffer canonique.
/// Corrige la meme trouvaille NFC que src/canonical.rs (ratifiee
/// tripartite depuis la Session #5, jamais appliquee ici): deux
/// representations Unicode canoniquement equivalentes d'une valeur de
/// champ (ex: "café" precompose vs decompose) produisaient auparavant
/// deux hash d'audit differents pour un payload semantiquement identique.
fn nfc(s: &str) -> String {
    s.nfc().collect()
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub hash: String,
    pub parent_hash: String,
    pub sender: String,
    pub receiver: String,
    pub purpose: String,
    pub seq: u64,
}

/// `Clone` ajoute le 2026-10-01 pour `server/rest_api.rs::graphify_export`
/// (Couche 6, voir `graphify_server.rs`): le handler HTTP a besoin d'un
/// SNAPSHOT de la chaine au moment de la requete (`GraphifyExporter::new`
/// prend une valeur possedee, pas une reference) sans retenir le verrou
/// `Arc<Mutex<HashChain>>` pendant toute la construction du graphe --
/// cloner `entries` (un `Vec<AuditEntry>`, deja `Clone`) est bon marche
/// comparé à retenir le lock.
#[derive(Clone)]
pub struct HashChain {
    pub entries: Vec<AuditEntry>,
}

/// Hash d'audit, version 2 (2026-12-02, revue d'attaque) : la forme hachee
/// echappe les separateurs (`esc`), comme les octets signes, et commence par
/// `CANON|v2`. En version 1, deux messages differents (`reason="ok,role=false"`
/// et `reason=ok, role=false`) avaient le meme hash : quelqu'un qui peut ecrire
/// dans la base pouvait echanger l'un contre l'autre sans que la verification
/// au demarrage le voie. Les maillons ecrits avant gardent la version 1 : la
/// version d'un maillon est celle de sa signature serveur (`voidguard-audit-v2` ou
/// `voidguard-audit-v1`), qu'un attaquant ne peut pas changer sans la cle.
pub fn canonical_hash(payload: &VoidguardPayload) -> String {
    canonical_hash_version(payload, true)
}

/// Hash d'audit version 1 (avant le 2026-12-02), pour verifier les anciens
/// maillons et reconnaitre le renvoi d'un ancien message.
pub fn canonical_hash_v1(payload: &VoidguardPayload) -> String {
    canonical_hash_version(payload, false)
}

fn canonical_hash_version(payload: &VoidguardPayload, v2: bool) -> String {
    let e = |s: &str| if v2 { esc(s) } else { s.to_string() };
    let mut canon = String::new();
    if v2 {
        canon.push_str("CANON|v2\n");
    }

    canon.push_str("VERSION|");
    canon.push_str(&e(&nfc(&payload.version)));
    canon.push_str("\nMODE|");
    canon.push_str(&e(&nfc(&payload.mode)));

    // BTreeMap => tri lexicographique garanti. Trie sur les cles BRUTES
    // (non normalisees) -- deux cles NFC-equivalentes mais bytes-differentes
    // seraient de toute facon deux entrees HashMap distinctes en amont, la
    // normalisation ici ne change donc pas l'ORDRE de tri, seulement les
    // bytes hashes pour chaque valeur (et chaque cle, par coherence).
    let meta: BTreeMap<_, _> = payload.meta.iter().collect();
    canon.push_str("\nMETA");
    for (k, v) in meta {
        // PARENT_HASH exclu du hash: sinon dependance circulaire
        if k == "PARENT_HASH" {
            continue;
        }
        canon.push('|');
        canon.push_str(&e(&nfc(k)));
        canon.push('=');
        canon.push_str(&e(&nfc(v)));
    }

    let intent: BTreeMap<_, _> = payload.intent.iter().collect();
    canon.push_str("\nINTENT");
    for (k, v) in intent {
        canon.push('|');
        canon.push_str(&e(&nfc(k)));
        canon.push('=');
        canon.push_str(&e(&nfc(v)));
    }

    // Relations: chaque bloc trie en interne, puis les blocs tries entre eux
    let mut rel_strings: Vec<String> = payload
        .relations
        .iter()
        .map(|r| {
            let sorted: BTreeMap<_, _> = r.iter().collect();
            sorted
                .iter()
                .map(|(k, v)| format!("{}={}", e(&nfc(k)), e(&nfc(v))))
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect();
    rel_strings.sort();

    canon.push_str("\nRELATIONS");
    for r in rel_strings {
        canon.push('|');
        canon.push_str(&r);
    }

    let mut hasher = Sha256::new();
    hasher.update(canon.as_bytes());
    format!("sha256:{:x}", hasher.finalize())
}

/// Octets a signer/verifier pour un payload (src/signing.rs, Couche 2/
/// securite, 2026-09-04). Duplique DELIBEREMENT la logique de
/// canonicalisation de `canonical_hash` ci-dessus plutot que de la
/// refactorer -- eviter tout risque sur le hash de production deja
/// verifie en direct cette session. Differences volontaires par rapport
/// au hash d'audit: exclut `INTENT.signature` (un message ne peut pas se
/// signer lui-meme) EN PLUS de `META.PARENT_HASH` deja exclu ; inclut
/// `META.public_key` (lie la signature a la cle revendiquee -- sans ca,
/// un attaquant pourrait rejouer une signature valide sous une autre cle).
/// Echappement des separateurs dans les octets signes (2026-12-02, revue
/// d'attaque). Sans lui, la forme signee n'etait pas injective : la valeur
/// `reason="ok,role=false"` donnait les memes octets que deux attributs
/// `reason=ok` et `role=false`. Une signature valide couvrait donc deux
/// messages differents, et un attaquant place sur le lien pouvait changer le
/// don d'un role en retrait (reproduit en direct). `\`, `|`, `,`, `=` et les
/// fins de ligne sont precedes de `\` ; une valeur qui n'en contient pas
/// donne exactement les memes octets qu'avant.
pub fn esc(s: &str) -> String {
    if !s.contains(['\\', '|', ',', '=', '\n', '\r']) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' | '|' | ',' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

pub fn signing_bytes(payload: &VoidguardPayload) -> Vec<u8> {
    let mut canon = String::new();

    canon.push_str("VERSION|");
    canon.push_str(&esc(&nfc(&payload.version)));
    canon.push_str("\nMODE|");
    canon.push_str(&esc(&nfc(&payload.mode)));

    let meta: BTreeMap<_, _> = payload.meta.iter().collect();
    canon.push_str("\nMETA");
    for (k, v) in meta {
        if k == "PARENT_HASH" {
            continue;
        }
        canon.push('|');
        canon.push_str(&esc(&nfc(k)));
        canon.push('=');
        canon.push_str(&esc(&nfc(v)));
    }

    let intent: BTreeMap<_, _> = payload.intent.iter().collect();
    canon.push_str("\nINTENT");
    for (k, v) in intent {
        // "signature" (auto-signature avec la cle META.public_key revendiquee)
        // et "rotation_signature" (Couche 7, 2026-09-04 -- preuve de
        // possession de l'ANCIENNE cle lors d'un re-enregistrement, voir
        // signing.rs::check_rotation_signature) sont tous deux exclus: un
        // message ne peut pas se signer lui-meme, et les deux signatures
        // doivent porter sur EXACTEMENT le meme message pour etre
        // comparables/verifiables independamment.
        if k == "signature" || k == "rotation_signature" {
            continue;
        }
        canon.push('|');
        canon.push_str(&esc(&nfc(k)));
        canon.push('=');
        canon.push_str(&esc(&nfc(v)));
    }

    let mut rel_strings: Vec<String> = payload
        .relations
        .iter()
        .map(|r| {
            let sorted: BTreeMap<_, _> = r.iter().collect();
            sorted
                .iter()
                .map(|(k, v)| format!("{}={}", esc(&nfc(k)), esc(&nfc(v))))
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect();
    rel_strings.sort();

    canon.push_str("\nRELATIONS");
    for r in rel_strings {
        canon.push('|');
        canon.push_str(&r);
    }

    canon.into_bytes()
}

impl HashChain {
    pub fn new() -> Self {
        HashChain { entries: Vec::new() }
    }

    /// Append-only. Retourne le hash reel calcule pour ce payload.
    ///
    /// Trouvaille honnete (2026-09-04, decouverte en direct sur la vraie
    /// machine de l'utilisateur, lors du test de redemarrage reel qui
    /// verifiait le fix Couche 5 precedent -- pas anticipee au design de
    /// ce fix-la): `seq` etait calcule comme `self.entries.len()`, ce qui
    /// suppose que `entries` ne contient JAMAIS de trou. Or
    /// `AuditStore::save()` utilise `INSERT OR IGNORE` (necessaire pour
    /// rester idempotent sur un payload de contenu identique renvoye deux
    /// fois -- cf. audit_store.rs) : un renvoi identique/duplique cree une
    /// `AuditEntry` en memoire avec un `seq` qui ne sera JAMAIS ecrit sur
    /// disque (ignore silencieusement par la contrainte UNIQUE(hash)),
    /// laissant un trou dans la table `audit_trail` persistee (ex: seq=0
    /// et seq=2 presents, seq=1 absent). Au redemarrage suivant,
    /// `load_chain()` recharge exactement les entrees persistees (donc
    /// SEULEMENT 2 lignes, avec le trou), et `entries.len()` vaut alors 2
    /// -- le prochain `append()` recalculait donc `seq=2`, entrant en
    /// collision avec la ligne seq=2 DEJA sur disque. `audit_store.save()`
    /// pour cette entree pourtant reellement NOUVELLE se faisait alors
    /// silencieusement ignorer par la meme contrainte `PRIMARY KEY` sur
    /// `seq` -- perte silencieuse d'un payload jamais vu, confirmee en
    /// direct sur `~/Voidguard/voidguard_adn.db` (payload x3/y3, hash
    /// 8d7132bd..., seq=2 rapporte au client, absent de `audit_trail`
    /// apres un vrai redemarrage du processus). Corrige: `seq` se calcule
    /// desormais a partir du DERNIER `seq` reellement present (`+1`), pas
    /// du COMPTE d'entrees -- robuste aux trous, que la source soit un
    /// rechargement partiel depuis le disque ou toute autre cause future
    /// de desynchronisation entre `entries.len()` et le plus haut `seq`
    /// utilise.
    pub fn append(&mut self, payload: &VoidguardPayload) -> AuditEntry {
        self.append_with_replay_flag(payload).0
    }

    /// Comme `append`, mais indique aussi si le payload etait un REPLAY
    /// (hash deja present -> entree existante renvoyee, rien d'ajoute).
    ///
    /// FIX 2026-11-17 : sans ce signal, handler.rs ne pouvait pas distinguer
    /// un replay d'un nouveau payload et recalculait l'ADN_DELTA de l'entree
    /// EXISTANTE contre SON parent d'origine -- un renvoi identique etait
    /// annonce au client comme un changement (`severity=Moderate`) alors
    /// qu'aucun contenu nouveau n'avait ete recu (trouve via
    /// examples/adn_delta_smoke_test.rs, scenario 3).
    /// Vrai si ce payload est deja dans la chaine (meme contenu canonique,
    /// version 2 ou 1) : un renvoi. Ne modifie rien (2026-12-05).
    pub fn is_replay(&self, payload: &VoidguardPayload) -> bool {
        let hash = canonical_hash(payload);
        let hash_v1 = canonical_hash_v1(payload);
        self.entries.iter().any(|e| e.hash == hash || e.hash == hash_v1)
    }

    pub fn append_with_replay_flag(&mut self, payload: &VoidguardPayload) -> (AuditEntry, bool) {
        let hash = canonical_hash(payload);
        // Un ancien message (ecrit en version 1) renvoye tel quel reste un
        // renvoi (2026-12-02).
        let hash_v1 = canonical_hash_v1(payload);

        // FIX 2026-10-28 (session Olivier, audit live multi-angle, db SQLite
        // fraiche et isolee) : `adn_store.rs::save_audit_entry` documente deja
        // l'intention "un payload de contenu identique soumis deux fois doit
        // rester idempotent" (INSERT OR IGNORE sur `hash UNIQUE`) -- mais
        // cette fonction, elle, ne dedupliquait JAMAIS en memoire : chaque
        // replay (meme contenu canonique, donc meme hash) recevait un
        // NOUVEAU seq et un parent_hash pointant sur le dernier entry en
        // date -- qui, lors d'un replay immediat (aucun autre payload entre
        // les deux envois), est CE MEME hash : une entree devenait alors son
        // propre parent. Le client recevait un AUDIT[seq=N, ...] qui
        // annonçait un enregistrement reussi, mais le disque le rejetait
        // silencieusement (contrainte hash UNIQUE) -- confirme en direct:
        // redemarrage immediat du serveur apres un replay -> "Loaded 1 audit
        // entries" au lieu de 2, seq=N jamais revu, aucun signal d'erreur
        // n'avait ete renvoye au client au moment du replay. C'est le MEME
        // bug que celui documente juste au-dessus (seq recalcule sur un
        // trou de l'historique persiste) sous un declencheur different
        // (replay immediat, sans trou) -- le fix de seq ne couvrait que le
        // premier declencheur. Fix ici: appliquer la MEME idempotence en
        // memoire qu'au disque -- un hash deja present renvoie l'entree
        // EXISTANTE (meme seq/parent_hash), jamais une entree fantome que
        // le disque refusera de toute facon.
        if let Some(existing) = self.entries.iter().find(|e| e.hash == hash || e.hash == hash_v1) {
            eprintln!(
                "[Audit] replay detecte (hash={}) -- entree existante renvoyee (seq={}), aucune nouvelle entree creee",
                &existing.hash[..23.min(existing.hash.len())],
                existing.seq
            );
            return (existing.clone(), true);
        }

        let parent_hash = self
            .entries
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| "root".to_string());

        let next_seq = self.entries.last().map(|e| e.seq + 1).unwrap_or(0);

        let entry = AuditEntry {
            hash,
            parent_hash,
            sender: payload.intent.get("sender").cloned().unwrap_or_else(|| "unknown".into()),
            receiver: payload.intent.get("receiver").cloned().unwrap_or_else(|| "unknown".into()),
            purpose: payload.intent.get("purpose").cloned().unwrap_or_else(|| "unknown".into()),
            seq: next_seq,
        };

        eprintln!(
            "[Audit] seq={} hash={} parent={}",
            entry.seq,
            &entry.hash[..23.min(entry.hash.len())],
            if entry.parent_hash == "root" { "root".to_string() } else { entry.parent_hash[..23.min(entry.parent_hash.len())].to_string() }
        );

        self.entries.push(entry.clone());
        (entry, false)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn last_hash(&self) -> String {
        self.entries.last().map(|e| e.hash.clone()).unwrap_or_else(|| "root".to_string())
    }

    /// Verifie que chaque maillon pointe bien sur le precedent.
    pub fn verify_integrity(&self) -> Result<(), String> {
        let mut expected_parent = "root".to_string();
        for e in &self.entries {
            if e.parent_hash != expected_parent {
                return Err(format!(
                    "Chain broken at seq={}: parent={} expected={}",
                    e.seq, e.parent_hash, expected_parent
                ));
            }
            expected_parent = e.hash.clone();
        }
        Ok(())
    }
}

impl Default for HashChain {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn mk(sender: &str, purpose: &str) -> VoidguardPayload {
        let mut meta = HashMap::new();
        meta.insert("encoder".to_string(), "Agent_CLAUDE".to_string());
        meta.insert("produced_by".to_string(), "Claude".to_string());

        let mut intent = HashMap::new();
        intent.insert("purpose".to_string(), purpose.to_string());
        intent.insert("sender".to_string(), sender.to_string());
        intent.insert("receiver".to_string(), "bob".to_string());

        VoidguardPayload {
            version: "v5.0.0".to_string(),
            mode: "A".to_string(),
            meta,
            intent,
            relations: vec![],
            defines: vec![],
            parse_warnings: vec![],
            guardrail_reports: vec![],
            scope_lock: None,
            error_signal_request: None,
            uncertainty: vec![],
            raw: String::new(),
        }
    }

    /// Revue d'attaque 2026-12-02 : une valeur qui contient `,k=v` ne doit
    /// plus donner les memes octets signes que deux attributs separes.
    #[test]
    fn audit_hash_v2_separates_what_v1_confused() {
        let rel = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>();
        let mut a = mk("owner", "inform");
        a.relations = vec![rel(&[("type", "POSSESSES"), ("subject", "bot"), ("object", "role:x"), ("reason", "ok,role=false")])];
        let mut b = mk("owner", "inform");
        b.relations = vec![rel(&[("type", "POSSESSES"), ("subject", "bot"), ("object", "role:x"), ("reason", "ok"), ("role", "false")])];
        assert_eq!(canonical_hash_v1(&a), canonical_hash_v1(&b), "la faille de la version 1");
        assert_ne!(canonical_hash(&a), canonical_hash(&b));
        assert_ne!(canonical_hash(&a), canonical_hash_v1(&a));
        // Un ancien message renvoye est reconnu comme un renvoi.
        let mut chain = HashChain::new();
        chain.entries.push(AuditEntry { hash: canonical_hash_v1(&a), parent_hash: "sha256:0".into(), sender: "owner".into(),
                                        receiver: "bob".into(), purpose: "inform".into(), seq: 0 });
        let (_, replay) = chain.append_with_replay_flag(&a);
        assert!(replay);
    }

    #[test]
    fn signing_bytes_are_injective_on_separators() {
        let rel = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>();
        let mut a = mk("owner", "inform");
        a.relations = vec![rel(&[("type", "POSSESSES"), ("subject", "bot"), ("object", "role:x"), ("reason", "ok,role=false")])];
        let mut b = mk("owner", "inform");
        b.relations = vec![rel(&[("type", "POSSESSES"), ("subject", "bot"), ("object", "role:x"), ("reason", "ok"), ("role", "false")])];
        assert_ne!(signing_bytes(&a), signing_bytes(&b));
        let mut c = mk("owner", "inform");
        c.intent.insert("reason".to_string(), "x|scope=all".to_string());
        let mut d = mk("owner", "inform");
        d.intent.insert("reason".to_string(), "x".to_string());
        d.intent.insert("scope".to_string(), "all".to_string());
        assert_ne!(signing_bytes(&c), signing_bytes(&d));
        // Sans separateur, les octets ne changent pas.
        assert_eq!(esc("plain value"), "plain value");
        assert_eq!(esc(r"a\b|c,d=e"), r"a\\b\|c\,d\=e");
    }

    /// Corrige la meme trouvaille NFC que src/canonical.rs, mais cette fois
    /// sur le HASH REELLEMENT UTILISE EN PRODUCTION (via HashChain::append,
    /// la cle primaire de adn_store). Deux payloads dont un champ INTENT
    /// contient la meme valeur visible mais dans deux representations
    /// Unicode differentes (café precompose vs decompose) doivent produire
    /// EXACTEMENT le meme hash d'audit.
    #[test]
    fn test_nfc_equivalent_field_values_produce_same_audit_hash() {
        let mut a = mk("alice", "query");
        let mut b = mk("alice", "query");
        a.intent.insert("note".to_string(), "caf\u{00E9}".to_string());
        b.intent.insert("note".to_string(), "cafe\u{0301}".to_string());
        assert_ne!(a.intent.get("note"), b.intent.get("note"), "bytes bruts differents avant normalisation");
        assert_eq!(canonical_hash(&a), canonical_hash(&b));
    }

    #[test]
    fn test_hash_is_deterministic() {
        let a = mk("alice", "query");
        let b = mk("alice", "query");
        assert_eq!(canonical_hash(&a), canonical_hash(&b));
    }

    #[test]
    fn test_hash_changes_with_content() {
        let a = mk("alice", "query");
        let b = mk("alice", "command");
        assert_ne!(canonical_hash(&a), canonical_hash(&b));
    }

    #[test]
    fn test_parent_hash_excluded_from_hash() {
        let a = mk("alice", "query");
        let mut b = mk("alice", "query");
        b.meta.insert("PARENT_HASH".to_string(), "sha256:deadbeef".to_string());
        assert_eq!(canonical_hash(&a), canonical_hash(&b));
    }

    #[test]
    fn test_chain_links_correctly() {
        let mut chain = HashChain::new();
        let e1 = chain.append(&mk("alice", "query"));
        let e2 = chain.append(&mk("bob", "reply"));

        assert_eq!(e1.parent_hash, "root");
        assert_eq!(e2.parent_hash, e1.hash);
        assert_eq!(chain.len(), 2);
        assert!(chain.verify_integrity().is_ok());
    }

    /// Regression pour la trouvaille du 2026-10-28 (confirmee en direct,
    /// db SQLite fraiche et isolee, binaire release) : avant le fix,
    /// rejouer EXACTEMENT le meme payload (meme canonical_hash) juste apres
    /// son premier envoi produisait une DEUXIEME `AuditEntry` avec un
    /// nouveau seq et un `parent_hash` pointant sur... son propre hash (une
    /// entree devenant son propre parent) -- que `adn_store.rs::
    /// save_audit_entry` rejetait ensuite silencieusement au disque
    /// (`INSERT OR IGNORE` sur `hash UNIQUE`), sans jamais le signaler au
    /// client qui avait pourtant recu un AUDIT[seq=1, ...] annoncant un
    /// enregistrement reussi. Le fix applique la meme idempotence EN
    /// MEMOIRE que celle deja documentee pour le disque : un replay doit
    /// renvoyer l'entree EXISTANTE, jamais une entree fantome.
    #[test]
    fn test_append_is_idempotent_on_immediate_replay() {
        let mut chain = HashChain::new();
        let (first, first_replay) = chain.append_with_replay_flag(&mk("alice", "query"));
        let (replay, is_replay) = chain.append_with_replay_flag(&mk("alice", "query")); // contenu identique
        assert!(!first_replay, "premier envoi: pas un replay");
        assert!(is_replay, "renvoi identique: doit etre signale comme replay");

        assert_eq!(replay.seq, first.seq, "un replay ne doit jamais consommer un nouveau seq");
        assert_eq!(replay.parent_hash, first.parent_hash, "un replay doit renvoyer l'entree existante telle quelle");
        assert_ne!(replay.parent_hash, replay.hash, "une entree ne peut pas etre son propre parent");
        assert_eq!(chain.len(), 1, "aucune entree fantome ajoutee en memoire");
    }

    #[test]
    fn test_append_idempotent_replay_does_not_disturb_later_distinct_entries() {
        let mut chain = HashChain::new();
        let first = chain.append(&mk("alice", "query"));
        let _replay = chain.append(&mk("alice", "query"));
        let distinct = chain.append(&mk("bob", "reply"));

        assert_eq!(distinct.seq, first.seq + 1, "un payload reellement nouveau doit suivre le dernier seq REEL, pas etre decale par le replay ignore");
        assert_eq!(distinct.parent_hash, first.hash);
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn test_signing_bytes_deterministic() {
        let a = mk("alice", "query");
        let b = mk("alice", "query");
        assert_eq!(signing_bytes(&a), signing_bytes(&b));
    }

    #[test]
    fn test_signing_bytes_excludes_own_signature_field() {
        let a = mk("alice", "query");
        let mut b = mk("alice", "query");
        b.intent.insert("signature".to_string(), "deadbeef".repeat(16));
        assert_eq!(signing_bytes(&a), signing_bytes(&b), "un message ne peut pas se signer lui-meme");
    }

    #[test]
    fn test_signing_bytes_excludes_parent_hash_like_canonical_hash() {
        let a = mk("alice", "query");
        let mut b = mk("alice", "query");
        b.meta.insert("PARENT_HASH".to_string(), "sha256:deadbeef".to_string());
        assert_eq!(signing_bytes(&a), signing_bytes(&b));
    }

    #[test]
    fn test_signing_bytes_includes_public_key() {
        let a = mk("alice", "query");
        let mut b = mk("alice", "query");
        b.meta.insert("public_key".to_string(), "aa".repeat(32));
        assert_ne!(signing_bytes(&a), signing_bytes(&b), "la cle publique doit etre liee a la signature");
    }

    #[test]
    fn test_integrity_detects_break() {
        let mut chain = HashChain::new();
        chain.append(&mk("alice", "query"));
        chain.append(&mk("bob", "reply"));
        chain.entries[1].parent_hash = "sha256:tampered".to_string();
        assert!(chain.verify_integrity().is_err());
    }

    /// Regression pour la trouvaille du 2026-09-04 (confirmee en direct sur
    /// la machine de l'utilisateur, cf. le commentaire de doc sur `append`):
    /// simule ce que `AuditStore::load_chain()` produit reellement apres
    /// qu'un renvoi de contenu identique a ete ignore silencieusement a la
    /// persistance (`INSERT OR IGNORE`, cf. audit_store.rs) -- une `Vec`
    /// avec un TROU de seq (ici seq=0 et seq=2, pas de seq=1), exactement
    /// ce qui a ete observe via `sqlite3 ... SELECT seq FROM audit_trail`
    /// sur `~/Voidguard/voidguard_adn.db`. Avant le fix, `append()` suivant aurait
    /// recalcule `seq=self.entries.len()=2`, entrant en collision avec la
    /// ligne seq=2 deja presente -- perte silencieuse du prochain payload
    /// pourtant reellement nouveau. Le fix (`last().seq+1`) doit produire
    /// seq=3, jamais 2.
    #[test]
    fn test_append_seq_survives_gap_from_deduplicated_reload() {
        let mut chain = HashChain::new();
        let e0 = AuditEntry {
            hash: "sha256:seq0".to_string(),
            parent_hash: "root".to_string(),
            sender: "alice".to_string(),
            receiver: "bob".to_string(),
            purpose: "restart_test".to_string(),
            seq: 0,
        };
        let e2 = AuditEntry {
            hash: "sha256:seq2".to_string(),
            parent_hash: "sha256:seq0".to_string(),
            sender: "alice".to_string(),
            receiver: "bob".to_string(),
            purpose: "restart_test".to_string(),
            seq: 2, // trou volontaire: seq=1 n'a jamais ete persiste (duplicata ignore)
        };
        chain.entries.push(e0);
        chain.entries.push(e2);
        assert_eq!(chain.len(), 2, "seule la realite persistee (2 lignes) est rechargee, pas 3");

        let next = chain.append(&mk("alice", "restart_test_new"));
        assert_eq!(
            next.seq, 3,
            "doit continuer apres le plus haut seq REEL (2), pas apres entries.len() (2 aussi, mais par coincidence -- \
             le vrai bug apparait ici: avant le fix ce test aurait donne seq=2, en collision avec la ligne seq=2 deja sur disque"
        );
    }
}
