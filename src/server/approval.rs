//! Escalade vers un humain (2026-11-25).
//!
//! Une action listee dans `AMTHE_APPROVAL_ACTIONS` (noms exacts ou `prefixe*`)
//! n'obtient son jeton qu'apres l'accord SIGNE d'un approbateur :
//!   1. l'agent demande l'action ; si les regles la permettent, la reponse est
//!      `decision=denied, reason=approval_required, approval_id=<id>` ;
//!   2. un approbateur (`AMTHE_APPROVERS`, sinon les auteurs de politique de
//!      `AMTHE_POLICY_AUTHORS`), jamais l'agent lui-meme, envoie
//!      `purpose=approval_decision, approval_id=<id>, decision=approve|reject` ;
//!   3. l'agent redemande la MEME action, pour le MEME montant, avec
//!      `approval_id=<id>` : les regles et l'arret d'urgence sont reevalues, et
//!      l'accord est consomme (usage unique). Il expire apres
//!      `AMTHE_APPROVAL_TTL_SECS` (3600 par defaut) a compter de la demande.
//!
//! Sans approbateur configure, une action a accord n'est jamais permise
//! (prudence).
//!
//! Nouvelle valeur (2026-12-09) : `AMTHE_APPROVAL_NEW_VALUES=wire_*:iban,send_money:to`
//! demande l'accord d'un humain quand l'argument nomme porte une valeur
//! qu'aucun humain n'a encore approuvee pour cet argument (un nouveau
//! beneficiaire, comme dans une banque). Une fois l'accord consomme, la valeur
//! est connue et les appels suivants vers elle n'en demandent plus. Arguments
//! absents ou illisibles : accord demande (prudence). Une entree sans `:` rend
//! l'action entiere soumise a accord, sans jamais l'ouvrir.
//!
//! Refroidissement (2026-12-09) : avec `AMTHE_APPROVAL_VALUE_COOLDOWN_SECS=N`,
//! une valeur connue qui a deja recu un jeton il y a moins de N secondes en
//! redemande un accord (`cooldown=<argument>`) : cinquante fausses factures au
//! meme vrai fournisseur ne passent pas seules en une minute.
//!
//! Changement de beneficiaire (2026-12-10), contre le courriel du vrai
//! fournisseur pirate (« nous avons change de banque ») :
//!   - `AMTHE_APPROVAL_NEW_VALUE_APPROVERS=2` : une nouvelle valeur demande
//!     l'accord de N approbateurs DIFFERENTS (un refus suffit a refuser) ;
//!   - `AMTHE_APPROVAL_NEW_VALUE_DELAY_SECS=N` : une fois accordee, la nouvelle
//!     valeur n'obtient son premier jeton qu'apres N secondes (`approval_waiting`),
//!     le temps qu'une verification par un autre canal ait lieu ;
//!   - `wire_*:to_iban@supplier` : la valeur est rattachee au fournisseur
//!     (`supplier`). Un nouvel IBAN pour un fournisseur qui en avait deja un
//!     est signale a l'approbateur (`replaces=to_iban, previous=...0189`,
//!     4 derniers caracteres de l'ancien). Fournisseur absent : accord demande.

use crate::adn_store::ApprovalRow;

fn parse_patterns(v: Option<String>) -> Vec<String> {
    v.unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

fn matches(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|p| match p.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => p == name,
    })
}

/// Le nom correspond-il a l'un de ces motifs (`nom` exact ou `prefixe*`) ?
pub fn matches_any(patterns: &[String], name: &str) -> bool {
    matches(patterns, name)
}

/// Qui peut inscrire un fournisseur (2026-12-10, `AMTHE_SUPPLIER_ENROLLERS`) :
/// parmi les auteurs de politique, seulement ceux-la. `None` : tous les auteurs.
pub fn parse_enrollers() -> Option<Vec<String>> {
    let v = parse_patterns(std::env::var("AMTHE_SUPPLIER_ENROLLERS").ok());
    (!v.is_empty()).then_some(v)
}

/// Actions de paiement protegees (2026-12-10) : couvertes par les preuves
/// exigees ou par la regle des nouvelles valeurs. Une regle qui les permet
/// (ou les impose) doit venir de deux auteurs differents.
pub fn protected_payment_patterns() -> Vec<String> {
    let mut out: Vec<String> = parse_new_values(std::env::var("AMTHE_APPROVAL_NEW_VALUES").ok())
        .into_iter().map(|(a, _)| a).collect();
    out.extend(super::evidence::EvidencePolicy::from_env().patterns().cloned());
    out
}

#[derive(Debug, Clone, Default)]
pub struct ApprovalPolicy {
    pub actions: Vec<String>,
    pub approvers: Vec<String>,
    /// Auteurs de politique exclus des approbateurs (preuves ou nouvelles
    /// valeurs configurees, 2026-12-10).
    pub separate_authors: bool,
    pub ttl_secs: i64,
    /// (motif d'action, nom d'argument) : une valeur jamais approuvee demande un accord.
    pub new_values: Vec<(String, String)>,
    /// Secondes pendant lesquelles une valeur connue, deja servie, redemande un
    /// accord. 0 : pas de refroidissement.
    pub value_cooldown_secs: i64,
    /// Approbateurs differents exiges pour une NOUVELLE valeur (1 par defaut).
    pub new_value_approvers: i64,
    /// Secondes entre l'accord d'une nouvelle valeur et son premier jeton.
    pub new_value_delay_secs: i64,
    /// Dictee a l'aveugle (2026-12-10) : l'approbateur ne voit pas la nouvelle
    /// valeur ; il doit la taper telle que le fournisseur la lui dicte au
    /// telephone. Sans appel, pas d'accord possible.
    pub readback: bool,
    /// Tirage au hasard (2026-12-09, `AMTHE_APPROVAL_RANDOM_ASSIGN=1`) : les
    /// approbateurs d'une demande sont tires parmi les agents enregistres qui
    /// sont approbateurs ; personne ne choisit qui approuve quoi.
    pub random_assign: bool,
    /// Arguments caches a l'approbateur sous un alias stable
    /// (`AMTHE_APPROVAL_BLIND_ARGS=supplier`) : il ne sait pas pour qui il
    /// approuve, seulement l'historique de cet alias.
    pub blind_args: Vec<String>,
    /// Auditeurs (`AMTHE_AUDITORS`) : posent des demandes pieges et lisent le
    /// rapport des approbateurs. Jamais approbateurs eux-memes.
    pub auditors: Vec<String>,
}

/// Arguments a dicter, lus dans la note d'une demande (`readback=a+b`).
pub fn readback_args(note: Option<&str>) -> Vec<String> {
    note.unwrap_or("").split(", ").find_map(|p| p.strip_prefix("readback="))
        .map(|v| v.split('+').filter(|a| !a.is_empty()).map(str::to_string).collect()).unwrap_or_default()
}

fn decode_args(args_b64: Option<&str>) -> Option<serde_json::Value> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(args_b64?).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// La valeur dictee est-elle celle de la demande (espaces, tirets, casse
/// ignores) ?
pub fn readback_ok(args_b64: Option<&str>, arg: &str, given: &str) -> bool {
    let expected = decode_args(args_b64).and_then(|a| a.get(arg).and_then(normalize_value));
    match (expected, normalize_value(&serde_json::Value::String(given.to_string()))) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Alias stable d'une valeur cachee (2026-12-09) : `anon_<12 hex>`, un
/// SHA-256 sous un secret du serveur. Le meme fournisseur a toujours le meme alias
/// (l'approbateur voit son historique), mais l'approbateur ne peut pas le
/// retrouver en essayant les noms qu'il connait.
pub fn alias(secret: &str, arg: &str, value: &str) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(format!("amthe-alias-v1\u{1f}{secret}\u{1f}{arg}\u{1f}{value}").as_bytes());
    format!("anon_{}", &hex::encode(d)[..12])
}

/// Les arguments vus par l'approbateur : les valeurs a dicter masquees, les
/// arguments aveugles remplaces par leur alias. `None` : rien a cacher.
pub fn shown_args(args_b64: Option<&str>, hidden: &[String], blind: &[String], secret: &str) -> Option<String> {
    use base64::Engine;
    let mut v = decode_args(args_b64)?;
    let mut changed = false;
    for h in hidden {
        if let Some(slot) = v.get_mut(h.as_str()) {
            *slot = serde_json::Value::String("[a faire dicter]".into());
            changed = true;
        }
    }
    for b in blind {
        if let Some(slot) = v.get_mut(b.as_str()) {
            let norm = normalize_value(slot).unwrap_or_default();
            *slot = serde_json::Value::String(alias(secret, b, &norm));
            changed = true;
        }
    }
    changed.then_some(())?;
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).ok()?))
}

/// Les arguments, avec les valeurs a dicter cachees, pour l'approbateur.
pub fn mask_args(args_b64: Option<&str>, hidden: &[String]) -> Option<String> {
    use base64::Engine;
    let mut v = decode_args(args_b64)?;
    for h in hidden {
        if let Some(slot) = v.get_mut(h.as_str()) {
            *slot = serde_json::Value::String("[a faire dicter]".into());
        }
    }
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).ok()?))
}

/// Lit `AMTHE_APPROVAL_NEW_VALUES`. Une entree mal formee (sans `:`, ou avec
/// un nom vide) devient le motif `*` sur l'argument `*` de cette action :
/// l'action demande alors toujours un accord. Mieux vaut trop d'accords
/// qu'une regle ignoree en silence.
fn parse_new_values(v: Option<String>) -> Vec<(String, String)> {
    parse_patterns(v).into_iter().map(|e| match e.split_once(':') {
        Some((a, arg)) if !a.trim().is_empty() && !arg.trim().is_empty() => (a.trim().to_string(), arg.trim().to_string()),
        _ => (e.split(':').next().unwrap_or("").trim().to_string(), "*".to_string()),
    }).map(|(a, arg)| (if a.is_empty() { "*".to_string() } else { a }, arg)).collect()
}

/// Forme comparee d'une valeur : texte sans espaces ni tirets, en minuscules
/// (`FR76 3000-6000` et `fr7630006000` sont le meme IBAN), ou le JSON d'un
/// nombre ou d'un booleen. `None` pour un objet, une liste ou `null` : une
/// telle valeur n'est jamais connue, donc toujours soumise a accord.
pub fn normalize_value(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => {
            let n: String = s.chars().filter(|c| !c.is_whitespace() && *c != '-').flat_map(char::to_lowercase).collect();
            (!n.is_empty()).then_some(n)
        }
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => Some(v.to_string()),
        _ => None,
    }
}

/// Forme comparee d'une valeur typee (2026-12-10), pour etendre la regle des
/// nouvelles valeurs au-dela des IBAN : `arg~email` (adresse complete),
/// `arg~domain` (domaine d'une adresse ou d'une URL), `arg~host` (hote d'une
/// URL http(s)), `arg~dir` (dossier parent d'un chemin absolu), `arg~path`
/// (chemin absolu normalise). `None` : illisible, donc accord demande. Type
/// inconnu : `None` aussi (prudence).
pub fn normalize_typed(kind: &str, v: &serde_json::Value) -> Option<String> {
    let s = v.as_str()?.trim();
    if s.is_empty() || s.chars().any(|c| c.is_control()) {
        return None;
    }
    let email = |s: &str| -> Option<(String, String)> {
        let s = s.to_lowercase();
        if s.chars().any(|c| c.is_whitespace() || "<>,;\"()[]".contains(c)) {
            return None;
        }
        let (local, domain) = s.split_once('@')?;
        let domain = domain.trim_end_matches('.');
        (!local.is_empty() && !domain.contains('@') && domain.contains('.') && !domain.starts_with('.'))
            .then(|| (local.to_string(), domain.to_string()))
    };
    let host = |s: &str| -> Option<String> {
        let lower = s.to_lowercase();
        let rest = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://"))?;
        let authority = rest.split(['/', '?', '#']).next()?;
        if authority.contains('@') || authority.contains('\\') {
            return None; // identifiants dans l'URL : on ne devine pas l'hote
        }
        let h = if authority.starts_with('[') {
            authority.split_once(']').map(|(h, _)| format!("{h}]"))?
        } else {
            authority.split(':').next()?.to_string()
        };
        let h = h.trim_end_matches('.').to_string();
        (!h.is_empty() && !h.starts_with('.')).then_some(h)
    };
    let components = |s: &str| -> Option<Vec<String>> {
        if !s.starts_with('/') || s.contains('\\') {
            return None;
        }
        let mut out: Vec<String> = Vec::new();
        for c in s.split('/') {
            match c {
                "" | "." => {}
                ".." => { out.pop()?; }
                c => out.push(c.to_string()),
            }
        }
        Some(out)
    };
    match kind {
        "email" => email(s).map(|(l, d)| format!("{l}@{d}")),
        "domain" => email(s).map(|(_, d)| d).or_else(|| host(s)),
        "host" => host(s),
        "path" => components(s).filter(|c| !c.is_empty()).map(|c| format!("/{}", c.join("/"))),
        "dir" => components(s).filter(|c| !c.is_empty()).map(|c| format!("/{}", c[..c.len() - 1].join("/"))),
        _ => None,
    }
}

/// Cle stockee d'une valeur connue : sha256 de `argument NUL valeur normalisee`.
pub fn value_key(arg: &str, normalized: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(format!("{arg}\0{normalized}").as_bytes()))
}

/// Ce que demande la regle des nouvelles valeurs pour un appel.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NewValues {
    /// Cles des valeurs couvertes (a verifier, puis a retenir apres l'accord).
    pub keys: Vec<(String, String)>,
    /// Arguments couverts mais absents ou illisibles : accord obligatoire.
    pub unreadable: Vec<String>,
    /// (cle de la valeur, cle du fournisseur, 4 derniers caracteres de la
    /// valeur) pour les entrees `arg@fournisseur`.
    pub groups: Vec<(String, String, String)>,
    /// Arguments typés (`arg~kind`) : jamais dictés à l'aveugle, la dictée
    /// ne vaut que pour une valeur brute comme un IBAN.
    pub typed: Vec<String>,
}

impl ApprovalPolicy {
    pub fn from_env() -> Self {
        let new_values = parse_new_values(std::env::var("AMTHE_APPROVAL_NEW_VALUES").ok());
        // Aucune preuve ne se valide elle-meme (2026-12-10) : des que des
        // paiements sont proteges (preuves, nouvelles valeurs), celui qui
        // ecrit les regles n'approuve pas, et les auteurs ne deviennent plus
        // approbateurs par defaut.
        let separate_authors = !new_values.is_empty()
            || std::env::var("AMTHE_EVIDENCE_REQUIRED").is_ok_and(|v| !v.trim().is_empty());
        let approvers = match parse_patterns(std::env::var("AMTHE_APPROVERS").ok()) {
            v if !v.is_empty() => v,
            _ if separate_authors => Vec::new(),
            _ => parse_patterns(std::env::var("AMTHE_POLICY_AUTHORS").ok()),
        };
        ApprovalPolicy {
            separate_authors,
            actions: parse_patterns(std::env::var("AMTHE_APPROVAL_ACTIONS").ok()),
            approvers,
            ttl_secs: std::env::var("AMTHE_APPROVAL_TTL_SECS").ok().and_then(|v| v.parse().ok()).filter(|v| *v > 0).unwrap_or(3600),
            new_values,
            value_cooldown_secs: std::env::var("AMTHE_APPROVAL_VALUE_COOLDOWN_SECS").ok()
                .and_then(|v| v.parse().ok()).filter(|v| *v > 0).unwrap_or(0),
            // Mal ecrit : 2 (prudence), jamais 1 en silence.
            new_value_approvers: match std::env::var("AMTHE_APPROVAL_NEW_VALUE_APPROVERS") {
                Ok(v) => v.trim().parse::<i64>().ok().filter(|n| (1..=5).contains(n)).unwrap_or(2),
                Err(_) => 1,
            },
            new_value_delay_secs: std::env::var("AMTHE_APPROVAL_NEW_VALUE_DELAY_SECS").ok()
                .and_then(|v| v.trim().parse().ok()).filter(|v| *v > 0).unwrap_or(0),
            readback: matches!(std::env::var("AMTHE_APPROVAL_READBACK").as_deref().map(str::trim), Ok("1" | "true")),
            random_assign: matches!(std::env::var("AMTHE_APPROVAL_RANDOM_ASSIGN").as_deref().map(str::trim), Ok("1" | "true")),
            blind_args: parse_patterns(std::env::var("AMTHE_APPROVAL_BLIND_ARGS").ok()),
            auditors: parse_patterns(std::env::var("AMTHE_AUDITORS").ok()),
        }
    }

    /// Motifs d'action que la regle des nouvelles valeurs couvre.
    pub fn new_value_patterns(&self) -> impl Iterator<Item = &String> {
        self.new_values.iter().map(|(a, _)| a)
    }

    /// Les valeurs a verifier pour cet appel. `None` : l'action n'est pas
    /// couverte. `args` : les arguments exacts envoyes (`args_b64`), s'il y en a.
    pub fn new_values_for(&self, action: &str, args: Option<&serde_json::Value>) -> Option<NewValues> {
        let covered: Vec<&str> = self.new_values.iter()
            .filter(|(p, _)| matches(std::slice::from_ref(p), action))
            .map(|(_, arg)| arg.as_str()).collect();
        if covered.is_empty() {
            return None;
        }
        let mut out = NewValues::default();
        for entry in covered {
            let (arg, group) = match entry.split_once('@') {
                Some((a, g)) => (a.trim(), Some(g.trim())),
                None => (entry, None),
            };
            let grp = group.map(|g| args.and_then(|a| a.get(g)).and_then(normalize_value).map(|n| value_key(g, &n)));
            // Valeur typee (2026-12-10) : un destinataire, un site, un dossier.
            // Une liste (plusieurs destinataires) : chaque element doit etre connu.
            if let Some((name, kind)) = arg.split_once('~') {
                let (name, kind) = (name.trim(), kind.trim());
                let label = format!("{name}~{kind}");
                let raw = args.and_then(|a| a.get(name));
                let items: Vec<&serde_json::Value> = match raw {
                    Some(serde_json::Value::Array(xs)) => xs.iter().collect(),
                    Some(x) => vec![x],
                    None => Vec::new(),
                };
                let norm: Option<Vec<String>> = (!items.is_empty() && items.len() <= 100 && !name.is_empty())
                    .then(|| items.iter().map(|x| normalize_typed(kind, x)).collect::<Option<Vec<_>>>()).flatten();
                match (norm, grp) {
                    (Some(ns), None) => {
                        out.typed.push(name.to_string());
                        let mut seen = std::collections::HashSet::new();
                        for n in ns.into_iter().filter(|n| seen.insert(n.clone())) {
                            out.keys.push((name.to_string(), value_key(&label, &n)));
                        }
                    }
                    _ => out.unreadable.push(name.to_string()),
                }
                continue;
            }
            let value = args.and_then(|a| a.get(arg)).and_then(normalize_value);
            match (value, grp) {
                (Some(n), None) if arg != "*" && !arg.is_empty() => out.keys.push((arg.to_string(), value_key(arg, &n))),
                (Some(n), Some(Some(g))) if arg != "*" && !arg.is_empty() => {
                    let key = value_key(arg, &n);
                    let tail: String = n.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
                    out.groups.push((key.clone(), g, tail));
                    out.keys.push((arg.to_string(), key));
                }
                _ => out.unreadable.push(arg.to_string()),
            }
        }
        Some(out)
    }

    pub fn requires(&self, action: &str) -> bool {
        matches(&self.actions, action)
    }

    pub fn is_approver(&self, name: &str) -> bool {
        matches(&self.approvers, name) && !self.author_conflict(name)
    }

    /// Approbateur ET auteur de politique, alors que des paiements sont
    /// proteges : il pourrait ecrire la regle puis approuver le paiement.
    pub fn author_conflict(&self, name: &str) -> bool {
        self.separate_authors && matches(&self.approvers, name) && {
            let authors = super::action_authorization::PolicyAuthors::from_env();
            matches!(authors, super::action_authorization::PolicyAuthors::Only(_)) && authors.includes(name)
        }
    }

    /// Un auditeur n'est jamais aussi approbateur : il note ceux qu'il teste.
    pub fn is_auditor(&self, name: &str) -> bool {
        matches(&self.auditors, name) && !self.is_approver(name)
    }

    /// Un accord peut-il servir pour CETTE demande ? Err : la raison du refus.
    /// `args_sha256` (2026-12-05) : un accord donne pour certains arguments ne
    /// vaut que pour EUX (et un accord sans arguments, que sans arguments).
    pub fn check(&self, row: &ApprovalRow, agent: &str, action: &str, amount: Option<f64>, args_sha256: Option<&str>,
                 now: i64) -> Result<(), &'static str> {
        let same_amount = match (row.amount.as_deref().and_then(|a| a.parse::<f64>().ok()), amount) {
            (None, None) => true,
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        // Nouvelle valeur : delai apres l'accord, ajoute a la duree de vie.
        let delay = if row.is_new_value() { self.new_value_delay_secs } else { 0 };
        if row.agent != agent || row.action != action || !same_amount || row.args_sha256.as_deref() != args_sha256 {
            Err("approval_mismatch")
        } else if now > row.requested_at + self.ttl_secs + delay {
            Err("approval_expired")
        } else if row.status == "pending" {
            Err("approval_pending")
        } else if row.status != "approved" {
            Err("approval_rejected")
        } else if row.consumed {
            Err("approval_used")
        } else if delay > 0 && now < row.decided_at.unwrap_or(now) + delay {
            Err("approval_waiting")
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(status: &str, consumed: bool) -> ApprovalRow {
        ApprovalRow {
            id: "a".into(), agent: "bot".into(), action: "wipe_db".into(), amount: Some("80".into()),
            requested_at: 100, status: status.into(), decided_by: Some("alice".into()), reason: None, consumed,
            args_sha256: None, args_b64: None, decided_at: Some(110), needed: 1, approved_by: Vec::new(), note: None,
            assigned_to: Vec::new(), test: false,
        }
    }

    #[test]
    fn an_approval_serves_once_for_the_same_request_only() {
        let p = ApprovalPolicy { actions: vec!["wipe_*".into()], approvers: vec!["human_*".into()], ttl_secs: 60, ..Default::default() };
        assert!(p.requires("wipe_db") && !p.requires("read_logs"));
        assert!(p.is_approver("human_alice") && !p.is_approver("bot"));
        assert_eq!(p.check(&row("approved", false), "bot", "wipe_db", Some(80.0), None, 120), Ok(()));
        assert_eq!(p.check(&row("approved", false), "bot", "wipe_db", Some(8000.0), None, 120), Err("approval_mismatch"));
        assert_eq!(p.check(&row("approved", false), "bot", "wipe_db", None, None, 120), Err("approval_mismatch"));
        assert_eq!(p.check(&row("approved", false), "other", "wipe_db", Some(80.0), None, 120), Err("approval_mismatch"));
        assert_eq!(p.check(&row("approved", false), "bot", "drop_db", Some(80.0), None, 120), Err("approval_mismatch"));
        assert_eq!(p.check(&row("approved", false), "bot", "wipe_db", Some(80.0), None, 161), Err("approval_expired"));
        assert_eq!(p.check(&row("pending", false), "bot", "wipe_db", Some(80.0), None, 120), Err("approval_pending"));
        assert_eq!(p.check(&row("rejected", false), "bot", "wipe_db", Some(80.0), None, 120), Err("approval_rejected"));
        assert_eq!(p.check(&row("approved", true), "bot", "wipe_db", Some(80.0), None, 120), Err("approval_used"));
        // Arguments exacts (2026-12-05) : un accord pour la commande 42 ne vaut
        // ni pour la 43, ni sans arguments ; un accord sans arguments ne vaut
        // pas pour des arguments.
        let h42 = "a".repeat(64);
        let h43 = "b".repeat(64);
        let bound = ApprovalRow { args_sha256: Some(h42.clone()), ..row("approved", false) };
        assert_eq!(p.check(&bound, "bot", "wipe_db", Some(80.0), Some(&h42), 120), Ok(()));
        assert_eq!(p.check(&bound, "bot", "wipe_db", Some(80.0), Some(&h43), 120), Err("approval_mismatch"));
        assert_eq!(p.check(&bound, "bot", "wipe_db", Some(80.0), None, 120), Err("approval_mismatch"));
        assert_eq!(p.check(&row("approved", false), "bot", "wipe_db", Some(80.0), Some(&h42), 120), Err("approval_mismatch"));
    }

    #[test]
    fn a_new_value_waits_after_its_approval() {
        let p = ApprovalPolicy { ttl_secs: 60, new_value_delay_secs: 30, ..Default::default() };
        let nv = ApprovalRow { note: Some("new_values=to_iban".into()), ..row("approved", false) };
        // Accordee a 110 : rien avant 140, puis utilisable jusqu'a 100 + 60 + 30.
        assert_eq!(p.check(&nv, "bot", "wipe_db", Some(80.0), None, 120), Err("approval_waiting"));
        assert_eq!(p.check(&nv, "bot", "wipe_db", Some(80.0), None, 140), Ok(()));
        assert_eq!(p.check(&nv, "bot", "wipe_db", Some(80.0), None, 190), Ok(()));
        assert_eq!(p.check(&nv, "bot", "wipe_db", Some(80.0), None, 191), Err("approval_expired"));
        // Un accord qui ne porte pas sur une nouvelle valeur n'attend pas.
        assert_eq!(p.check(&row("approved", false), "bot", "wipe_db", Some(80.0), None, 120), Ok(()));
    }

    #[test]
    fn a_value_tied_to_a_supplier_needs_the_supplier() {
        let p = ApprovalPolicy { new_values: parse_new_values(Some("wire_*:iban@supplier".into())), ..Default::default() };
        let a = p.new_values_for("wire_x", Some(&serde_json::json!({"iban": "FR76 0189", "supplier": "Acme"}))).unwrap();
        assert!(a.unreadable.is_empty());
        assert_eq!(a.keys[0].1, value_key("iban", "fr760189"), "meme cle qu'une valeur sans fournisseur");
        assert_eq!(a.groups, vec![(value_key("iban", "fr760189"), value_key("supplier", "acme"), "0189".to_string())]);
        let b = p.new_values_for("wire_x", Some(&serde_json::json!({"iban": "FR76 0189"}))).unwrap();
        assert_eq!(b.unreadable, vec!["iban".to_string()], "sans fournisseur : accord");
    }

    #[test]
    fn no_approver_configured_means_nobody_approves() {
        let p = ApprovalPolicy { actions: vec!["wipe_db".into()], approvers: vec![], ttl_secs: 60, ..Default::default() };
        assert!(!p.is_approver("anyone"));
    }

    #[test]
    fn typed_values_cover_recipients_sites_and_folders() {
        use serde_json::json;
        let n = |k: &str, v: serde_json::Value| normalize_typed(k, &v);
        assert_eq!(n("email", json!(" Bob@Acme.COM. ")), Some("bob@acme.com".into()));
        assert_eq!(n("email", json!("Bob <bob@acme.com>")), None, "un nom affiche n'est pas devine");
        assert_eq!(n("email", json!("bob@localhost")), None);
        assert_eq!(n("domain", json!("bob@Mail.Acme.com")), Some("mail.acme.com".into()));
        assert_eq!(n("domain", json!("https://API.acme.com:8443/x?y")), Some("api.acme.com".into()));
        assert_eq!(n("host", json!("https://acme.com.@evil.com/")), None, "identifiants dans l'URL");
        assert_eq!(n("host", json!("ftp://acme.com/")), None);
        assert_eq!(n("host", json!("http://[::1]:80/a")), Some("[::1]".into()));
        assert_eq!(n("dir", json!("/srv/tmp/./a/../b.txt")), Some("/srv/tmp".into()));
        assert_eq!(n("dir", json!("/../../etc/passwd")), None, "sortir de la racine : illisible");
        assert_eq!(n("dir", json!("/")), None);
        assert_eq!(n("path", json!("/srv//tmp/b.txt")), Some("/srv/tmp/b.txt".into()));
        assert_eq!(n("dir", json!("relative/x")), None);
        assert_eq!(n("unknown", json!("x")), None, "type inconnu : accord demande");
        assert_eq!(n("email", json!(42)), None);

        let p = ApprovalPolicy { new_values: parse_new_values(Some("send_email:to~email,fetch:url~host".into())), ..Default::default() };
        let a = p.new_values_for("send_email", Some(&json!({"to": ["A@x.com", "a@x.com", "b@y.org"]}))).unwrap();
        assert_eq!(a.keys.len(), 2, "doublons fusionnes, chaque destinataire compte");
        assert_eq!(a.keys[0].1, value_key("to~email", "a@x.com"));
        assert_ne!(value_key("to~email", "a@x.com"), value_key("to", "a@x.com"));
        assert_eq!(a.typed, vec!["to".to_string()]);
        let b = p.new_values_for("send_email", Some(&json!({"to": ["a@x.com", "not an address"]}))).unwrap();
        assert_eq!(b.unreadable, vec!["to".to_string()], "un destinataire illisible : accord");
        let c = p.new_values_for("send_email", Some(&json!({"to": []}))).unwrap();
        assert_eq!(c.unreadable, vec!["to".to_string()]);
        let d = p.new_values_for("fetch", Some(&json!({"url": "https://acme.com/a"}))).unwrap();
        let e = p.new_values_for("fetch", Some(&json!({"url": "https://ACME.com/b?q=1"}))).unwrap();
        assert_eq!(d.keys, e.keys, "meme site, autre page : meme valeur");
    }

    #[test]
    fn new_values_are_read_per_argument_and_fail_closed() {
        let p = ApprovalPolicy {
            new_values: parse_new_values(Some("wire_*:iban, send_money:to,broken,:x".into())),
            ..Default::default()
        };
        assert_eq!(p.new_values, vec![
            ("wire_*".into(), "iban".into()), ("send_money".into(), "to".into()),
            ("broken".into(), "*".into()), ("*".into(), "*".into()),
        ]);
        let a = serde_json::json!({"iban": "FR76 3000-6000", "amount": 500});
        let b = serde_json::json!({"iban": "fr7630006000"});
        let ka = p.new_values_for("wire_transfer", Some(&a)).unwrap();
        let kb = p.new_values_for("wire_transfer", Some(&b)).unwrap();
        assert_eq!(ka.keys, kb.keys, "meme IBAN, ecrit autrement");
        // Une entree mal formee rend l'action soumise a accord ; `:x` (sans
        // action) les soumet TOUTES : jamais une regle ignoree en silence.
        assert!(!p.new_values_for("broken", Some(&a)).unwrap().unreadable.is_empty());
        assert!(!p.new_values_for("read_logs", Some(&a)).unwrap().unreadable.is_empty());
        // Argument absent, objet ou sans arguments : illisible, donc accord.
        let q = ApprovalPolicy { new_values: parse_new_values(Some("wire_*:iban".into())), ..Default::default() };
        assert_eq!(q.new_values_for("wire_transfer", Some(&serde_json::json!({"amount": 1}))).unwrap().unreadable, vec!["iban".to_string()]);
        assert_eq!(q.new_values_for("wire_transfer", Some(&serde_json::json!({"iban": {"x": 1}}))).unwrap().unreadable.len(), 1);
        assert_eq!(q.new_values_for("wire_transfer", None).unwrap().unreadable.len(), 1);
        assert!(q.new_values_for("wire_transfer", Some(&a)).unwrap().unreadable.is_empty());
        // Une autre valeur, une autre cle ; le nom de l'argument compte aussi.
        assert_ne!(value_key("iban", "fr76"), value_key("iban", "fr77"));
        assert_ne!(value_key("iban", "fr76"), value_key("to", "fr76"));
        assert!(q.new_values_for("read_logs", Some(&a)).is_none());
    }

    #[test]
    fn a_value_to_read_back_is_hidden_and_must_match() {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"amount":500,"to_iban":"FR76 3000 6000 0189"}"#);
        assert_eq!(readback_args(Some("new_values=to_iban, readback=to_iban")), vec!["to_iban".to_string()]);
        assert!(readback_args(Some("new_values=to_iban")).is_empty() && readback_args(None).is_empty());
        assert!(readback_ok(Some(&b64), "to_iban", "fr76-3000-6000-0189"));
        assert!(!readback_ok(Some(&b64), "to_iban", "FR76 3000 6000 0188"));
        assert!(!readback_ok(Some(&b64), "to_iban", "") && !readback_ok(None, "to_iban", "FR76"));
        let masked = mask_args(Some(&b64), &["to_iban".to_string()]).unwrap();
        let shown = String::from_utf8(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(masked).unwrap()).unwrap();
        assert!(shown.contains("500") && !shown.contains("0189"), "{shown}");
    }
}
