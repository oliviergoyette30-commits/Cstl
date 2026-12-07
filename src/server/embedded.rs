//! src/server/embedded.rs -- mode integre : decider DANS le processus de
//! l'application, en microsecondes (2026-12-05).
//!
//! OPA ou Cedar en bibliotheque decident sans aller-retour reseau. VOIDGUARD
//! passait toujours par le serveur (quelques millisecondes : signature,
//! regles, audit, jeton). Le mode integre ajoute la voie rapide, SANS changer
//! qui fait autorite :
//!
//! 1. l'agent demande son paquet de politique (`purpose=policy_bundle`,
//!    message signe) ; le serveur repond avec tout ce que la couche 9 lirait
//!    pour lui -- regles, faits, roles, groupes, arrets d'urgence, politique
//!    par defaut, actions reservees au serveur -- SIGNE par la cle du serveur,
//!    valable `VOIDGUARD_BUNDLE_TTL_SECS` (60 s par defaut, 3600 au plus) ;
//! 2. `LocalDecider` verifie la signature avec la cle PUBLIQUE du serveur
//!    (recue hors bande), refuse un paquet expire ou plus ancien que le
//!    precedent, puis decide avec LE MEME code que le serveur
//!    (`action_authorization::decide` et `govern`).
//!
//! Ce qu'une decision locale n'a PAS : ni jeton signe, ni maillon d'audit, ni
//! fraicheur au-dela de l'age du paquet. Elle sert a filtrer vite (un agent
//! qui ne tente pas ce qui sera refuse, une interface qui grise un bouton,
//! une action de lecture peu sensible). Un systeme qui execute une action
//! sensible exige toujours le jeton du serveur. Ce qui depend de l'historique
//! ou d'un humain est refuse localement avec `server_required` : regles de
//! cumul, de sequence et de quota, actions a accord humain, a mandat, et
//! agents sans parrain quand il en faut un.

use std::collections::{BTreeMap, HashMap, HashSet};

use base64::Engine;
use serde::{Deserialize, Serialize};

use super::policy_expr::Entity;
use super::action_authorization::{self as authz, Conditions, Decision, DefaultPolicy, PolicyAuthors, RequestContext, Rule};

pub const BUNDLE_VERSION: &str = "voidguard-policy-bundle-v1";

/// Une regle du paquet : ses attributs bruts, relus par `Conditions::from_attrs`
/// comme sur le serveur.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BundleRule {
    pub subject: String,
    pub object: String,
    pub modality: String,
    pub authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
}

/// Tout ce que la couche 9 lit pour un agent, a un instant donne.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Bundle {
    pub version: String,
    pub agent: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Dernier maillon d'audit au moment du paquet : un paquet plus ancien
    /// que le precedent est refuse (retour en arriere).
    pub audit_seq: u64,
    /// `allow` | `deny`.
    pub default: String,
    /// `anyone` | `only` (auteurs de politique).
    pub authors: String,
    pub rules: Vec<BundleRule>,
    pub facts_true: Vec<String>,
    pub facts_false: Vec<String>,
    pub roles: Vec<String>,
    pub groups: Vec<String>,
    /// Arrets d'urgence qui concernent l'agent (`all`, `agent:<nom>`,
    /// `action:<motif>`, `operator`).
    pub stops: Vec<String>,
    /// Actions refusees sans regle d'un auteur (`VOIDGUARD_GOVERNED_ACTIONS`).
    pub governed: Vec<String>,
    /// Motifs d'actions que seul le serveur peut decider (accord humain,
    /// mandat).
    pub server_only: Vec<String>,
    /// Raison pour laquelle l'agent n'obtient rien (parrain manquant ou
    /// expire), s'il y en a une.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    /// Attributs de l'agent, vu comme l'entite `agent:<nom>` (2026-12-06,
    /// conditions `when=`). Absent : jamais declare (attributs inconnus).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_attrs: Option<BTreeMap<String, String>>,
    /// Ancetres de `agent:<nom>` par `member_of` (hors groupes, deja dans `groups`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principal_ancestors: Vec<String>,
}

impl Bundle {
    /// Octets signes : la version, puis le JSON exact transmis.
    pub fn signing_bytes(json: &[u8]) -> Vec<u8> {
        let mut out = format!("{BUNDLE_VERSION}\n").into_bytes();
        out.extend_from_slice(json);
        out
    }

    /// JSON canonique (cles triees : `BTreeMap`, champs dans l'ordre de la
    /// structure) et sa forme base64url sans remplissage, pour le fil.
    pub fn encode(&self) -> (Vec<u8>, String) {
        let json = serde_json::to_vec(self).expect("bundle serialisable");
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&json);
        (json, b64)
    }
}

fn matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pattern == name,
    }
}

/// Une regle dont la decision depend de l'historique de l'agent (cumul,
/// sequence, quota) : le paquet ne le contient pas.
fn needs_history(c: &Conditions) -> bool {
    c.total_above.is_some() || c.total_at_most.is_some() || c.after_action.is_some()
        || c.count_above.is_some() || c.count_at_most.is_some()
}

#[derive(Debug)]
pub enum BundleError {
    Encoding,
    BadSignature,
    WrongAgent,
    Expired,
    Rollback { had: u64, got: u64 },
    Unreadable(String),
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BundleError::Encoding => write!(f, "paquet illisible (base64url attendu)"),
            BundleError::BadSignature => write!(f, "signature du paquet invalide pour cette cle de serveur"),
            BundleError::WrongAgent => write!(f, "paquet emis pour un autre agent"),
            BundleError::Expired => write!(f, "paquet expire"),
            BundleError::Rollback { had, got } => write!(f, "paquet plus ancien que le precedent (audit_seq {got} < {had})"),
            BundleError::Unreadable(e) => write!(f, "paquet illisible : {e}"),
        }
    }
}

/// Decideur local : la politique d'UN agent, verifiee, prete a l'emploi.
pub struct LocalDecider {
    server_key: ed25519_dalek::VerifyingKey,
    agent: String,
    bundle: Option<Bundle>,
    rules: Vec<Rule>,
    ctx: RequestContext,
    default: DefaultPolicy,
    authors: PolicyAuthors,
    governed: authz::GovernedActions,
}

/// Resultat d'une decision locale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDecision {
    pub allowed: bool,
    pub reason: &'static str,
    pub rule: Option<String>,
}

impl From<Decision> for LocalDecision {
    fn from(d: Decision) -> Self {
        LocalDecision { allowed: d.allowed, reason: d.reason, rule: d.rule }
    }
}

impl LocalDecider {
    /// `server_key_hex` : la cle publique du serveur, recue hors bande.
    pub fn new(server_key_hex: &str, agent: &str) -> Result<Self, String> {
        let bytes: [u8; 32] = hex::decode(server_key_hex.trim()).ok().and_then(|b| b.try_into().ok())
            .ok_or("cle publique du serveur : 64 caracteres hex attendus")?;
        let server_key = ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|e| e.to_string())?;
        Ok(LocalDecider {
            server_key, agent: agent.to_string(), bundle: None, rules: Vec::new(), ctx: RequestContext::default(),
            default: DefaultPolicy::Deny, authors: PolicyAuthors::Anyone, governed: authz::GovernedActions::default(),
        })
    }

    pub fn bundle(&self) -> Option<&Bundle> {
        self.bundle.as_ref()
    }

    /// Charge un paquet (`bundle` et `bundle_sig` de la reponse du serveur).
    /// Rien ne change si le paquet est refuse.
    pub fn load(&mut self, bundle_b64: &str, signature_hex: &str, now: u64) -> Result<(), BundleError> {
        let json = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(bundle_b64.trim()).map_err(|_| BundleError::Encoding)?;
        let sig: [u8; 64] = hex::decode(signature_hex.trim()).ok().and_then(|b| b.try_into().ok()).ok_or(BundleError::BadSignature)?;
        use ed25519_dalek::Verifier;
        self.server_key
            .verify(&Bundle::signing_bytes(&json), &ed25519_dalek::Signature::from_bytes(&sig))
            .map_err(|_| BundleError::BadSignature)?;
        let b: Bundle = serde_json::from_slice(&json).map_err(|e| BundleError::Unreadable(e.to_string()))?;
        if b.version != BUNDLE_VERSION {
            return Err(BundleError::Unreadable(format!("version {}", b.version)));
        }
        if b.agent != self.agent {
            return Err(BundleError::WrongAgent);
        }
        if now > b.expires_at {
            return Err(BundleError::Expired);
        }
        if let Some(prev) = &self.bundle {
            if b.audit_seq < prev.audit_seq || (b.audit_seq == prev.audit_seq && b.issued_at < prev.issued_at) {
                return Err(BundleError::Rollback { had: prev.audit_seq, got: b.audit_seq });
            }
        }
        self.rules = b.rules.iter().map(|r| {
            let attrs: HashMap<String, String> = r.attrs.clone().into_iter().collect();
            Rule {
                subject: r.subject.clone(), object: r.object.clone(), modality: r.modality.clone(),
                authorized: r.authorized, author: None, reason: r.reason.clone(),
                why_ignored: (!r.authorized).then_some("not_policy_author"),
                conditions: Conditions::from_attrs(&attrs),
            }
        }).collect();
        let set = |v: &[String]| v.iter().cloned().collect::<HashSet<String>>();
        let mut ancestors = set(&b.principal_ancestors);
        ancestors.extend(b.groups.iter().map(|g| format!("group:{g}")));
        self.ctx = RequestContext {
            facts: set(&b.facts_true), false_facts: set(&b.facts_false),
            roles: set(&b.roles), groups: set(&b.groups),
            principal: Some(Entity {
                id: format!("agent:{}", b.agent),
                attrs: b.principal_attrs.as_ref().map(|m| m.clone().into_iter().collect()),
                ancestors,
            }),
            ..Default::default()
        };
        self.default = if b.default == "allow" { DefaultPolicy::Allow } else { DefaultPolicy::Deny };
        self.authors = if b.authors == "only" { PolicyAuthors::Only(vec!["*".into()]) } else { PolicyAuthors::Anyone };
        self.governed = authz::GovernedActions::parse(Some(&b.governed.join(",")));
        self.bundle = Some(b);
        Ok(())
    }

    /// Decide localement. `now` en secondes unix (les regles datees en
    /// dependent, et un paquet expire ne decide plus rien).
    pub fn decide(&self, action: &str, amount: Option<f64>, now: u64) -> LocalDecision {
        self.decide_on(action, amount, None, now)
    }

    /// Avec la ressource de la demande (2026-12-06) : son identifiant
    /// `<type>:<id>`, ses attributs (`None` : inconnus) et ses ancetres, tels
    /// que l'application les connait. Sans eux, une condition `when` sur la
    /// ressource est inconnue : prudence, comme sur le serveur.
    pub fn decide_on(&self, action: &str, amount: Option<f64>, resource: Option<&Entity>, now: u64) -> LocalDecision {
        let deny = |reason| LocalDecision { allowed: false, reason, rule: None };
        let Some(b) = &self.bundle else { return deny("no_bundle") };
        if now > b.expires_at {
            return deny("bundle_expired");
        }
        if !authz::is_valid_action(action) {
            return deny("missing_or_invalid_action");
        }
        if let Some(scope) = super::emergency::covering(b.stops.iter().map(String::as_str), &b.agent, Some(action)) {
            return LocalDecision { allowed: false, reason: "emergency_stop", rule: Some(scope.to_string()) };
        }
        if b.stops.iter().any(|s| s == "operator") {
            return LocalDecision { allowed: false, reason: "emergency_stop", rule: Some("operator".into()) };
        }
        if b.blocked.is_some() || b.server_only.iter().any(|p| matches(p, action)) {
            return deny("server_required");
        }
        if resource.is_some_and(|r| !super::policy_expr::is_entity_id(&r.id)) {
            return deny("invalid_resource");
        }
        let ctx = RequestContext { now, amount, resource: resource.cloned(), ..self.ctx.clone() };
        let history_bound = self.rules.iter().any(|r| r.object == action && needs_history(&r.conditions));
        if history_bound {
            return deny("server_required");
        }
        let d = authz::decide(&b.agent, Some(action), true, true, &self.rules, self.default, &self.authors, &ctx);
        authz::govern(d, Some(action), &self.governed).into()
    }
}

/// `voidguard_parser --decide-bundle` : lit sur l'entree standard
/// `{"server_key", "agent", "bundle", "bundle_sig", "load_now", "queries":
/// [{"action", "amount", "now"}]}` et ecrit les decisions en JSON. Sert aux
/// autres langages (et aux tests croises : le moteur Python doit rendre
/// exactement les memes decisions).
pub fn cli() -> i32 {
    use std::io::Read;
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        return 2;
    }
    let v: serde_json::Value = match serde_json::from_str(&input) {
        Ok(v) => v,
        Err(e) => {
            println!("{}", serde_json::json!({"error": format!("entree illisible : {e}")}));
            return 2;
        }
    };
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let mut d = match LocalDecider::new(&s("server_key"), &s("agent")) {
        Ok(d) => d,
        Err(e) => {
            println!("{}", serde_json::json!({"error": e}));
            return 2;
        }
    };
    let load_now = v.get("load_now").and_then(|x| x.as_u64()).unwrap_or(0);
    if let Err(e) = d.load(&s("bundle"), &s("bundle_sig"), load_now) {
        println!("{}", serde_json::json!({"error": e.to_string()}));
        return 1;
    }
    let out: Vec<serde_json::Value> = v.get("queries").and_then(|q| q.as_array()).cloned().unwrap_or_default().iter().map(|q| {
        let action = q.get("action").and_then(|x| x.as_str()).unwrap_or_default();
        let amount = q.get("amount").and_then(|x| x.as_f64());
        let now = q.get("now").and_then(|x| x.as_u64()).unwrap_or(load_now);
        let resource = q.get("resource").filter(|r| !r.is_null()).map(|r| Entity {
            id: r.get("id").and_then(|x| x.as_str()).unwrap_or_default().to_string(),
            attrs: r.get("attrs").and_then(|a| a.as_object()).map(|m| {
                m.iter().map(|(k, v)| (k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))).collect()
            }),
            ancestors: r.get("ancestors").and_then(|a| a.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default(),
        });
        let r = d.decide_on(action, amount, resource.as_ref(), now);
        serde_json::json!({"allowed": r.allowed, "reason": r.reason, "rule": r.rule})
    }).collect();
    println!("{}", serde_json::Value::Array(out));
    0
}

/// `voidguard_parser --decide-context` (2026-12-06) : la fonction `decide` du
/// serveur, sur un contexte COMPLET donne en JSON (historique compris), sans
/// paquet ni signature. Sert a verifier l'analyseur symbolique
/// (`sdk/python/voidguard_analyze.py`) : chaque exemple qu'il construit est rejoue
/// ici, et doit donner la decision qu'il annonce.
/// Entree : une liste de cas `{"agent", "action", "default", "authors",
/// "rules": [{subject, object, modality, authorized, attrs}], "ctx": {now,
/// amount, facts_true, facts_false, roles, groups, spent: [[t, montant]],
/// history: [[t, action]], resource: {id, attrs, ancestors}, principal: ...}}`.
pub fn context_cli() -> i32 {
    use std::io::Read;
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        return 2;
    }
    let cases: Vec<serde_json::Value> = match serde_json::from_str(&input) {
        Ok(v) => v,
        Err(e) => {
            println!("{}", serde_json::json!({"error": format!("entree illisible : {e}")}));
            return 2;
        }
    };
    let strs = |v: Option<&serde_json::Value>| -> Vec<String> {
        v.and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
    };
    let entity = |v: Option<&serde_json::Value>| -> Option<Entity> {
        let r = v.filter(|r| !r.is_null())?;
        Some(Entity {
            id: r.get("id").and_then(|x| x.as_str()).unwrap_or_default().to_string(),
            attrs: r.get("attrs").and_then(|a| a.as_object()).map(|m| {
                m.iter().map(|(k, v)| (k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))).collect()
            }),
            ancestors: strs(r.get("ancestors")).into_iter().collect(),
        })
    };
    let out: Vec<serde_json::Value> = cases.iter().map(|c| {
        let s = |k: &str| c.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
        let rules: Vec<Rule> = c.get("rules").and_then(|r| r.as_array()).cloned().unwrap_or_default().iter().map(|r| {
            let attrs: HashMap<String, String> = r.get("attrs").and_then(|a| a.as_object())
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect()).unwrap_or_default();
            let authorized = r.get("authorized").and_then(|x| x.as_bool()).unwrap_or(true);
            Rule {
                subject: r.get("subject").and_then(|x| x.as_str()).unwrap_or_default().to_string(),
                object: r.get("object").and_then(|x| x.as_str()).unwrap_or_default().to_string(),
                modality: r.get("modality").and_then(|x| x.as_str()).unwrap_or_default().to_string(),
                authorized, author: None, reason: None,
                why_ignored: (!authorized).then_some("not_policy_author"),
                conditions: Conditions::from_attrs(&attrs),
            }
        }).collect();
        let x = c.get("ctx").cloned().unwrap_or_default();
        let ctx = RequestContext {
            now: x.get("now").and_then(|v| v.as_u64()).unwrap_or(0),
            amount: x.get("amount").and_then(|v| v.as_str()).and_then(authz::parse_amount),
            facts: strs(x.get("facts_true")).into_iter().collect(),
            false_facts: strs(x.get("facts_false")).into_iter().collect(),
            roles: strs(x.get("roles")).into_iter().collect(),
            groups: strs(x.get("groups")).into_iter().collect(),
            spent: x.get("spent").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|p| {
                Some((p.get(0)?.as_u64()?, p.get(1)?.as_str().and_then(authz::parse_amount)?))
            }).collect()).unwrap_or_default(),
            history: x.get("history").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|p| {
                Some((p.get(0)?.as_u64()?, p.get(1)?.as_str()?.to_string()))
            }).collect()).unwrap_or_default(),
            resource: entity(x.get("resource")),
            principal: entity(x.get("principal")),
        };
        let default = if s("default") == "allow" { DefaultPolicy::Allow } else { DefaultPolicy::Deny };
        let authors = if s("authors") == "only" { PolicyAuthors::Only(vec!["*".into()]) } else { PolicyAuthors::Anyone };
        let d = authz::decide(&s("agent"), Some(&s("action")), true, true, &rules, default, &authors, &ctx);
        serde_json::json!({"allowed": d.allowed, "reason": d.reason, "rule": d.rule})
    }).collect();
    println!("{}", serde_json::Value::Array(out));
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    fn sample(agent: &str, seq: u64, issued: u64) -> Bundle {
        let rule = |m: &str, o: &str, attrs: &[(&str, &str)]| BundleRule {
            subject: agent.into(), object: o.into(), modality: m.into(), authorized: true, reason: None,
            attrs: attrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        };
        Bundle {
            version: BUNDLE_VERSION.into(), agent: agent.into(), issued_at: issued, expires_at: issued + 60, audit_seq: seq,
            default: "deny".into(), authors: "only".into(),
            rules: vec![
                rule("MAY", "refund_order", &[("amount_at_most", "100")]),
                rule("MUST_NOT", "wipe_db", &[]),
                rule("MAY", "liquidate", &[]),
                rule("MUST_NOT", "liquidate", &[("if_fact", "incident_open")]),
                rule("MAY", "send_email", &[("count_at_most", "3")]),
                rule("MAY", "refund_ticket", &[("resource_type", "ticket"), ("when", "resource.owner == principal.client")]),
                rule("MAY", "close_ticket", &[("when", "principal.level >= 2")]),
            ],
            facts_true: vec![], facts_false: vec![], roles: vec![], groups: vec![], stops: vec![],
            governed: vec![], server_only: vec!["wire_*".into()], blocked: None,
            principal_attrs: Some([("client".to_string(), "c7".to_string()), ("level".to_string(), "3".to_string())].into()),
            principal_ancestors: vec![],
        }
    }

    #[test]
    fn resource_conditions_are_decided_locally_with_the_principal_from_the_bundle() {
        let key = crate::signing::generate_signing_key();
        let mut d = LocalDecider::new(&hex::encode(key.verifying_key().to_bytes()), "bot").unwrap();
        let (b64, sig) = signed(&key, &sample("bot", 1, 1000));
        d.load(&b64, &sig, 1000).unwrap();
        let t = |owner: &str| Entity { id: "ticket:9".into(), attrs: Some([("owner".to_string(), owner.to_string())].into()), ancestors: HashSet::new() };
        assert!(d.decide_on("refund_ticket", None, Some(&t("c7")), 1001).allowed);
        assert!(!d.decide_on("refund_ticket", None, Some(&t("c8")), 1001).allowed);
        assert!(!d.decide("refund_ticket", None, 1001).allowed, "sans ressource : inconnu, pas de permission");
        let other = Entity { id: "order:9".into(), attrs: Some([("owner".to_string(), "c7".to_string())].into()), ancestors: HashSet::new() };
        assert!(!d.decide_on("refund_ticket", None, Some(&other), 1001).allowed, "autre type de ressource");
        assert!(d.decide("close_ticket", None, 1001).allowed, "attribut de l'agent, dans le paquet");
        let bad = Entity { id: "nocolon".into(), ..Default::default() };
        assert_eq!(d.decide_on("close_ticket", None, Some(&bad), 1001).reason, "invalid_resource");
    }

    fn signed(key: &ed25519_dalek::SigningKey, b: &Bundle) -> (String, String) {
        let (json, b64) = b.encode();
        (b64, hex::encode(key.sign(&Bundle::signing_bytes(&json)).to_bytes()))
    }

    #[test]
    fn decides_locally_like_the_server_and_refuses_what_it_cannot_know() {
        let key = crate::signing::generate_signing_key();
        let mut d = LocalDecider::new(&hex::encode(key.verifying_key().to_bytes()), "bot").unwrap();
        assert_eq!(d.decide("refund_order", Some(5.0), 1000).reason, "no_bundle");
        let (b64, sig) = signed(&key, &sample("bot", 10, 1000));
        d.load(&b64, &sig, 1000).unwrap();
        assert!(d.decide("refund_order", Some(80.0), 1001).allowed);
        assert_eq!(d.decide("refund_order", Some(500.0), 1001).reason, "conditions_not_met");
        assert_eq!(d.decide("wipe_db", None, 1001).rule.as_deref(), Some("MUST_NOT"));
        // Fait inconnu : l'interdiction tient (prudence), comme sur le serveur.
        assert!(!d.decide("liquidate", None, 1001).allowed);
        assert_eq!(d.decide("send_email", None, 1001).reason, "server_required");
        assert_eq!(d.decide("wire_transfer", Some(1.0), 1001).reason, "server_required");
        assert_eq!(d.decide("other", None, 1001).reason, "default_deny_no_explicit_permission");
        assert_eq!(d.decide("refund_order", Some(5.0), 2000).reason, "bundle_expired");
    }

    /// Vitesse : `cargo test --release --lib embedded::tests::speed -- --nocapture`.
    #[test]
    fn speed() {
        let key = crate::signing::generate_signing_key();
        let mut d = LocalDecider::new(&hex::encode(key.verifying_key().to_bytes()), "bot").unwrap();
        let (b64, sig) = signed(&key, &sample("bot", 1, 1000));
        d.load(&b64, &sig, 1000).unwrap();
        let n = 100_000;
        let t = std::time::Instant::now();
        let mut allowed = 0;
        for i in 0..n {
            allowed += d.decide("refund_order", Some((i % 200) as f64), 1001).allowed as usize;
        }
        let per = t.elapsed().as_secs_f64() / n as f64 * 1e6;
        eprintln!("[embedded] {per:.2} us par decision ({allowed} permises sur {n})");
        assert_eq!(allowed, n / 200 * 101);
    }

    #[test]
    fn a_forged_stale_or_foreign_bundle_changes_nothing() {
        let key = crate::signing::generate_signing_key();
        let other = crate::signing::generate_signing_key();
        let mut d = LocalDecider::new(&hex::encode(key.verifying_key().to_bytes()), "bot").unwrap();
        let (b64, sig) = signed(&key, &sample("bot", 10, 1000));
        d.load(&b64, &sig, 1000).unwrap();
        let (fb64, fsig) = signed(&other, &sample("bot", 11, 1001));
        assert!(matches!(d.load(&fb64, &fsig, 1001), Err(BundleError::BadSignature)));
        // Contenu modifie apres signature.
        let mut tampered = sample("bot", 12, 1002);
        let (json, _) = tampered.encode();
        let good_sig = hex::encode(key.sign(&Bundle::signing_bytes(&json)).to_bytes());
        tampered.default = "allow".into();
        assert!(matches!(d.load(&tampered.encode().1, &good_sig, 1002), Err(BundleError::BadSignature)));
        let (ob64, osig) = signed(&key, &sample("bot", 9, 1003));
        assert!(matches!(d.load(&ob64, &osig, 1003), Err(BundleError::Rollback { .. })));
        let (ab64, asig) = signed(&key, &sample("alice", 13, 1004));
        assert!(matches!(d.load(&ab64, &asig, 1004), Err(BundleError::WrongAgent)));
        let (eb64, esig) = signed(&key, &sample("bot", 14, 1000));
        assert!(matches!(d.load(&eb64, &esig, 5000), Err(BundleError::Expired)));
        // Le premier paquet decide toujours.
        assert!(d.decide("refund_order", Some(80.0), 1010).allowed);
        // Arret d'urgence dans un paquet plus recent : tout est refuse.
        let mut stopped = sample("bot", 20, 1010);
        stopped.stops = vec!["agent:bot".into()];
        let (sb64, ssig) = signed(&key, &stopped);
        d.load(&sb64, &ssig, 1010).unwrap();
        assert_eq!(d.decide("refund_order", Some(80.0), 1011).reason, "emergency_stop");
    }
}
