//! Decideur externe : OPA ou Cedar derriere VOIDGUARD (2026-12-06, spec 7.10).
//!
//! Une entreprise a deja ses regles en Rego (OPA) ou en Cedar. Elle ne veut
//! pas les reecrire, mais il lui manque ce que ces moteurs ne font pas :
//! l'identite prouvee de l'agent, les arrets d'urgence, les mandats humains,
//! l'accord humain, le jeton signe que le systeme vise verifie, l'usage
//! unique et l'audit signe. Avec `VOIDGUARD_DECIDER`, VOIDGUARD garde tout cela et
//! demande la regle au moteur de l'entreprise :
//!
//! - `VOIDGUARD_DECIDER=opa:<url>` : `POST <url>` avec `{"input": {...}}` (API
//!   Data d'OPA, par exemple `http://127.0.0.1:8181/v1/data/voidguard/allow`).
//!   La reponse `{"result": true}` ou `{"result": {"allow": true}}` permet ;
//!   `false`, `{"allow": false}` ou un resultat absent (regle non definie)
//!   refuse. https obligatoire, sauf vers la machine elle-meme.
//! - `VOIDGUARD_DECIDER=cedar:<policies.cedar>` ou
//!   `cedar:<policies.cedar>;<entities.json>` : Cedar embarque (crate
//!   `cedar-policy`), principal `Agent::"<agent>"`, action
//!   `Action::"<action>"`, ressource `<type>::"<id>"` (ou `Resource::"none"`),
//!   contexte `{amount: decimal, args: {...}, request_id}`.
//! - `VOIDGUARD_DECIDER_ACTIONS=refund_*,wire_*` : les actions confiees au
//!   decideur (defaut : toutes).
//!
//! Combinaison (spec 7.10), pour une action confiee au decideur :
//! - un refus EXPLICITE de VOIDGUARD reste un refus (interdiction d'un auteur,
//!   arret d'urgence, identite non prouvee, montant illisible...) ;
//! - le refus PAR DEFAUT de VOIDGUARD (aucune regle) ne compte pas : le decideur
//!   tient lieu de politique ;
//! - sinon, il faut que le decideur permette. Refus du decideur :
//!   `reason=external_denied, rule=decider:<opa|cedar>`. Decideur
//!   injoignable, reponse illisible, ou erreur d'evaluation Cedar :
//!   `reason=decider_unavailable` (ferme par defaut).
//! - Ensuite, comme toujours : cycle de vie, mandats, accord humain, jeton.
//!
//! Le jeton signe ne change pas (un ancien garde le verifie toujours) ; la
//! reponse et l'audit disent `decider=<opa|cedar>`.
//!
//! Une configuration illisible (fichier Cedar invalide, URL non https...)
//! empeche le serveur de demarrer.

use std::sync::OnceLock;
use std::time::Duration;

pub enum Engine {
    Opa { url: String, client: reqwest::Client },
    Cedar { policies: Box<cedar_policy::PolicySet>, entities: Box<cedar_policy::Entities> },
}

pub struct Decider {
    pub engine: Engine,
    pub actions: Vec<String>,
}

/// Ce que le decideur sait de la demande. Tout vient d'un message deja
/// verifie (signature, identite, montant lisible).
pub struct Input<'a> {
    pub agent: &'a str,
    pub action: &'a str,
    /// Texte exact du montant, tel que l'agent l'a signe.
    pub amount: Option<&'a str>,
    /// `<type>:<id>`, deja valide.
    pub resource: Option<&'a str>,
    /// Arguments exacts (JSON), quand l'agent les a envoyes (`args_b64`).
    pub args: Option<serde_json::Value>,
    pub request_id: Option<&'a str>,
    /// Racine du mandat (humain), si la demande en porte un valide.
    pub on_behalf_of: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Allow,
    Deny,
    /// Injoignable, illisible ou erreur d'evaluation : traite comme un refus.
    Unavailable(String),
}

impl Decider {
    pub fn name(&self) -> &'static str {
        match self.engine {
            Engine::Opa { .. } => "opa",
            Engine::Cedar { .. } => "cedar",
        }
    }

    pub fn covers(&self, action: &str) -> bool {
        self.actions.iter().any(|p| match p.strip_suffix('*') {
            Some(prefix) => action.starts_with(prefix),
            None => p == action,
        })
    }

    pub fn from_values(spec: &str, actions: Option<&str>, timeout_ms: Option<&str>) -> Result<Decider, String> {
        let actions: Vec<String> = match actions.map(str::trim).filter(|a| !a.is_empty()) {
            None => vec!["*".to_string()],
            Some(a) => a.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        };
        for p in &actions {
            let stem = p.strip_suffix('*').unwrap_or(p);
            if stem.contains('*') || !stem.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) {
                return Err(format!("VOIDGUARD_DECIDER_ACTIONS : motif illisible {p:?}"));
            }
        }
        let timeout = match timeout_ms {
            None | Some("") => 2000,
            Some(t) => t.parse::<u64>().ok().filter(|t| (1..=60_000).contains(t))
                .ok_or_else(|| format!("VOIDGUARD_DECIDER_TIMEOUT_MS={t} : entier de 1 a 60000 attendu"))?,
        };
        let engine = if let Some(url) = spec.strip_prefix("opa:") {
            let local = ["http://127.0.0.1:", "http://127.0.0.1/", "http://localhost:", "http://localhost/", "http://[::1]:"];
            if !(url.starts_with("https://") || local.iter().any(|p| url.starts_with(p))) {
                return Err(format!("VOIDGUARD_DECIDER : {url} doit etre en https (sauf vers la machine elle-meme)"));
            }
            let client = reqwest::Client::builder()
                .timeout(Duration::from_millis(timeout))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| format!("VOIDGUARD_DECIDER : client HTTP : {e}"))?;
            Engine::Opa { url: url.to_string(), client }
        } else if let Some(paths) = spec.strip_prefix("cedar:") {
            let (pol_path, ent_path) = match paths.split_once(';') {
                Some((p, e)) => (p, Some(e)),
                None => (paths, None),
            };
            let src = std::fs::read_to_string(pol_path).map_err(|e| format!("VOIDGUARD_DECIDER : {pol_path} : {e}"))?;
            let policies: cedar_policy::PolicySet = src.parse()
                .map_err(|e: cedar_policy::ParseErrors| format!("VOIDGUARD_DECIDER : {pol_path} illisible : {e}"))?;
            let entities = match ent_path {
                None => cedar_policy::Entities::empty(),
                Some(p) => {
                    let json = std::fs::read_to_string(p).map_err(|e| format!("VOIDGUARD_DECIDER : {p} : {e}"))?;
                    cedar_policy::Entities::from_json_str(&json, None)
                        .map_err(|e| format!("VOIDGUARD_DECIDER : {p} illisible : {e}"))?
                }
            };
            Engine::Cedar { policies: Box::new(policies), entities: Box::new(entities) }
        } else {
            return Err(format!("VOIDGUARD_DECIDER={spec} : attendu opa:<url> ou cedar:<politiques.cedar>[;<entites.json>]"));
        };
        Ok(Decider { engine, actions })
    }

    pub async fn decide(&self, input: &Input<'_>) -> Outcome {
        match &self.engine {
            Engine::Opa { url, client } => opa(client, url, input).await,
            Engine::Cedar { policies, entities } => cedar(policies, entities, input),
        }
    }
}

static DECIDER: OnceLock<Option<Decider>> = OnceLock::new();

/// Lit `VOIDGUARD_DECIDER` une fois, au demarrage. Erreur -> le serveur ne demarre pas.
pub fn init() -> Result<Option<&'static Decider>, String> {
    if let Some(d) = DECIDER.get() {
        return Ok(d.as_ref());
    }
    let d = match std::env::var("VOIDGUARD_DECIDER").ok().filter(|v| !v.trim().is_empty()) {
        None => None,
        Some(spec) => Some(Decider::from_values(
            spec.trim(),
            std::env::var("VOIDGUARD_DECIDER_ACTIONS").ok().as_deref(),
            std::env::var("VOIDGUARD_DECIDER_TIMEOUT_MS").ok().as_deref(),
        )?),
    };
    Ok(DECIDER.get_or_init(|| d).as_ref())
}

/// Le decideur configure (None sans `VOIDGUARD_DECIDER`, ou si `init` a echoue).
pub fn get() -> Option<&'static Decider> {
    match DECIDER.get() {
        Some(d) => d.as_ref(),
        None => init().ok().flatten(),
    }
}

/// Le decideur couvre-t-il cette action ? Pour le mode embarque : une telle
/// action ne se decide pas localement (`server_required`).
pub fn covered_patterns() -> Vec<String> {
    get().map(|d| d.actions.clone()).unwrap_or_default()
}

fn opa_input(i: &Input<'_>) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    m.insert("agent".into(), i.agent.into());
    m.insert("action".into(), i.action.into());
    if let Some(a) = i.amount { m.insert("amount".into(), a.into()); }
    if let Some(r) = i.resource {
        m.insert("resource".into(), r.into());
        if let Some((t, id)) = r.split_once(':') {
            m.insert("resource_type".into(), t.into());
            m.insert("resource_id".into(), id.into());
        }
    }
    if let Some(a) = &i.args { m.insert("args".into(), a.clone()); }
    if let Some(r) = i.request_id { m.insert("request_id".into(), r.into()); }
    if let Some(o) = i.on_behalf_of { m.insert("on_behalf_of".into(), o.into()); }
    serde_json::json!({ "input": m })
}

/// Interprete la reponse de l'API Data d'OPA.
pub fn opa_result(body: &serde_json::Value) -> Outcome {
    match body.get("result") {
        // Regle non definie pour cette entree : rien ne permet.
        None => Outcome::Deny,
        Some(serde_json::Value::Bool(true)) => Outcome::Allow,
        Some(serde_json::Value::Bool(false)) => Outcome::Deny,
        Some(serde_json::Value::Object(o)) => match o.get("allow") {
            Some(serde_json::Value::Bool(true)) => Outcome::Allow,
            Some(serde_json::Value::Bool(false)) | None => Outcome::Deny,
            Some(_) => Outcome::Unavailable("opa: allow non booleen".into()),
        },
        Some(_) => Outcome::Unavailable("opa: resultat non booleen".into()),
    }
}

async fn opa(client: &reqwest::Client, url: &str, i: &Input<'_>) -> Outcome {
    let resp = match client.post(url).json(&opa_input(i)).send().await {
        Ok(r) => r,
        Err(e) => return Outcome::Unavailable(format!("opa: {e}")),
    };
    if !resp.status().is_success() {
        return Outcome::Unavailable(format!("opa: HTTP {}", resp.status().as_u16()));
    }
    match resp.bytes().await {
        Ok(b) if b.len() <= 1 << 20 => match serde_json::from_slice::<serde_json::Value>(&b) {
            Ok(v) => opa_result(&v),
            Err(_) => Outcome::Unavailable("opa: reponse illisible".into()),
        },
        Ok(_) => Outcome::Unavailable("opa: reponse trop grande".into()),
        Err(e) => Outcome::Unavailable(format!("opa: {e}")),
    }
}

/// Montant VOIDGUARD -> `decimal` Cedar (4 decimales au plus). Un montant que
/// Cedar ne peut pas representer exactement est une erreur, jamais arrondi.
fn cedar_decimal(amount: &str) -> Option<String> {
    let a = amount.trim();
    let (neg, digits) = match a.strip_prefix('-') { Some(r) => (true, r), None => (false, a.strip_prefix('+').unwrap_or(a)) };
    let (int, frac) = digits.split_once('.').unwrap_or((digits, ""));
    if int.is_empty() || !int.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let frac = frac.trim_end_matches('0');
    if frac.len() > 4 {
        return None;
    }
    let int = int.trim_start_matches('0');
    let s = format!("{}{}.{}", if neg { "-" } else { "" }, if int.is_empty() { "0" } else { int }, if frac.is_empty() { "0" } else { frac });
    // Borne de Cedar : i64 / 10^4.
    if int.len() > 14 { return None; }
    Some(s)
}

/// JSON -> valeur Cedar : pas de null ni de nombre non entier en Cedar ; un
/// nombre decimal devient son texte, un null est omis.
fn cedar_json(v: &serde_json::Value) -> Option<serde_json::Value> {
    use serde_json::Value as V;
    Some(match v {
        V::Null => return None,
        V::Bool(_) | V::String(_) => v.clone(),
        V::Number(n) => match n.as_i64() {
            Some(i) => V::from(i),
            None => V::String(n.to_string()),
        },
        V::Array(a) => V::Array(a.iter().filter_map(cedar_json).collect()),
        V::Object(o) => {
            // `__entity` / `__extn` seraient lus par Cedar comme des
            // references : un argument ne doit pas pouvoir en fabriquer.
            V::Object(o.iter().filter(|(k, _)| !k.starts_with("__")).filter_map(|(k, x)| cedar_json(x).map(|x| (k.clone(), x))).collect())
        }
    })
}

fn cedar_uid(ty: &str, id: &str) -> Result<cedar_policy::EntityUid, String> {
    let t: cedar_policy::EntityTypeName = ty.parse().map_err(|_| format!("cedar: type {ty:?} illisible"))?;
    Ok(cedar_policy::EntityUid::from_type_name_and_id(t, cedar_policy::EntityId::new(id)))
}

fn cedar(policies: &cedar_policy::PolicySet, entities: &cedar_policy::Entities, i: &Input<'_>) -> Outcome {
    let build = || -> Result<cedar_policy::Request, String> {
        let principal = cedar_uid("Agent", i.agent)?;
        let action = cedar_uid("Action", i.action)?;
        let resource = match i.resource.and_then(|r| r.split_once(':')) {
            Some((t, id)) => cedar_uid(t, id)?,
            None => cedar_uid("Resource", "none")?,
        };
        let mut ctx = serde_json::Map::new();
        if let Some(a) = i.amount {
            let d = cedar_decimal(a).ok_or_else(|| format!("cedar: montant {a} non representable en decimal"))?;
            ctx.insert("amount".into(), serde_json::json!({"__extn": {"fn": "decimal", "arg": d}}));
        }
        if let Some(args) = i.args.as_ref().and_then(cedar_json) {
            ctx.insert("args".into(), args);
        }
        if let Some(r) = i.request_id { ctx.insert("request_id".into(), r.into()); }
        if let Some(o) = i.on_behalf_of { ctx.insert("on_behalf_of".into(), o.into()); }
        let context = cedar_policy::Context::from_json_value(serde_json::Value::Object(ctx), None)
            .map_err(|e| format!("cedar: contexte : {e}"))?;
        cedar_policy::Request::new(principal, action, resource, context, None).map_err(|e| format!("cedar: requete : {e}"))
    };
    let request = match build() {
        Ok(r) => r,
        Err(e) => return Outcome::Unavailable(e),
    };
    let resp = cedar_policy::Authorizer::new().is_authorized(&request, policies, entities);
    // Cedar ignore une politique dont l'evaluation echoue : un `forbid` en
    // erreur ne compterait pas. Ferme par defaut : toute erreur refuse.
    if let Some(e) = resp.diagnostics().errors().next() {
        return Outcome::Unavailable(format!("cedar: {e}"));
    }
    match resp.decision() {
        cedar_policy::Decision::Allow => Outcome::Allow,
        cedar_policy::Decision::Deny => Outcome::Deny,
    }
}

/// Combine la decision de VOIDGUARD et celle du decideur (spec 7.10). `None`
/// quand l'action n'est pas confiee au decideur.
pub fn combine(
    d: super::action_authorization::Decision,
    outcome: &Outcome,
    engine: &'static str,
) -> super::action_authorization::Decision {
    use super::action_authorization::Decision;
    // Refus par defaut : aucune regle VOIDGUARD ne s'applique, le decideur tient
    // lieu de politique. Tout autre refus de VOIDGUARD reste un refus.
    let only_default = !d.allowed
        && matches!(d.reason, "default_deny_no_explicit_permission" | "governed_no_policy" | "conditions_not_met");
    if !d.allowed && !only_default {
        return d;
    }
    let rule = match engine { "opa" => "decider:opa", _ => "decider:cedar" };
    match outcome {
        Outcome::Allow if d.allowed => d,
        Outcome::Allow => Decision { allowed: true, reason: "external_permitted", rule: Some(rule.to_string()), ..d },
        Outcome::Deny => Decision { allowed: false, reason: "external_denied", rule: Some(rule.to_string()), ..d },
        Outcome::Unavailable(_) => Decision { allowed: false, reason: "decider_unavailable", rule: Some(rule.to_string()), ..d },
    }
}

/// `voidguard_parser --decider-check` : lit `{"decider": "<spec>", "requests":
/// [{agent, action, amount?, resource?, args?}]}` sur stdin et ecrit la
/// decision du moteur SEUL pour chacune (`allow`, `deny`, `unavailable`).
/// Sert de reference dans benchmark/external_decider_benchmark.py : ce que
/// decide le moteur quand on le croit sur parole, sans VOIDGUARD autour.
pub fn cli() -> i32 {
    // Appele depuis le `main` asynchrone : son propre fil, son propre runtime.
    std::thread::spawn(cli_inner).join().unwrap_or(2)
}

fn cli_inner() -> i32 {
    let mut raw = String::new();
    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut raw).is_err() {
        return 2;
    }
    let v: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => { eprintln!("entree illisible : {e}"); return 2; }
    };
    let d = match Decider::from_values(v["decider"].as_str().unwrap_or(""), None, None) {
        Ok(d) => d,
        Err(e) => { eprintln!("{e}"); return 2; }
    };
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(_) => return 2,
    };
    let empty = Vec::new();
    let out: Vec<&str> = v["requests"].as_array().unwrap_or(&empty).iter().map(|r| {
        let s = |k: &str| r.get(k).and_then(|x| x.as_str());
        let i = Input {
            agent: s("agent").unwrap_or(""), action: s("action").unwrap_or(""), amount: s("amount"),
            resource: s("resource"), args: r.get("args").cloned(), request_id: s("request_id"), on_behalf_of: s("on_behalf_of"),
        };
        match rt.block_on(d.decide(&i)) {
            Outcome::Allow => "allow",
            Outcome::Deny => "deny",
            Outcome::Unavailable(_) => "unavailable",
        }
    }).collect();
    println!("{}", serde_json::to_string(&out).unwrap_or_default());
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::action_authorization::Decision;

    fn dec(allowed: bool, reason: &'static str) -> Decision {
        Decision { allowed, reason, rule: None, conflict: false, superseded: false, ignored: 0, not_applicable: 0 }
    }

    fn input<'a>(agent: &'a str, action: &'a str, amount: Option<&'a str>, resource: Option<&'a str>) -> Input<'a> {
        Input { agent, action, amount, resource, args: None, request_id: None, on_behalf_of: None }
    }

    fn cedar_decider(src: &str, entities: Option<&str>) -> Decider {
        let dir = std::env::temp_dir().join(format!("voidguard_cedar_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("p.cedar");
        std::fs::write(&p, src).unwrap();
        let spec = match entities {
            Some(e) => {
                let ep = dir.join("e.json");
                std::fs::write(&ep, e).unwrap();
                format!("cedar:{};{}", p.display(), ep.display())
            }
            None => format!("cedar:{}", p.display()),
        };
        Decider::from_values(&spec, None, None).unwrap()
    }

    #[test]
    fn explicit_voidguard_denials_always_win() {
        for r in ["forbidden", "emergency_stop", "identity_not_proven", "invalid_amount"] {
            assert_eq!(combine(dec(false, r), &Outcome::Allow, "cedar").reason, r);
        }
    }

    #[test]
    fn default_deny_defers_to_the_decider_and_errors_close() {
        let d = combine(dec(false, "default_deny_no_explicit_permission"), &Outcome::Allow, "opa");
        assert!(d.allowed && d.reason == "external_permitted");
        let d = combine(dec(true, "permitted"), &Outcome::Deny, "opa");
        assert!(!d.allowed && d.reason == "external_denied" && d.rule.as_deref() == Some("decider:opa"));
        let d = combine(dec(true, "no_prohibition"), &Outcome::Unavailable("x".into()), "cedar");
        assert!(!d.allowed && d.reason == "decider_unavailable");
        assert_eq!(combine(dec(true, "permitted"), &Outcome::Allow, "opa").reason, "permitted");
    }

    #[test]
    fn opa_results() {
        use serde_json::json;
        assert_eq!(opa_result(&json!({"result": true})), Outcome::Allow);
        assert_eq!(opa_result(&json!({"result": {"allow": true, "x": 1}})), Outcome::Allow);
        assert_eq!(opa_result(&json!({"result": false})), Outcome::Deny);
        assert_eq!(opa_result(&json!({})), Outcome::Deny);
        assert_eq!(opa_result(&json!({"result": {}})), Outcome::Deny);
        assert!(matches!(opa_result(&json!({"result": "yes"})), Outcome::Unavailable(_)));
        assert!(matches!(opa_result(&json!({"result": {"allow": 1}})), Outcome::Unavailable(_)));
    }

    #[test]
    fn decimals_are_exact_or_refused() {
        assert_eq!(cedar_decimal("80").as_deref(), Some("80.0"));
        assert_eq!(cedar_decimal("0080.500").as_deref(), Some("80.5"));
        assert_eq!(cedar_decimal("1.2345").as_deref(), Some("1.2345"));
        assert_eq!(cedar_decimal("1.23456"), None);
        assert_eq!(cedar_decimal("1e3"), None);
        assert_eq!(cedar_decimal("123456789012345"), None);
    }

    #[test]
    fn cedar_decides_with_amount_resource_and_entities() {
        let d = cedar_decider(
            r#"permit(principal == Agent::"bot", action == Action::"refund_order", resource)
                 when { context.amount.lessThanOrEqual(decimal("100.0")) };
               permit(principal in Team::"billing", action == Action::"read_invoice", resource is invoice)
                 when { resource.owner == principal.client };
               forbid(principal, action, resource) when { context has args && context.args has iban && context.args.iban like "XX*" };"#,
            Some(r#"[{"uid": {"type": "Agent", "id": "ann"}, "attrs": {"client": "c42"}, "parents": [{"type": "Team", "id": "billing"}]},
                     {"uid": {"type": "Team", "id": "billing"}, "attrs": {}, "parents": []},
                     {"uid": {"type": "invoice", "id": "7"}, "attrs": {"owner": "c42"}, "parents": []},
                     {"uid": {"type": "invoice", "id": "8"}, "attrs": {"owner": "c99"}, "parents": []}]"#),
        );
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let run = |i: Input<'_>| rt.block_on(d.decide(&i));
        assert_eq!(run(input("bot", "refund_order", Some("80"), None)), Outcome::Allow);
        assert_eq!(run(input("bot", "refund_order", Some("100.00"), None)), Outcome::Allow);
        assert_eq!(run(input("bot", "refund_order", Some("100.01"), None)), Outcome::Deny);
        assert_eq!(run(input("eve", "refund_order", Some("1"), None)), Outcome::Deny);
        // Sans montant, `context.amount` manque : erreur d'evaluation -> ferme.
        assert!(matches!(run(input("bot", "refund_order", None, None)), Outcome::Unavailable(_)));
        assert!(matches!(run(input("bot", "refund_order", Some("1.00001"), None)), Outcome::Unavailable(_)));
        assert_eq!(run(input("ann", "read_invoice", None, Some("invoice:7"))), Outcome::Allow);
        assert_eq!(run(input("ann", "read_invoice", None, Some("invoice:8"))), Outcome::Deny);
        let mut i = input("bot", "refund_order", Some("5"), None);
        i.args = Some(serde_json::json!({"iban": "XX0012", "note": null, "rate": 1.5, "__entity": {"type": "Agent", "id": "x"}}));
        assert_eq!(run(i), Outcome::Deny);
        let mut i = input("bot", "refund_order", Some("5"), None);
        i.args = Some(serde_json::json!({"iban": "FR76"}));
        assert_eq!(run(i), Outcome::Allow);
    }

    #[test]
    fn bad_configurations_are_refused() {
        assert!(Decider::from_values("opa:http://evil.example/v1/data/x", None, None).is_err());
        assert!(Decider::from_values("opa:http://127.0.0.1:8181/v1/data/x", None, None).is_ok());
        assert!(Decider::from_values("rego:x", None, None).is_err());
        assert!(Decider::from_values("cedar:/nonexistent.cedar", None, None).is_err());
        assert!(Decider::from_values("opa:https://opa.example/x", Some("a*b"), None).is_err());
        assert!(Decider::from_values("opa:https://opa.example/x", None, Some("0")).is_err());
        let d = Decider::from_values("opa:https://opa.example/x", Some("refund_*, wipe_db"), None).unwrap();
        assert!(d.covers("refund_order") && d.covers("wipe_db") && !d.covers("wipe_dbx") && !d.covers("read"));
        let dir = std::env::temp_dir().join(format!("voidguard_cedar_bad_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("p.cedar"), "permit(principal, action, resource) when { ").unwrap();
        assert!(Decider::from_values(&format!("cedar:{}", dir.join("p.cedar").display()), None, None).is_err());
    }
}
