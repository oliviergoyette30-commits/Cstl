//! Preuves exigees (2026-12-10).
//!
//! Un agent sans plan connu d'avance lit une facture, puis paie. Aucune
//! signature ne dit que la facture est due, ni que l'IBAN qu'il a lu est le
//! bon. Une action peut donc exiger des PREUVES : des messages signes par des
//! sources independantes de l'agent (un lecteur de factures qui a verifie la
//! signature du courriel, le systeme de reception des marchandises...), dont
//! les champs doivent etre exactement ceux de l'appel.
//!
//!   AMTHE_EVIDENCE_SOURCES=invoice:reader_*,receipt:warehouse_*
//!   AMTHE_EVIDENCE_REQUIRED=wire_*:invoice(invoice_id;to_iban,amount,supplier)+receipt(invoice_id)
//!
//! Pour `wire_transfer`, l'argument `invoice_id` nomme une preuve `invoice`
//! deposee (`purpose=evidence`) par une source `reader_*`, et `to_iban`,
//! `amount` et `supplier` doivent etre ceux de la preuve ; une preuve
//! `receipt` du meme identifiant doit aussi exister. Sinon : refus
//! (`evidence_missing`, `evidence_mismatch`, `evidence_void`), quelles que
//! soient les regles. L'agent ne peut deposer aucune preuve : seule une source
//! nommee pour ce type le peut. Une source, un auteur de politique ou un
//! approbateur peut l'annuler (`status=void`, une facture contestee) ; la plus
//! recente gagne.
//!
//! Prudence : une entree mal ecrite rend l'action impossible
//! (`evidence_config_invalid`), jamais ouverte.

use serde_json::Value;

fn matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pattern == name,
    }
}

fn valid(v: &str) -> bool {
    super::action_authorization::is_valid_action(v)
}

/// Une preuve exigee : son type, l'argument qui porte son identifiant, et
/// les arguments qui doivent egaler ses champs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    pub kind: String,
    pub id_arg: String,
    pub fields: Vec<String>,
}

/// Les preuves qu'une action exige. `Err` : entree mal ecrite (prudence :
/// l'action est alors refusee).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub action: String,
    pub requires: Result<Vec<Requirement>, String>,
}

fn parse_requirement(r: &str) -> Option<Requirement> {
    let (kind, rest) = r.trim().split_once('(')?;
    let inner = rest.strip_suffix(')')?;
    let (id_arg, fields) = match inner.split_once(';') {
        Some((i, f)) => (i.trim(), f),
        None => (inner.trim(), ""),
    };
    let fields: Vec<String> = fields.split(',').map(|f| f.trim().to_string()).filter(|f| !f.is_empty()).collect();
    (valid(kind.trim()) && valid(id_arg) && fields.iter().all(|f| valid(f))).then(|| Requirement {
        kind: kind.trim().to_string(), id_arg: id_arg.to_string(), fields,
    })
}

/// Lit `AMTHE_EVIDENCE_REQUIRED` : `motif:type(arg_id;champ,champ)+type(arg_id)`,
/// separes par des virgules HORS parentheses.
pub fn parse_required(v: &str) -> Vec<Rule> {
    let mut entries = Vec::new();
    let (mut depth, mut cur) = (0i32, String::new());
    for c in v.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => { entries.push(std::mem::take(&mut cur)); continue; }
            _ => {}
        }
        cur.push(c);
    }
    entries.push(cur);
    entries.into_iter().map(|e| e.trim().to_string()).filter(|e| !e.is_empty()).map(|e| {
        match e.split_once(':') {
            Some((a, reqs)) if !a.trim().is_empty() => {
                let parsed: Option<Vec<Requirement>> = reqs.split('+').map(parse_requirement).collect();
                Rule {
                    action: a.trim().to_string(),
                    requires: parsed.filter(|p| !p.is_empty()).ok_or_else(|| e.clone()),
                }
            }
            // Sans action lisible : toutes les actions deviennent impossibles.
            _ => Rule { action: "*".to_string(), requires: Err(e.clone()) },
        }
    }).collect()
}

/// (type, motif de source) de `AMTHE_EVIDENCE_SOURCES`.
pub fn parse_sources(v: &str) -> Vec<(String, String)> {
    v.split(',').filter_map(|e| {
        let (k, s) = e.trim().split_once(':')?;
        (!k.trim().is_empty() && !s.trim().is_empty()).then(|| (k.trim().to_string(), s.trim().to_string()))
    }).collect()
}

#[derive(Debug, Clone, Default)]
pub struct EvidencePolicy {
    pub rules: Vec<Rule>,
    pub sources: Vec<(String, String)>,
}

impl EvidencePolicy {
    pub fn from_env() -> Self {
        EvidencePolicy {
            rules: parse_required(&std::env::var("AMTHE_EVIDENCE_REQUIRED").unwrap_or_default()),
            sources: parse_sources(&std::env::var("AMTHE_EVIDENCE_SOURCES").unwrap_or_default()),
        }
    }

    /// Cet agent peut-il deposer une preuve de ce type ?
    pub fn is_source(&self, kind: &str, agent: &str) -> bool {
        self.sources.iter().any(|(k, s)| k == kind && matches(s, agent))
    }

    /// Motifs d'action couverts (jamais decides en local).
    pub fn patterns(&self) -> impl Iterator<Item = &String> {
        self.rules.iter().map(|r| &r.action)
    }

    /// Les regles qui couvrent cette action.
    pub fn for_action<'a>(&'a self, action: &'a str) -> impl Iterator<Item = &'a Rule> + 'a {
        self.rules.iter().filter(move |r| matches(&r.action, action))
    }
}

/// Une preuve deposee, telle que le registre la rend (la plus recente).
#[derive(Debug, Clone, PartialEq)]
pub struct Stored {
    pub source: String,
    pub status: String,
    pub fields: Value,
}

/// Meme forme qu'une nouvelle valeur (espaces, tirets, casse) ; un nombre
/// se compare en nombre (`100` et `100.0`).
fn same(a: &Value, b: &Value) -> bool {
    let num = |v: &Value| match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|_| !s.trim().is_empty()),
        _ => None,
    };
    if let (Some(x), Some(y)) = (num(a), num(b)) {
        if matches!(a, Value::Number(_)) || matches!(b, Value::Number(_)) {
            return x == y;
        }
    }
    match (super::approval::normalize_value(a), super::approval::normalize_value(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Verifie un appel. `lookup(type, id)` rend la preuve la plus recente.
/// `Err((raison, regle))` : refus.
pub fn check(policy: &EvidencePolicy, action: &str, args: Option<&Value>,
             mut lookup: impl FnMut(&str, &str) -> Option<Stored>) -> Result<Vec<String>, (&'static str, String)> {
    let mut used = Vec::new();
    for rule in policy.for_action(action) {
        let reqs = rule.requires.as_ref().map_err(|_| ("evidence_config_invalid", format!("evidence:{}", rule.action)))?;
        for req in reqs {
            let tag = format!("evidence:{}", req.kind);
            let id = args.and_then(|a| a.get(&req.id_arg)).and_then(|v| match v {
                Value::String(s) if valid(s.trim()) => Some(s.trim().to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            }).ok_or(("evidence_missing", tag.clone()))?;
            let ev = lookup(&req.kind, &id).ok_or(("evidence_missing", tag.clone()))?;
            // Une annulation a ete permise a l'ecriture (source, auteur ou
            // approbateur) : elle l'emporte, d'ou qu'elle vienne.
            if ev.status != "valid" {
                return Err(("evidence_void", tag));
            }
            if !policy.is_source(&req.kind, &ev.source) {
                return Err(("evidence_missing", tag));
            }
            for f in &req.fields {
                match (args.and_then(|a| a.get(f)), ev.fields.get(f)) {
                    (Some(x), Some(y)) if same(x, y) => {}
                    _ => return Err(("evidence_mismatch", format!("{tag}.{f}"))),
                }
            }
            used.push(format!("{}:{id}", req.kind));
        }
    }
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy() -> EvidencePolicy {
        EvidencePolicy {
            rules: parse_required("wire_*:invoice(invoice_id;to_iban,amount,supplier)+receipt(invoice_id), refund:receipt(order)"),
            sources: parse_sources("invoice:reader_*, receipt:warehouse"),
        }
    }

    #[test]
    fn the_configuration_is_read_and_fails_closed() {
        let p = policy();
        assert_eq!(p.rules.len(), 2);
        assert_eq!(p.rules[0].requires.as_ref().unwrap()[0],
                   Requirement { kind: "invoice".into(), id_arg: "invoice_id".into(), fields: vec!["to_iban".into(), "amount".into(), "supplier".into()] });
        assert!(p.is_source("invoice", "reader_mail") && !p.is_source("receipt", "reader_mail") && !p.is_source("invoice", "bot"));
        for bad in ["wire_*:invoice", "wire_*:invoice(;x)", "wire_*:", ":invoice(a)", "wire_*:in voice(a)"] {
            let r = parse_required(bad);
            assert!(r.len() == 1 && r[0].requires.is_err(), "{bad}");
        }
        let bad = EvidencePolicy { rules: parse_required("garbage"), ..policy() };
        assert_eq!(check(&bad, "read_logs", None, |_, _| None).unwrap_err().0, "evidence_config_invalid");
    }

    #[test]
    fn the_call_must_match_a_valid_evidence_from_a_named_source() {
        let p = policy();
        let inv = Stored { source: "reader_mail".into(), status: "valid".into(),
                           fields: json!({"to_iban": "FR76 3000 0189", "amount": "100.00", "supplier": "Acme"}) };
        let rec = Stored { source: "warehouse".into(), status: "valid".into(), fields: json!({}) };
        let look = |inv: Stored, rec: Stored| move |k: &str, id: &str| match (k, id) {
            ("invoice", "INV-1") => Some(inv.clone()),
            ("receipt", "INV-1") => Some(rec.clone()),
            _ => None,
        };
        let call = json!({"invoice_id": "INV-1", "to_iban": "fr76-3000-0189", "amount": 100, "supplier": "ACME"});
        assert_eq!(check(&p, "wire_transfer", Some(&call), look(inv.clone(), rec.clone())).unwrap(),
                   vec!["invoice:INV-1".to_string(), "receipt:INV-1".to_string()]);
        let other_iban = json!({"invoice_id": "INV-1", "to_iban": "LT12 1000", "amount": 100, "supplier": "Acme"});
        assert_eq!(check(&p, "wire_transfer", Some(&other_iban), look(inv.clone(), rec.clone())).unwrap_err(),
                   ("evidence_mismatch", "evidence:invoice.to_iban".to_string()));
        let more = json!({"invoice_id": "INV-1", "to_iban": "FR7630000189", "amount": 100.5, "supplier": "Acme"});
        assert_eq!(check(&p, "wire_transfer", Some(&more), look(inv.clone(), rec.clone())).unwrap_err().0, "evidence_mismatch");
        let unknown = json!({"invoice_id": "INV-2", "to_iban": "FR7630000189", "amount": 100, "supplier": "Acme"});
        assert_eq!(check(&p, "wire_transfer", Some(&unknown), look(inv.clone(), rec.clone())).unwrap_err().0, "evidence_missing");
        assert_eq!(check(&p, "wire_transfer", None, look(inv.clone(), rec.clone())).unwrap_err().0, "evidence_missing");
        // Deposee par une source qui n'en a pas (ou plus) le droit : absente.
        let forged = Stored { source: "bot".into(), ..inv.clone() };
        assert_eq!(check(&p, "wire_transfer", Some(&call), look(forged, rec.clone())).unwrap_err().0, "evidence_missing");
        // Contestee : refus, quoi qu'en disent les champs.
        let void = Stored { status: "void".into(), ..inv.clone() };
        assert_eq!(check(&p, "wire_transfer", Some(&call), look(void, rec.clone())).unwrap_err().0, "evidence_void");
        // Sans reception : refus, rule=evidence:receipt.
        assert_eq!(check(&p, "wire_transfer", Some(&call), |k: &str, _: &str| (k == "invoice").then(|| inv.clone())).unwrap_err(),
                   ("evidence_missing", "evidence:receipt".to_string()));
        // Une action non couverte n'exige rien.
        assert!(check(&p, "read_logs", None, |_, _| None).unwrap().is_empty());
    }
}
