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
//! Rapprochement a trois voies (2026-12-10) : un champ peut porter une
//! tolerance, `amount~1%` (ecart relatif a la preuve) ou `amount~5` (ecart
//! absolu), pour un bon de commande face a la facture :
//!
//!   wire_*:invoice(invoice_id;to_iban,amount,supplier,po_id)+po(po_id;supplier,amount~1%)+receipt(po_id)
//!
//! Le montant paye doit alors etre celui de la facture, a 1 % au plus de
//! celui du bon de commande, pour une commande recue. Une tolerance ne vaut
//! que pour deux nombres ; sinon : `evidence_mismatch`.
//!
//! Une preuve ne sert qu'une fois (2026-12-10) : la premiere demande qui
//! obtient un jeton avec elle la retient (`request_id`) ; une autre demande
//! est refusee (`evidence_already_used`), sauf si le recu d'execution de la
//! premiere dit `failed`. `kind*(...)` marque un type reutilisable (un bon de
//! commande facture en plusieurs fois).
//!
//! Separation des taches (2026-12-10) : les preuves d'un meme appel doivent
//! venir de sources DIFFERENTES (`evidence_same_source`), et aucune de
//! l'agent qui demande (`evidence_self`). Celui qui cree le bon de commande ne
//! peut pas aussi declarer la reception.
//!
//! Fournisseur qui signe lui-meme (2026-12-10) : `invoice(...)^supplier`.
//! Un auteur de politique inscrit un fournisseur (`purpose=supplier_enroll`,
//! apres l'avoir rappele a un numero connu) : son nom, l'agent qui signe pour
//! lui et sa cle. Ensuite, pour un appel dont l'argument `supplier` nomme ce
//! fournisseur, la preuve doit etre deposee par CET agent
//! (`evidence_not_from_supplier`), dont la cle enregistree est toujours celle
//! inscrite (`supplier_key_changed` sinon : un humain doit reinscrire). Un
//! fournisseur non inscrit passe par les sources habituelles (le lecteur de
//! courriels DKIM).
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
    /// Tolerance par champ (meme ordre que `fields`) : `1%` ou `5`.
    pub tolerances: Vec<Option<String>>,
    /// `kind*(...)` : la meme preuve peut justifier plusieurs demandes.
    pub reusable: bool,
    /// `kind(...)^supplier` (2026-12-10) : si le fournisseur nomme par cet
    /// argument est inscrit, la preuve doit etre signee par SON agent, avec la
    /// cle inscrite ; sinon les sources habituelles valent.
    pub signed_by: Option<String>,
}

/// Le signataire inscrit d'un fournisseur, tel que le registre le rend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    pub agent: String,
    /// La cle enregistree de l'agent est toujours celle qu'un humain a inscrite.
    pub key_ok: bool,
}

/// Une preuve qui a justifie un appel : (type, identifiant, reutilisable).
pub type Used = (String, String, bool);

/// Une tolerance lisible : pourcentage de 0 a 100, ou ecart absolu >= 0.
fn tolerance(t: &str) -> Option<(f64, bool)> {
    let (n, pct) = match t.strip_suffix('%') { Some(n) => (n, true), None => (t, false) };
    let v: f64 = n.trim().parse().ok()?;
    (v.is_finite() && v >= 0.0 && (!pct || v <= 100.0)
        && n.trim().chars().all(|c| c.is_ascii_digit() || c == '.')).then_some((v, pct))
}

/// Les preuves qu'une action exige. `Err` : entree mal ecrite (prudence :
/// l'action est alors refusee).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub action: String,
    pub requires: Result<Vec<Requirement>, String>,
}

fn parse_requirement(r: &str) -> Option<Requirement> {
    let r = r.trim();
    let (r, signed_by) = match r.rsplit_once(")^") {
        Some((head, arg)) if valid(arg.trim()) => (format!("{head})"), Some(arg.trim().to_string())),
        Some(_) => return None,
        None => (r.to_string(), None),
    };
    let (kind, rest) = r.trim().split_once('(')?;
    let (kind, reusable) = match kind.trim().strip_suffix('*') { Some(k) => (k, true), None => (kind, false) };
    let inner = rest.strip_suffix(')')?;
    let (id_arg, fields) = match inner.split_once(';') {
        Some((i, f)) => (i.trim(), f),
        None => (inner.trim(), ""),
    };
    let mut names = Vec::new();
    let mut tolerances = Vec::new();
    for f in fields.split(',').map(str::trim).filter(|f| !f.is_empty()) {
        match f.split_once('~') {
            Some((n, t)) => {
                tolerance(t)?;
                names.push(n.trim().to_string());
                tolerances.push(Some(t.trim().to_string()));
            }
            None => { names.push(f.to_string()); tolerances.push(None); }
        }
    }
    (valid(kind.trim()) && valid(id_arg) && names.iter().all(|f| valid(f))).then(|| Requirement {
        kind: kind.trim().to_string(), id_arg: id_arg.to_string(), fields: names, tolerances, reusable, signed_by,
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
                    // Aucune preuve ne se valide elle-meme (2026-12-10) : celui qui
                    // recoit l'argent ne peut pas etre la seule preuve. Au moins une
                    // preuve doit venir d'une autre source que le fournisseur (`^`).
                    requires: parsed.filter(|p| !p.is_empty() && p.iter().any(|q| q.signed_by.is_none()))
                        .ok_or_else(|| e.clone()),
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
    /// `AMTHE_EVIDENCE_DUE_DAYS=N` (2026-12-10) : une preuve qui porte
    /// `due_date` (AAAA-MM-JJ) ne justifie aucun paiement plus de N jours
    /// avant cette date. `None` : pas de controle.
    pub due_days: Option<i64>,
}

impl EvidencePolicy {
    pub fn from_env() -> Self {
        EvidencePolicy {
            rules: parse_required(&std::env::var("AMTHE_EVIDENCE_REQUIRED").unwrap_or_default()),
            sources: parse_sources(&std::env::var("AMTHE_EVIDENCE_SOURCES").unwrap_or_default()),
            // Mal ecrit : 0 (pas avant l'echeance), jamais desactive en silence.
            due_days: std::env::var("AMTHE_EVIDENCE_DUE_DAYS").ok()
                .map(|v| v.trim().parse::<i64>().ok().filter(|n| (0..=365).contains(n)).unwrap_or(0)),
        }
    }

    /// Regles qui n'exigent QUE des preuves signees par le fournisseur
    /// (`^`) : le serveur refuse de demarrer avec elles.
    pub fn supplier_only_rules(&self) -> Vec<String> {
        self.rules.iter().filter_map(|r| match &r.requires {
            Err(text) => {
                let reqs = text.split_once(':').map(|(_, q)| q).unwrap_or("");
                let parts: Vec<Option<Requirement>> = reqs.split('+').map(parse_requirement).collect();
                (!parts.is_empty() && parts.iter().all(|p| p.as_ref().is_some_and(|q| q.signed_by.is_some())))
                    .then(|| text.clone())
            }
            Ok(_) => None,
        }).collect()
    }

    /// Cet agent peut-il deposer une preuve de ce type ?
    pub fn is_source(&self, kind: &str, agent: &str) -> bool {
        self.sources.iter().any(|(k, s)| k == kind && matches(s, agent))
    }

    /// Types de preuve qu'un fournisseur inscrit peut deposer lui-meme.
    pub fn supplier_kinds(&self) -> Vec<String> {
        self.rules.iter().filter_map(|r| r.requires.as_ref().ok()).flatten()
            .filter(|q| q.signed_by.is_some()).map(|q| q.kind.clone()).collect()
    }

    /// Ce qu'on demanderait aux fournisseurs pour cet appel (2026-12-09) :
    /// (fournisseur normalise, type, identifiant, champs attendus) pour chaque
    /// exigence `^fournisseur` dont l'appel donne le fournisseur et
    /// l'identifiant. Le serveur ne garde la demande que pour un fournisseur
    /// inscrit dont la preuve manque.
    pub fn supplier_asks(&self, action: &str, args: Option<&Value>) -> Vec<(String, String, String, Value)> {
        let mut out = Vec::new();
        for rule in self.for_action(action) {
            let Ok(reqs) = rule.requires.as_ref() else { continue };
            for req in reqs {
                let Some(arg) = &req.signed_by else { continue };
                let supplier = args.and_then(|a| a.get(arg)).and_then(super::approval::normalize_value);
                let id = args.and_then(|a| a.get(&req.id_arg)).and_then(|v| match v {
                    Value::String(s) if valid(s.trim()) => Some(s.trim().to_string()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                });
                if let (Some(s), Some(i)) = (supplier, id) {
                    let fields: serde_json::Map<String, Value> = req.fields.iter()
                        .filter_map(|f| args.and_then(|a| a.get(f)).map(|v| (f.clone(), v.clone()))).collect();
                    out.push((s, req.kind.clone(), i, Value::Object(fields)));
                }
            }
        }
        out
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

/// Deux nombres a la tolerance pres (relative a la preuve `b`).
fn close(a: &Value, b: &Value, tol: &str) -> bool {
    let num = |v: &Value| match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|x| x.is_finite()),
        _ => None,
    };
    match (num(a), num(b), tolerance(tol)) {
        (Some(x), Some(y), Some((t, pct))) => (x - y).abs() <= if pct { y.abs() * t / 100.0 } else { t } + 1e-9,
        _ => false,
    }
}

fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|x| x.is_finite()),
        _ => None,
    }
}

/// Ce que cet appel depense sur les preuves reutilisables (type, id, champ,
/// valeur) : a enregistrer quand le jeton est donne.
pub fn budget_spends(policy: &EvidencePolicy, action: &str, args: Option<&Value>) -> Vec<(String, String, String, f64)> {
    let mut out = Vec::new();
    for rule in policy.for_action(action) {
        let Ok(reqs) = &rule.requires else { continue };
        for req in reqs.iter().filter(|r| r.reusable) {
            let Some(id) = args.and_then(|a| a.get(&req.id_arg)).and_then(|v| match v {
                Value::String(s) if valid(s.trim()) => Some(s.trim().to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            }) else { continue };
            for f in &req.fields {
                if let Some(x) = args.and_then(|a| a.get(f)).and_then(number) {
                    out.push((req.kind.clone(), id.clone(), f.clone(), x));
                }
            }
        }
    }
    out
}

/// Verifie un appel. `lookup(type, id)` rend la preuve la plus recente.
/// `Err((raison, regle))` : refus.
pub fn check(policy: &EvidencePolicy, action: &str, agent: &str, args: Option<&Value>,
             mut lookup: impl FnMut(&str, &str) -> Option<Stored>,
             mut signer: impl FnMut(&str) -> Option<Signer>,
             mut spent: impl FnMut(&str, &str, &str) -> f64) -> Result<Vec<Used>, (&'static str, String)> {
    let mut used: Vec<Used> = Vec::new();
    let mut sources: Vec<(String, String)> = Vec::new();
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
            // Fournisseur inscrit : SEULE sa signature vaut, meme si une autre
            // source (le lecteur de courriels) a depose la preuve.
            let enrolled = match &req.signed_by {
                Some(arg) => {
                    let name = args.and_then(|a| a.get(arg)).and_then(super::approval::normalize_value)
                        .ok_or(("evidence_missing", tag.clone()))?;
                    signer(&name)
                }
                None => None,
            };
            match enrolled {
                Some(s) if ev.source != s.agent => return Err(("evidence_not_from_supplier", tag)),
                Some(s) if !s.key_ok => return Err(("supplier_key_changed", tag)),
                Some(_) => {}
                None if !policy.is_source(&req.kind, &ev.source) => return Err(("evidence_missing", tag)),
                None => {}
            }
            if ev.source == agent {
                return Err(("evidence_self", tag));
            }
            if sources.iter().any(|(k, s)| *s == ev.source && *k != req.kind) {
                return Err(("evidence_same_source", tag));
            }
            sources.push((req.kind.clone(), ev.source.clone()));
            // Facture pas encore due (2026-12-10) : refus jusqu'a N jours avant l'echeance.
            if let (Some(days), Some(due)) = (policy.due_days, ev.fields.get("due_date")) {
                let today = chrono::Utc::now().date_naive();
                match due.as_str().and_then(|d| chrono::NaiveDate::parse_from_str(d.trim(), "%Y-%m-%d").ok()) {
                    Some(d) if today >= d - chrono::Duration::days(days) => {}
                    Some(_) => return Err(("evidence_not_due", tag)),
                    None => return Err(("evidence_due_date_invalid", tag)),
                }
            }
            for (f, tol) in req.fields.iter().zip(&req.tolerances) {
                match (args.and_then(|a| a.get(f)), ev.fields.get(f)) {
                    // Preuve reutilisable (2026-12-10) : un champ chiffre est un BUDGET.
                    // Les paiements deja accordes sur elle, plus celui-ci, ne depassent
                    // pas sa valeur (tolerance comprise). Une commande payee en
                    // plusieurs fois ne peut plus etre payee au-dela de son montant.
                    (Some(x), Some(y)) if req.reusable && number(x).is_some() && number(y).is_some() => {
                        let (x, y) = (number(x).unwrap_or(f64::NAN), number(y).unwrap_or(f64::NAN));
                        let cap = match tol.as_deref().and_then(tolerance) {
                            Some((t, true)) => y + y.abs() * t / 100.0,
                            Some((t, false)) => y + t,
                            None if tol.is_some() => f64::NAN,
                            None => y,
                        };
                        let total = spent(&req.kind, &id, f) + x;
                        if !(x >= 0.0 && total <= cap + 1e-9) {
                            return Err(("evidence_budget_exceeded", format!("{tag}.{f}")));
                        }
                    }
                    (Some(x), Some(y)) if tol.as_deref().map_or_else(|| same(x, y), |t| close(x, y, t)) => {}
                    _ => return Err(("evidence_mismatch", format!("{tag}.{f}"))),
                }
            }
            used.push((req.kind.clone(), id, req.reusable));
        }
    }
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check_ns(p: &EvidencePolicy, action: &str, agent: &str, args: Option<&Value>,
                lookup: impl FnMut(&str, &str) -> Option<Stored>) -> Result<Vec<Used>, (&'static str, String)> {
        check(p, action, agent, args, lookup, |_| None, |_, _, _| 0.0)
    }

    fn policy() -> EvidencePolicy {
        EvidencePolicy {
            rules: parse_required("wire_*:invoice(invoice_id;to_iban,amount,supplier)+receipt(invoice_id), refund:receipt(order)"),
            sources: parse_sources("invoice:reader_*, receipt:warehouse"),
            due_days: None,
        }
    }

    #[test]
    fn the_configuration_is_read_and_fails_closed() {
        let p = policy();
        assert_eq!(p.rules.len(), 2);
        assert_eq!(p.rules[0].requires.as_ref().unwrap()[0],
                   Requirement { kind: "invoice".into(), id_arg: "invoice_id".into(), fields: vec!["to_iban".into(), "amount".into(), "supplier".into()],
                                 tolerances: vec![None, None, None], reusable: false, signed_by: None });
        assert!(p.is_source("invoice", "reader_mail") && !p.is_source("receipt", "reader_mail") && !p.is_source("invoice", "bot"));
        for bad in ["wire_*:po(p;amount~)", "wire_*:po(p;amount~-1%)", "wire_*:po(p;amount~101%)", "wire_*:po(p;amount~1e3)",
                    "wire_*:invoice", "wire_*:invoice(;x)", "wire_*:", ":invoice(a)", "wire_*:in voice(a)"] {
            let r = parse_required(bad);
            assert!(r.len() == 1 && r[0].requires.is_err(), "{bad}");
        }
        let bad = EvidencePolicy { rules: parse_required("garbage"), ..policy() };
        assert_eq!(check_ns(&bad, "read_logs", "bot", None, |_, _| None).unwrap_err().0, "evidence_config_invalid");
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
        assert_eq!(check_ns(&p, "wire_transfer", "bot", Some(&call), look(inv.clone(), rec.clone())).unwrap(),
                   vec![("invoice".to_string(), "INV-1".to_string(), false), ("receipt".to_string(), "INV-1".to_string(), false)]);
        let other_iban = json!({"invoice_id": "INV-1", "to_iban": "LT12 1000", "amount": 100, "supplier": "Acme"});
        assert_eq!(check_ns(&p, "wire_transfer", "bot", Some(&other_iban), look(inv.clone(), rec.clone())).unwrap_err(),
                   ("evidence_mismatch", "evidence:invoice.to_iban".to_string()));
        let more = json!({"invoice_id": "INV-1", "to_iban": "FR7630000189", "amount": 100.5, "supplier": "Acme"});
        assert_eq!(check_ns(&p, "wire_transfer", "bot", Some(&more), look(inv.clone(), rec.clone())).unwrap_err().0, "evidence_mismatch");
        let unknown = json!({"invoice_id": "INV-2", "to_iban": "FR7630000189", "amount": 100, "supplier": "Acme"});
        assert_eq!(check_ns(&p, "wire_transfer", "bot", Some(&unknown), look(inv.clone(), rec.clone())).unwrap_err().0, "evidence_missing");
        assert_eq!(check_ns(&p, "wire_transfer", "bot", None, look(inv.clone(), rec.clone())).unwrap_err().0, "evidence_missing");
        // Deposee par une source qui n'en a pas (ou plus) le droit : absente.
        let forged = Stored { source: "bot".into(), ..inv.clone() };
        assert_eq!(check_ns(&p, "wire_transfer", "bot", Some(&call), look(forged, rec.clone())).unwrap_err().0, "evidence_missing");
        // Contestee : refus, quoi qu'en disent les champs.
        let void = Stored { status: "void".into(), ..inv.clone() };
        assert_eq!(check_ns(&p, "wire_transfer", "bot", Some(&call), look(void, rec.clone())).unwrap_err().0, "evidence_void");
        // Sans reception : refus, rule=evidence:receipt.
        assert_eq!(check_ns(&p, "wire_transfer", "bot", Some(&call), |k: &str, _: &str| (k == "invoice").then(|| inv.clone())).unwrap_err(),
                   ("evidence_missing", "evidence:receipt".to_string()));
        // Une action non couverte n'exige rien.
        assert!(check_ns(&p, "read_logs", "bot", None, |_, _| None).unwrap().is_empty());
    }

    #[test]
    fn three_way_matching_allows_a_small_gap_with_the_purchase_order() {
        let p = EvidencePolicy {
            rules: parse_required("wire_*:invoice(invoice_id;to_iban,amount,supplier,po_id)+po(po_id;supplier,amount~1%)+receipt(po_id)"),
            sources: parse_sources("invoice:reader_*,po:erp,receipt:warehouse"),
            due_days: None,
        };
        let r = &p.rules[0].requires.as_ref().unwrap()[1];
        assert_eq!((r.fields.clone(), r.tolerances.clone()),
                   (vec!["supplier".to_string(), "amount".to_string()], vec![None, Some("1%".to_string())]));
        let store = |inv_amount: f64, po_amount: f64, received: bool| move |k: &str, id: &str| match (k, id) {
            ("invoice", "F-1") => Some(Stored { source: "reader_1".into(), status: "valid".into(),
                fields: json!({"to_iban": "FR76", "amount": inv_amount, "supplier": "acme", "po_id": "PO-7"}) }),
            ("po", "PO-7") => Some(Stored { source: "erp".into(), status: "valid".into(),
                fields: json!({"supplier": "acme", "amount": po_amount}) }),
            ("receipt", "PO-7") if received => Some(Stored { source: "warehouse".into(), status: "valid".into(), fields: json!({}) }),
            _ => None,
        };
        let call = |amount: f64| json!({"invoice_id": "F-1", "to_iban": "FR76", "amount": amount, "supplier": "acme", "po_id": "PO-7"});
        // facture 1005 pour un bon de 1000 : dans le 1 %
        assert_eq!(check_ns(&p, "wire_x", "bot", Some(&call(1005.0)), store(1005.0, 1000.0, true)).unwrap().len(), 3);
        // facture 1020 : surfacturation, refusee sur le bon de commande
        assert_eq!(check_ns(&p, "wire_x", "bot", Some(&call(1020.0)), store(1020.0, 1000.0, true)).unwrap_err(),
                   ("evidence_mismatch", "evidence:po.amount".to_string()));
        // jamais recue
        assert_eq!(check_ns(&p, "wire_x", "bot", Some(&call(1000.0)), store(1000.0, 1000.0, false)).unwrap_err(),
                   ("evidence_missing", "evidence:receipt".to_string()));
        // un autre bon de commande que celui de la facture
        let other = json!({"invoice_id": "F-1", "to_iban": "FR76", "amount": 1000, "supplier": "acme", "po_id": "PO-8"});
        assert_eq!(check_ns(&p, "wire_x", "bot", Some(&other), store(1000.0, 1000.0, true)).unwrap_err(),
                   ("evidence_mismatch", "evidence:invoice.po_id".to_string()));
        // une tolerance ne vaut que pour des nombres
        assert!(!close(&json!("abc"), &json!("abc"), "1%"));
        assert!(close(&json!("99"), &json!(100), "1%") && !close(&json!(98.9), &json!(100), "1%"));
        assert!(close(&json!(104), &json!(100), "5") && !close(&json!(106), &json!(100), "5"));
    }

    #[test]
    fn evidence_sources_must_be_separate_and_not_the_agent() {
        let p = EvidencePolicy {
            rules: parse_required("pay:po*(po_id;amount)+receipt(po_id)"),
            sources: parse_sources("po:erp_*,receipt:erp_*,receipt:bot"),
            due_days: None,
        };
        assert!(p.rules[0].requires.as_ref().unwrap()[0].reusable);
        let call = json!({"po_id": "PO-1", "amount": 10});
        let with = |po_src: &'static str, rec_src: &'static str| move |k: &str, _: &str| Some(Stored {
            source: if k == "po" { po_src.into() } else { rec_src.into() }, status: "valid".into(), fields: json!({"amount": 10}),
        });
        // Le meme systeme cree la commande et declare la reception : refuse.
        assert_eq!(check_ns(&p, "pay", "bot", Some(&call), with("erp_1", "erp_1")).unwrap_err(),
                   ("evidence_same_source", "evidence:receipt".to_string()));
        // L'agent qui paie ne fournit jamais sa propre preuve.
        assert_eq!(check_ns(&p, "pay", "bot", Some(&call), with("erp_1", "bot")).unwrap_err().0, "evidence_self");
        assert_eq!(check_ns(&p, "pay", "bot", Some(&call), with("erp_1", "erp_2")).unwrap(),
                   vec![("po".to_string(), "PO-1".to_string(), true), ("receipt".to_string(), "PO-1".to_string(), false)]);
    }

    #[test]
    fn an_enrolled_supplier_must_sign_its_own_invoice() {
        let p = EvidencePolicy {
            rules: parse_required("wire_*:invoice(invoice_id;to_iban,amount)^supplier+receipt(invoice_id)"),
            sources: parse_sources("invoice:reader_*,receipt:wh_*"),
            due_days: None,
        };
        // Aucune preuve ne se valide elle-meme : la facture du fournisseur seule
        // ne suffit jamais, une autre source est exigee.
        let only = EvidencePolicy { rules: parse_required("wire_*:invoice(invoice_id;amount)^supplier"), sources: vec![], due_days: None };
        assert!(only.rules[0].requires.is_err());
        assert_eq!(only.supplier_only_rules().len(), 1);
        assert!(p.supplier_only_rules().is_empty());
        assert_eq!(p.rules[0].requires.as_ref().unwrap()[0].signed_by.as_deref(), Some("supplier"));
        assert_eq!(p.supplier_kinds(), vec!["invoice".to_string()]);
        assert!(parse_required("wire:invoice(id)^").iter().all(|r| r.requires.is_err()));
        let call = json!({"invoice_id": "F1", "to_iban": "FR76", "amount": 10, "supplier": "ACME"});
        let ev = |src: &str| { let s = src.to_string(); move |kind: &str, _: &str| Some(Stored {
            source: if kind == "receipt" { "wh_1".into() } else { s.clone() },
            status: "valid".into(), fields: json!({"to_iban": "FR76", "amount": 10}) }) };
        let acme = |key_ok: bool| move |name: &str| (name == "acme").then(|| Signer { agent: "supplier_acme".into(), key_ok });
        // Inscrit : sa signature seulement, et avec la cle inscrite.
        assert_eq!(check(&p, "wire_s", "bot", Some(&call), ev("supplier_acme"), acme(true), |_, _, _| 0.0).unwrap().len(), 2);
        assert_eq!(check(&p, "wire_s", "bot", Some(&call), ev("reader_1"), acme(true), |_, _, _| 0.0).unwrap_err().0, "evidence_not_from_supplier");
        assert_eq!(check(&p, "wire_s", "bot", Some(&call), ev("supplier_acme"), acme(false), |_, _, _| 0.0).unwrap_err().0, "supplier_key_changed");
        // Non inscrit : le lecteur de courriels suffit ; un agent quelconque non.
        assert_eq!(check(&p, "wire_s", "bot", Some(&call), ev("reader_1"), |_| None, |_, _, _| 0.0).unwrap().len(), 2);
        assert_eq!(check(&p, "wire_s", "bot", Some(&call), ev("supplier_acme"), |_| None, |_, _, _| 0.0).unwrap_err().0, "evidence_missing");
        // Ce qu'on demanderait au fournisseur : ses champs, pas les autres.
        assert_eq!(p.supplier_asks("signed", Some(&call)), vec![]);
        let asks = p.supplier_asks("wire_s", Some(&call));
        assert_eq!(asks, vec![("acme".to_string(), "invoice".to_string(), "F1".to_string(), json!({"to_iban": "FR76", "amount": 10}))]);
        // Sans fournisseur dans l'appel : refus.
        let no_supplier = json!({"invoice_id": "F1", "to_iban": "FR76", "amount": 10});
        assert_eq!(check(&p, "wire_s", "bot", Some(&no_supplier), ev("reader_1"), |_| None, |_, _, _| 0.0).unwrap_err().0, "evidence_missing");
    }

    #[test]
    fn a_purchase_order_paid_in_instalments_cannot_exceed_its_amount() {
        let p = EvidencePolicy {
            rules: parse_required("pay_po:po*(po_id;amount~1%)+receipt(po_id)"),
            sources: parse_sources("po:erp_*,receipt:wh_*"), due_days: None,
        };
        let ev = |kind: &str, _: &str| Some(Stored {
            source: if kind == "po" { "erp_1".into() } else { "wh_1".into() },
            status: "valid".into(), fields: json!({"amount": 1000}) });
        let call = |amount: f64| json!({"po_id": "PO-1", "amount": amount});
        let run = |amount: f64, already: f64| check(&p, "pay_po", "bot", Some(&call(amount)), ev, |_| None, move |_, _, _| already);
        assert!(run(400.0, 0.0).is_ok());
        assert!(run(600.0, 400.0).is_ok());
        assert!(run(10.0, 1000.0).is_ok(), "tolerance de 1 %");
        assert_eq!(run(11.0, 1000.0).unwrap_err(), ("evidence_budget_exceeded", "evidence:po.amount".to_string()));
        assert_eq!(run(-5.0, 0.0).unwrap_err().0, "evidence_budget_exceeded");
        assert_eq!(budget_spends(&p, "pay_po", Some(&call(400.0))), vec![("po".into(), "PO-1".into(), "amount".into(), 400.0)]);
    }

    #[test]
    fn an_invoice_not_yet_due_is_not_paid() {
        let mut p = EvidencePolicy { rules: parse_required("pay:invoice(invoice_id)"), sources: parse_sources("invoice:reader_*"), due_days: Some(5) };
        let ev = |due: &'static str| move |_: &str, _: &str| Some(Stored {
            source: "reader_1".into(), status: "valid".into(), fields: json!({"due_date": due}) });
        let call = json!({"invoice_id": "F1"});
        assert!(check_ns(&p, "pay", "bot", Some(&call), ev("2020-01-01")).is_ok());
        assert_eq!(check_ns(&p, "pay", "bot", Some(&call), ev("2999-01-01")).unwrap_err().0, "evidence_not_due");
        assert_eq!(check_ns(&p, "pay", "bot", Some(&call), ev("bientot")).unwrap_err().0, "evidence_due_date_invalid");
        let soon = (chrono::Utc::now().date_naive() + chrono::Duration::days(3)).format("%Y-%m-%d").to_string();
        let soon: &'static str = Box::leak(soon.into_boxed_str());
        assert!(check_ns(&p, "pay", "bot", Some(&call), ev(soon)).is_ok());
        p.due_days = None;
        assert!(check_ns(&p, "pay", "bot", Some(&call), ev("2999-01-01")).is_ok());
    }
}
