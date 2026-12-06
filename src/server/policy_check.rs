//! src/server/policy_check.rs -- VALIDATION des regles a la publication
//! (2026-12-06, spec section 7.11).
//!
//! Avant, une regle mal ecrite etait acceptee, puis traitee avec prudence au
//! moment de decider (une interdiction a condition illisible s'appliquait
//! toujours, une permission jamais). C'etait sur, mais muet : l'auteur ne
//! savait pas que sa regle ne faisait pas ce qu'il croyait. Pire, une
//! condition mal orthographiee (`amount_at_mots=100` sur un MAY) n'etait pas
//! une condition du tout : la permission valait pour TOUS les montants.
//!
//! Maintenant, le message entier est refuse, rien n'est stocke, et l'auteur
//! recoit `INTENT_PAYLOAD [purpose=policy_rejected, detail=...]` quand :
//!   * une condition connue a une valeur illisible (`amount_above=beaucoup`) ;
//!   * un attribut ressemble a une condition sans en etre une (faute de frappe) ;
//!   * `when=` ne se lit pas, ou ne se type pas contre les schemas d'entites
//!     (`SCHEMA subject=entity:<type>`) : attribut absent du schema, types
//!     incompatibles, ordre sur du texte ;
//!   * une entite (`type=entity`) est mal formee.

use std::collections::HashMap;

use super::action_authorization::Conditions;
use super::policy_expr::{self, EntitySchemas};

/// Attributs d'une relation qui ne sont pas des attributs d'entite.
const RELATION_KEYS: [&str; 4] = ["type", "subject", "object", "modality"];

fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Une condition probablement mal orthographiee : le nom de la vraie.
pub fn near_condition(key: &str) -> Option<&'static str> {
    if Conditions::KEYS.contains(&key) {
        return None;
    }
    let limit = if key.len() <= 6 { 1 } else { 2 };
    if let Some(k) = Conditions::KEYS.iter().find(|k| distance(key, k) <= limit) {
        return Some(k);
    }
    // Familles de conditions : un nom qui en a la forme sans en etre une.
    for (prefix, example) in [("amount_", "amount_above"), ("total_", "total_at_most"), ("count_", "count_at_most"),
                              ("valid_", "valid_until"), ("if_", "if_fact"), ("unless_", "unless_fact")] {
        if key.starts_with(prefix) {
            return Some(example);
        }
    }
    None
}

/// Entites et schemas d'entites : `None` si conformes.
fn entity_problem(r: &HashMap<String, String>) -> Option<String> {
    let subject = r.get("subject").map(String::as_str).unwrap_or("");
    if !policy_expr::is_entity_id(subject) {
        return Some(format!("entity {subject} : identifiant <type>:<id> attendu (type en minuscules)"));
    }
    let etype = subject.split_once(':').map(|(t, _)| t).unwrap_or("");
    if r.get("object").map(String::as_str) != Some(etype) {
        return Some(format!("entity {subject} : object doit etre son type ({etype})"));
    }
    if r.contains_key("modality") {
        return Some(format!("entity {subject} : une entite n'a pas de modalite"));
    }
    for k in r.keys().filter(|k| !RELATION_KEYS.contains(&k.as_str())) {
        // Ces noms ont leur propre colonne dans le stockage : ils ne
        // reviendraient pas comme attributs de l'entite.
        if ["id", "sigma", "tau", "layer", "weight", "coref_with", "reason"].contains(&k.as_str()) || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || k.as_bytes()[0].is_ascii_digit() {
            return Some(format!("entity {subject} : nom d'attribut refuse : {k}"));
        }
    }
    None
}

/// Premiere raison de refuser ces relations, ou `None`.
pub fn violation(relations: &[HashMap<String, String>], schemas: &EntitySchemas) -> Option<String> {
    for r in relations {
        let ty = r.get("type").map(String::as_str).unwrap_or("");
        if ty == "entity" {
            if let Some(p) = entity_problem(r) {
                return Some(p);
            }
            continue;
        }
        if ty == "SCHEMA" {
            if let Some(t) = r.get("subject").and_then(|s| s.strip_prefix("entity:")) {
                if !policy_expr::is_entity_id(&format!("{t}:x")) {
                    return Some(format!("SCHEMA entity:{t} : type d'entite invalide"));
                }
                if r.contains_key("id") {
                    return Some(format!("SCHEMA entity:{t} : id est reserve"));
                }
            }
            continue;
        }
        if !r.contains_key("modality") {
            continue;
        }
        let who = format!("{} {} {}", r.get("modality").map(String::as_str).unwrap_or(""),
                          r.get("subject").map(String::as_str).unwrap_or(""), r.get("object").map(String::as_str).unwrap_or(""));
        for k in r.keys() {
            if let Some(real) = near_condition(k) {
                return Some(format!("{who} : {k} n'est pas une condition (vouliez-vous {real} ?)"));
            }
        }
        if let Some(src) = r.get("when") {
            if let Err(e) = policy_expr::parse(src) {
                return Some(format!("{who} : when illisible : {e}"));
            }
        }
        let c = Conditions::from_attrs(r);
        if let Some(bad) = c.invalid.first() {
            return Some(format!("{who} : condition illisible : {bad}"));
        }
        if let Some(e) = &c.when {
            if let Err(err) = policy_expr::typecheck(e, c.resource_type.as_deref(), schemas) {
                return Some(format!("{who} : when mal type : {err}"));
            }
            if let Some(t) = &c.resource_type {
                if let Some(other) = resource_type_conflict(e, t) {
                    return Some(format!("{who} : resource_type={t} mais when exige resource.type == '{other}'"));
                }
            }
        }
    }
    None
}

/// `resource.type == 'x'` en tete de conjonction, avec un autre type que `resource_type`.
fn resource_type_conflict(e: &policy_expr::Expr, t: &str) -> Option<String> {
    use policy_expr::{Expr, Op, Operand, Scope, Val};
    match e {
        Expr::And(a, b) => resource_type_conflict(a, t).or_else(|| resource_type_conflict(b, t)),
        Expr::Cmp(Operand::Ref(Scope::Resource, Some(a)), Op::Eq, Operand::Lit(Val::Str(x)))
        | Expr::Cmp(Operand::Lit(Val::Str(x)), Op::Eq, Operand::Ref(Scope::Resource, Some(a)))
            if a == "type" && x != t => Some(x.clone()),
        _ => None,
    }
}

/// Schemas d'entites tires des schemas de relations (`entity:<type>` -> colonnes).
pub fn entity_schemas(all: &HashMap<String, Vec<(String, String)>>) -> EntitySchemas {
    all.iter()
        .filter_map(|(k, cols)| k.strip_prefix("entity:").map(|t| (t.to_string(), cols.iter().cloned().collect())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn rule(extra: &[(&str, &str)]) -> HashMap<String, String> {
        let mut r = m(&[("type", "PERFORM"), ("subject", "bot"), ("object", "refund"), ("modality", "MAY")]);
        r.extend(m(extra));
        r
    }

    #[test]
    fn typos_and_bad_values_are_refused() {
        let none = EntitySchemas::new();
        assert_eq!(violation(&[rule(&[("amount_at_most", "100"), ("reason", "ok")])], &none), None);
        assert!(violation(&[rule(&[("amount_at_mots", "100")])], &none).unwrap().contains("vouliez-vous amount_at_most"));
        assert!(violation(&[rule(&[("unles_fact", "x")])], &none).unwrap().contains("unless_fact"));
        assert!(violation(&[rule(&[("amount_below", "5")])], &none).unwrap().contains("n'est pas une condition"));
        assert!(violation(&[rule(&[("amount_above", "beaucoup")])], &none).unwrap().contains("illisible"));
        assert!(violation(&[rule(&[("when", "resource.owner = 'x'")])], &none).unwrap().contains("when illisible"));
        assert!(violation(&[rule(&[("resource_type", "Order")])], &none).is_some());
        assert_eq!(violation(&[rule(&[("sigma", "0.9"), ("amends", "p1")])], &none), None, "autres attributs : permis");
        // Une relation sans modalite n'est pas une regle.
        assert_eq!(violation(&[m(&[("type", "STATE"), ("subject", "a"), ("object", "b"), ("amount_abov", "x")])], &none), None);
    }

    #[test]
    fn when_is_typed_against_entity_schemas() {
        let all: HashMap<String, Vec<(String, String)>> = [("entity:order".to_string(), vec![("owner".into(), "str".into()), ("total".into(), "num".into())])].into();
        let s = entity_schemas(&all);
        assert_eq!(violation(&[rule(&[("resource_type", "order"), ("when", "resource.total <= 500")])], &s), None);
        assert!(violation(&[rule(&[("resource_type", "order"), ("when", "resource.totl <= 500")])], &s).unwrap().contains("absent du schema"));
        assert!(violation(&[rule(&[("resource_type", "order"), ("when", "resource.owner > 3")])], &s).unwrap().contains("mal type"));
        assert!(violation(&[rule(&[("resource_type", "order"), ("when", "resource.type == 'invoice'")])], &s).unwrap().contains("resource_type=order"));
    }

    #[test]
    fn entities_are_checked() {
        let none = EntitySchemas::new();
        assert_eq!(violation(&[m(&[("type", "entity"), ("subject", "order:42"), ("object", "order"), ("owner", "c7")])], &none), None);
        assert!(violation(&[m(&[("type", "entity"), ("subject", "order42"), ("object", "order")])], &none).is_some());
        assert!(violation(&[m(&[("type", "entity"), ("subject", "order:42"), ("object", "invoice")])], &none).is_some());
        assert!(violation(&[m(&[("type", "entity"), ("subject", "order:42"), ("object", "order"), ("id", "x")])], &none).is_some());
        assert!(violation(&[m(&[("type", "SCHEMA"), ("subject", "entity:Bad"), ("object", "v1")])], &none).is_some());
    }
}
