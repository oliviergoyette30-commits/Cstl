//! Mandats (2026-12-05, spec 7.9) : intention humaine et delegation.
//!
//! Deux lacunes face aux concurrents directs, un seul mecanisme :
//!   - **intention humaine** (aiAuthZ) : une action listee dans
//!     `VOIDGUARD_INTENT_ACTIONS` n'est permise que si elle decoule d'une demande
//!     SIGNEE d'un humain (`VOIDGUARD_PRINCIPALS`). Un agent piege par une
//!     injection n'a pas cette demande : il n'obtient rien, meme si les
//!     regles le permettraient ;
//!   - **delegation** (Mandato, Okta) : un agent transmet a un autre une
//!     PARTIE de ses droits (actions, montant maximal, expiration, nombre
//!     d'usages), qui ne depasse jamais ce que le delegant peut faire
//!     lui-meme ; une sous-delegation ne peut que restreindre.
//!
//! Un mandat est un message signe `purpose=mandate_grant` :
//! `mandate_id, holder, actions=a|b|prefixe*, expires_at, max_amount?, uses?,
//! parent?, args_sha256?, text_sha256?`. L'agent le cite ensuite dans sa
//! demande (`action_request, mandate=<id>`). Toute la chaine est reverifiee
//! a chaque usage : expiration, revocation, portee, montant, arguments.

pub const MAX_DEPTH: usize = 5;
pub const MAX_TTL_SECS: i64 = 30 * 86400;

#[derive(Debug, Clone, PartialEq)]
pub struct Mandate {
    pub id: String,
    pub issuer: String,
    pub holder: String,
    pub actions: Vec<String>,
    pub max_amount: Option<f64>,
    pub expires_at: i64,
    /// Usages restants ; `None` : illimite jusqu'a l'expiration.
    pub uses_left: Option<i64>,
    pub parent: Option<String>,
    /// Le mandat ne vaut que pour ces arguments exacts (spec 7.8).
    pub args_sha256: Option<String>,
    /// Empreinte du texte de la demande humaine (aiAuthZ), pour l'audit.
    pub text_sha256: Option<String>,
    pub revoked: bool,
}

fn patterns_from(v: Option<String>) -> Vec<String> {
    v.unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

fn pattern_matches(p: &str, name: &str) -> bool {
    match p.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => p == name,
    }
}

/// Humains dont un mandat vaut intention (`VOIDGUARD_PRINCIPALS`, noms ou `prefixe*`).
pub fn principals() -> Vec<String> {
    patterns_from(std::env::var("VOIDGUARD_PRINCIPALS").ok())
}

pub fn is_principal(name: &str) -> bool {
    principals().iter().any(|p| pattern_matches(p, name))
}

/// Actions qui exigent une intention humaine (`VOIDGUARD_INTENT_ACTIONS`).
pub fn intent_required(action: &str) -> bool {
    patterns_from(std::env::var("VOIDGUARD_INTENT_ACTIONS").ok()).iter().any(|p| pattern_matches(p, action))
}

/// Motif d'action valide : un nom d'action, ou un prefixe suivi de `*`.
pub fn valid_pattern(p: &str) -> bool {
    p == "*" || super::action_authorization::is_valid_action(p.strip_suffix('*').unwrap_or(p))
}

/// `a|b|prefixe*` -> motifs ; `None` si vide, trop long ou invalide.
pub fn parse_actions(v: &str) -> Option<Vec<String>> {
    let out: Vec<String> = v.split('|').map(|s| s.trim().to_string()).collect();
    (!out.is_empty() && out.len() <= 32 && out.iter().all(|p| valid_pattern(p))).then_some(out)
}

pub fn covers(patterns: &[String], action: &str) -> bool {
    patterns.iter().any(|p| pattern_matches(p, action))
}

/// Chaque motif de `child` est-il couvert par `parent` ? (Une
/// sous-delegation ne peut que restreindre.)
pub fn subset(child: &[String], parent: &[String]) -> bool {
    child.iter().all(|c| match c.strip_suffix('*') {
        None => covers(parent, c),
        Some(prefix) => parent.iter().any(|p| p.strip_suffix('*').is_some_and(|q| prefix.starts_with(q))),
    })
}

/// Un nouveau mandat est-il recevable ? `parent` : le mandat qu'il restreint.
pub fn check_grant(m: &Mandate, parent: Option<&Mandate>, now: i64) -> Result<(), &'static str> {
    if m.holder == m.issuer {
        return Err("self_mandate");
    }
    if m.expires_at <= now {
        return Err("mandate_expired");
    }
    if m.expires_at > now + MAX_TTL_SECS {
        return Err("mandate_too_long");
    }
    if m.uses_left.is_some_and(|u| u <= 0) {
        return Err("invalid_uses");
    }
    if let Some(p) = parent {
        if p.holder != m.issuer {
            return Err("not_parent_holder");
        }
        if p.revoked || p.expires_at <= now {
            return Err("parent_not_valid");
        }
        if !subset(&m.actions, &p.actions) {
            return Err("scope_exceeds_parent");
        }
        if p.max_amount.is_some_and(|pa| m.max_amount.is_none_or(|a| a > pa)) {
            return Err("amount_exceeds_parent");
        }
        if m.expires_at > p.expires_at {
            return Err("expiry_exceeds_parent");
        }
        if p.args_sha256.is_some() && m.args_sha256 != p.args_sha256 {
            return Err("args_differ_from_parent");
        }
    }
    Ok(())
}

/// Ce qu'un mandat valide apporte a la decision.
#[derive(Debug, Clone, PartialEq)]
pub struct Granted {
    /// L'auteur du mandat racine.
    pub root: String,
    /// La racine est un humain de `VOIDGUARD_PRINCIPALS` : intention humaine.
    pub human_intent: bool,
    /// Agents (non humains) de la chaine, qui doivent eux-memes avoir le droit.
    pub delegators: Vec<String>,
}

/// La chaine `chain` (le mandat cite d'abord, la racine en dernier) permet-elle
/// a `holder` de faire `action` (montant, arguments) maintenant ?
pub fn check_use(chain: &[Mandate], holder: &str, action: &str, amount: Option<f64>, args_sha256: Option<&str>,
                 now: i64, is_principal: impl Fn(&str) -> bool) -> Result<Granted, &'static str> {
    let Some(first) = chain.first() else { return Err("mandate_unknown") };
    if first.holder != holder {
        return Err("mandate_not_for_sender");
    }
    if chain.len() > MAX_DEPTH {
        return Err("mandate_too_deep");
    }
    let mut delegators = Vec::new();
    for (i, m) in chain.iter().enumerate() {
        if m.revoked {
            return Err("mandate_revoked");
        }
        if now > m.expires_at {
            return Err("mandate_expired");
        }
        if !covers(&m.actions, action) {
            return Err("mandate_scope");
        }
        if let Some(max) = m.max_amount {
            // Prudence : un mandat plafonne exige un montant dans la demande.
            if amount.is_none_or(|a| a > max) {
                return Err("mandate_amount");
            }
        }
        if m.args_sha256.is_some() && m.args_sha256.as_deref() != args_sha256 {
            return Err("mandate_args");
        }
        if let Some(next) = chain.get(i + 1) {
            if m.parent.as_deref() != Some(next.id.as_str()) || next.holder != m.issuer {
                return Err("mandate_chain_broken");
            }
        } else if m.parent.is_some() {
            return Err("mandate_chain_broken");
        }
        if !is_principal(&m.issuer) {
            delegators.push(m.issuer.clone());
        }
    }
    if first.uses_left.is_some_and(|u| u <= 0) {
        return Err("mandate_used_up");
    }
    let root = chain.last().map(|m| m.issuer.clone()).unwrap_or_default();
    Ok(Granted { human_intent: is_principal(&root), root, delegators })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(id: &str, issuer: &str, holder: &str, actions: &[&str], parent: Option<&str>) -> Mandate {
        Mandate {
            id: id.into(), issuer: issuer.into(), holder: holder.into(),
            actions: actions.iter().map(|s| s.to_string()).collect(),
            max_amount: None, expires_at: 2000, uses_left: None, parent: parent.map(str::to_string),
            args_sha256: None, text_sha256: None, revoked: false,
        }
    }
    fn human(n: &str) -> bool { n.starts_with("human_") }

    #[test]
    fn patterns_and_subsets() {
        assert_eq!(parse_actions("refund_order|read_*"), Some(vec!["refund_order".into(), "read_*".into()]));
        assert_eq!(parse_actions("a,b"), None);
        assert_eq!(parse_actions(""), None);
        let parent = vec!["refund_order".to_string(), "read_*".to_string()];
        assert!(subset(&["read_logs".into(), "read_db*".into()], &parent));
        assert!(!subset(&["refund_*".into()], &parent));
        assert!(!subset(&["wipe_db".into()], &parent));
        assert!(subset(&["anything".into()], &["*".into()]));
    }

    #[test]
    fn a_sub_delegation_can_only_restrict() {
        let mut p = m("p", "alice_bot", "bob", &["refund_*"], None);
        p.max_amount = Some(100.0);
        let ok = Mandate { max_amount: Some(50.0), expires_at: 1500, ..m("c", "bob", "carol", &["refund_order"], Some("p")) };
        assert_eq!(check_grant(&ok, Some(&p), 1000), Ok(()));
        assert_eq!(check_grant(&Mandate { max_amount: None, ..ok.clone() }, Some(&p), 1000), Err("amount_exceeds_parent"));
        assert_eq!(check_grant(&Mandate { actions: vec!["wipe_db".into()], ..ok.clone() }, Some(&p), 1000), Err("scope_exceeds_parent"));
        assert_eq!(check_grant(&Mandate { expires_at: 2500, ..ok.clone() }, Some(&p), 1000), Err("expiry_exceeds_parent"));
        assert_eq!(check_grant(&Mandate { issuer: "eve".into(), ..ok.clone() }, Some(&p), 1000), Err("not_parent_holder"));
        assert_eq!(check_grant(&m("x", "bob", "bob", &["a"], None), None, 1000), Err("self_mandate"));
        assert_eq!(check_grant(&Mandate { expires_at: 1000 + MAX_TTL_SECS + 1, ..m("x", "a", "b", &["a"], None) }, None, 1000), Err("mandate_too_long"));
    }

    #[test]
    fn use_checks_the_whole_chain() {
        let root = Mandate { max_amount: Some(100.0), ..m("r", "human_ana", "bot1", &["refund_*"], None) };
        let leaf = Mandate { uses_left: Some(1), ..m("l", "bot1", "bot2", &["refund_order"], Some("r")) };
        let chain = vec![leaf.clone(), root.clone()];
        let g = check_use(&chain, "bot2", "refund_order", Some(80.0), None, 1000, human).unwrap();
        assert!(g.human_intent && g.root == "human_ana" && g.delegators == vec!["bot1".to_string()]);
        assert_eq!(check_use(&chain, "bot3", "refund_order", Some(80.0), None, 1000, human), Err("mandate_not_for_sender"));
        assert_eq!(check_use(&chain, "bot2", "wipe_db", Some(80.0), None, 1000, human), Err("mandate_scope"));
        assert_eq!(check_use(&chain, "bot2", "refund_order", Some(150.0), None, 1000, human), Err("mandate_amount"));
        assert_eq!(check_use(&chain, "bot2", "refund_order", None, None, 1000, human), Err("mandate_amount"));
        assert_eq!(check_use(&chain, "bot2", "refund_order", Some(80.0), None, 2001, human), Err("mandate_expired"));
        let revoked_root = vec![leaf.clone(), Mandate { revoked: true, ..root.clone() }];
        assert_eq!(check_use(&revoked_root, "bot2", "refund_order", Some(80.0), None, 1000, human), Err("mandate_revoked"));
        let used = vec![Mandate { uses_left: Some(0), ..leaf.clone() }, root.clone()];
        assert_eq!(check_use(&used, "bot2", "refund_order", Some(80.0), None, 1000, human), Err("mandate_used_up"));
        let broken = vec![Mandate { parent: Some("zz".into()), ..leaf.clone() }, root.clone()];
        assert_eq!(check_use(&broken, "bot2", "refund_order", Some(80.0), None, 1000, human), Err("mandate_chain_broken"));
        // Arguments exacts.
        let bound = vec![Mandate { args_sha256: Some("a".repeat(64)), ..m("b", "human_ana", "bot1", &["pay"], None) }];
        assert!(check_use(&bound, "bot1", "pay", None, Some(&"a".repeat(64)), 1000, human).is_ok());
        assert_eq!(check_use(&bound, "bot1", "pay", None, Some(&"b".repeat(64)), 1000, human), Err("mandate_args"));
        // Delegation entre agents seulement : pas d'intention humaine.
        let agent_only = vec![m("d", "bot1", "bot2", &["pay"], None)];
        assert!(!check_use(&agent_only, "bot2", "pay", None, None, 1000, human).unwrap().human_intent);
    }
}

/// Cycle de vie des agents (2026-12-05, spec 5.9) : un PARRAIN humain repond
/// de chaque agent, pour une duree bornee, renouvelable.
pub mod lifecycle {
    fn patterns(name: &str) -> Vec<String> {
        std::env::var(name).ok().unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    }

    /// `VOIDGUARD_REQUIRE_SPONSOR=1` : un agent sans parrain valide n'obtient aucun jeton.
    pub fn required() -> bool {
        matches!(std::env::var("VOIDGUARD_REQUIRE_SPONSOR").ok().as_deref().map(str::trim), Some("1" | "true" | "yes" | "on"))
    }

    /// Qui peut parrainer (`VOIDGUARD_SPONSORS`, sinon les auteurs de politique).
    pub fn is_sponsor(name: &str, authors: &crate::server::action_authorization::PolicyAuthors) -> bool {
        let list = patterns("VOIDGUARD_SPONSORS");
        if list.is_empty() {
            return matches!(authors, crate::server::action_authorization::PolicyAuthors::Only(_)) && authors.includes(name);
        }
        list.iter().any(|p| match p.strip_suffix('*') { Some(q) => name.starts_with(q), None => p == name })
    }

    /// Duree maximale d'un parrainage, en jours (`VOIDGUARD_AGENT_MAX_DAYS`, 90).
    pub fn max_days() -> i64 {
        std::env::var("VOIDGUARD_AGENT_MAX_DAYS").ok().and_then(|v| v.trim().parse().ok()).filter(|d| *d > 0).unwrap_or(90)
    }
}
