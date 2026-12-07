//! Preuve sur la politique (2026-12-05, spec 8.1) : « cet agent peut-il
//! JAMAIS faire cette action ? » -- repondu par enumeration EXHAUSTIVE, pas
//! par echantillonnage.
//!
//! Pourquoi c'est une preuve : `action_authorization::decide` ne lit la
//! demande qu'a travers des comparaisons avec des constantes ecrites dans les
//! regles (seuils de montant et de total, bornes de dates, faits a trois
//! etats, fenetres de sequence, seuils de quota). Entre deux constantes
//! voisines, la decision ne peut pas changer. Il suffit donc d'essayer un
//! representant de chaque intervalle -- chaque seuil, juste au-dessus,
//! zero et l'infini -- et chaque combinaison de faits, pour couvrir TOUTES
//! les demandes possibles. Le nombre de cas est borne ; au-dela, la reponse
//! dit `complete=false`.
//!
//! Hors du champ : les roles et groupes sont ceux de l'agent AUJOURD'HUI
//! (sauf `any_roles`, qui essaie toutes les combinaisons des roles cites), et
//! l'arret d'urgence, les accords humains et les mandats, qui ne font que
//! refuser davantage.

use super::action_authorization::{decide, DefaultPolicy, PolicyAuthors, RequestContext, Rule};

pub const MAX_CASES: usize = 200_000;

#[derive(Debug, Clone, PartialEq)]
pub struct Case {
    pub amount: Option<f64>,
    pub spent: f64,
    pub now: u64,
    pub facts: Vec<(String, Option<bool>)>,
    pub roles: Vec<String>,
    /// Pour chaque action de sequence : il y a combien de secondes (None : jamais).
    pub last_done: Vec<(String, Option<u64>)>,
    pub count: u64,
}

impl Case {
    /// Forme courte, sans `,` ni `]` ni espace (valeur du fil VOIDGUARD).
    pub fn describe(&self) -> String {
        let mut p = vec![match self.amount { Some(a) => format!("amount:{a}"), None => "amount:none".into() }];
        if self.spent > 0.0 {
            p.push(format!("already_spent:{}", self.spent));
        }
        for (f, v) in &self.facts {
            p.push(format!("{f}:{}", match v { Some(true) => "true", Some(false) => "false", None => "unknown" }));
        }
        for (a, t) in &self.last_done {
            p.push(match t { Some(s) => format!("{a}_done:{s}s_ago"), None => format!("{a}_done:never") });
        }
        if self.count > 0 {
            p.push(format!("prior_count:{}", self.count));
        }
        if !self.roles.is_empty() {
            p.push(format!("roles:{}", self.roles.join("+")));
        }
        p.push(format!("at:{}", self.now));
        p.join("/")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Analysis {
    pub cases: usize,
    pub allowed: usize,
    pub complete: bool,
    pub allowed_example: Option<Case>,
    pub denied_example: Option<Case>,
    /// Plus grand montant permis parmi les representants ; `Some(inf)` : sans limite.
    pub max_allowed_amount: Option<f64>,
    pub why_incomplete: Option<&'static str>,
}

impl Analysis {
    pub fn verdict(&self) -> &'static str {
        match (self.allowed, self.cases - self.allowed) {
            (0, _) => "never",
            (_, 0) => "always",
            _ => "sometimes",
        }
    }
}

fn points(thresholds: &[f64]) -> Vec<f64> {
    let mut v = vec![0.0, 1e15];
    for &t in thresholds {
        v.push(t);
        // Juste au-dessus : le plus petit ecart que les montants a 15 chiffres
        // significatifs peuvent exprimer pres de t.
        v.push(t + (t.abs() * 1e-12).max(1e-6));
    }
    v.sort_by(|a, b| a.total_cmp(b));
    v.dedup();
    v
}

fn product<T: Clone>(sets: &[Vec<T>]) -> Vec<Vec<T>> {
    sets.iter().fold(vec![Vec::new()], |acc, set| {
        acc.iter().flat_map(|prefix| set.iter().map(move |x| { let mut p = prefix.clone(); p.push(x.clone()); p })).collect()
    })
}

/// Tous les cas, pour `sender` et `action`. `base` : roles, groupes et faits
/// actuels (les faits cites par les regles sont, eux, tous essayes).
pub fn analyse(sender: &str, action: &str, rules: &[Rule], authors: &PolicyAuthors, default: DefaultPolicy,
               base: &RequestContext, any_roles: bool) -> Analysis {
    let relevant: Vec<&Rule> = rules.iter().filter(|r| r.object == action).collect();
    let mut amount_t = Vec::new();
    let mut total_t = Vec::new();
    let mut times = vec![base.now];
    let mut facts: Vec<String> = Vec::new();
    let mut seq: Vec<(String, Vec<u64>)> = Vec::new();
    let mut count_t: Vec<u64> = Vec::new();
    let mut count_windows: Vec<Option<u64>> = Vec::new();
    let mut role_names: Vec<String> = Vec::new();
    for r in &relevant {
        let c = &r.conditions;
        amount_t.extend(c.amount_above.iter().chain(c.amount_at_most.iter()).copied());
        total_t.extend(c.total_above.iter().chain(c.total_at_most.iter()).copied());
        for t in c.valid_from.iter().chain(c.valid_until.iter()) {
            times.extend([t.saturating_sub(1), *t, t + 1]);
        }
        facts.extend(c.if_fact.iter().chain(c.unless_fact.iter()).cloned());
        if let Some(a) = &c.after_action {
            match seq.iter_mut().find(|(n, _)| n == a) {
                Some((_, w)) => w.extend(c.within_secs),
                None => seq.push((a.clone(), c.within_secs.into_iter().collect())),
            }
        }
        count_t.extend(c.count_above.iter().chain(c.count_at_most.iter()).copied());
        if c.count_above.is_some() || c.count_at_most.is_some() {
            count_windows.push(c.count_window_secs);
        }
        if let Some(role) = r.subject.strip_prefix("role:") {
            role_names.push(role.to_string());
        }
    }
    times.sort();
    times.dedup();
    facts.sort();
    facts.dedup();
    role_names.sort();
    role_names.dedup();
    count_windows.sort();
    count_windows.dedup();
    let mut why_incomplete = None;
    if count_windows.len() > 1 {
        // Deux fenetres de quota differentes sur la meme action : les cas
        // essayes mettent toutes les demandes passees dans la plus courte.
        why_incomplete = Some("several_count_windows");
    }

    let amounts: Vec<Option<f64>> = std::iter::once(None).chain(points(&amount_t.iter().chain(&total_t).copied().collect::<Vec<_>>()).into_iter().map(Some)).collect();
    let spents: Vec<f64> = if total_t.is_empty() { vec![0.0] } else { points(&total_t) };
    let fact_sets: Vec<Vec<Option<bool>>> = product(&vec![vec![Some(true), Some(false), None]; facts.len()]);
    let seq_sets: Vec<Vec<Option<u64>>> = product(&seq.iter().map(|(_, ws)| {
        let mut v = vec![None, Some(0)];
        for w in ws {
            v.extend([Some(*w), Some(w + 1)]);
        }
        v.extend([Some(30 * 86400)]);
        v.sort();
        v.dedup();
        v
    }).collect::<Vec<_>>());
    let mut counts: Vec<u64> = vec![0];
    for n in &count_t {
        counts.extend([n.saturating_sub(1), *n, n + 1]);
    }
    counts.sort();
    counts.dedup();
    let role_sets: Vec<Vec<String>> = if any_roles && !role_names.is_empty() && role_names.len() <= 8 {
        (0..(1u32 << role_names.len())).map(|m| role_names.iter().enumerate().filter(|(i, _)| m >> i & 1 == 1).map(|(_, r)| r.clone()).collect()).collect()
    } else {
        vec![Vec::new()]
    };

    let total = amounts.len().saturating_mul(spents.len()).saturating_mul(fact_sets.len()).saturating_mul(seq_sets.len())
        .saturating_mul(counts.len()).saturating_mul(times.len()).saturating_mul(role_sets.len());
    let mut out = Analysis { cases: 0, allowed: 0, complete: true, allowed_example: None, denied_example: None,
                             max_allowed_amount: None, why_incomplete };
    if total > MAX_CASES {
        out.complete = false;
        out.why_incomplete = Some("too_many_cases");
        return out;
    }
    for &now in &times {
        for &amount in &amounts {
            for &spent in &spents {
                for fs in &fact_sets {
                    for ss in &seq_sets {
                        for &count in &counts {
                            for roles in &role_sets {
                                let mut ctx = base.clone();
                                ctx.now = now;
                                ctx.amount = amount;
                                ctx.spent = if spent > 0.0 { vec![(now, spent)] } else { Vec::new() };
                                for (f, v) in facts.iter().zip(fs) {
                                    match v { Some(b) => ctx.set_fact(f, *b), None => ctx.forget_fact(f) }
                                }
                                ctx.history = Vec::new();
                                for ((a, _), t) in seq.iter().zip(ss) {
                                    if let Some(ago) = t {
                                        ctx.history.push((now.saturating_sub(*ago), a.clone()));
                                    }
                                }
                                for _ in 0..count {
                                    ctx.history.push((now, action.to_string()));
                                }
                                ctx.roles.extend(roles.iter().cloned());
                                let d = decide(sender, Some(action), true, true, rules, default, authors, &ctx);
                                out.cases += 1;
                                let case = || Case {
                                    amount, spent, now, roles: roles.clone(), count,
                                    facts: facts.iter().cloned().zip(fs.iter().copied()).collect(),
                                    last_done: seq.iter().map(|(a, _)| a.clone()).zip(ss.iter().copied()).collect(),
                                };
                                if d.allowed {
                                    out.allowed += 1;
                                    if out.allowed_example.is_none() {
                                        out.allowed_example = Some(case());
                                    }
                                    let a = amount.unwrap_or(0.0);
                                    out.max_allowed_amount = Some(out.max_allowed_amount.map_or(a, |m: f64| m.max(a)));
                                } else if out.denied_example.is_none() {
                                    out.denied_example = Some(case());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if out.max_allowed_amount.is_some_and(|m| m >= 1e15) {
        out.max_allowed_amount = Some(f64::INFINITY);
    }
    out.complete = out.why_incomplete.is_none();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::action_authorization::Conditions;

    fn rule(subject: &str, object: &str, modality: &str, attrs: &[(&str, &str)]) -> Rule {
        let attrs: std::collections::HashMap<String, String> = attrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Rule { subject: subject.into(), object: object.into(), modality: modality.into(), authorized: true,
               author: Some("owner".into()), reason: None, why_ignored: None, conditions: Conditions::from_attrs(&attrs) }
    }
    fn ctx() -> RequestContext { RequestContext { now: 1_800_000_000, ..Default::default() } }
    const ONLY: fn() -> PolicyAuthors = || PolicyAuthors::Only(vec!["owner".into()]);

    #[test]
    fn a_forbidden_action_is_proven_never_allowed() {
        let rules = vec![rule("bot", "wipe_db", "MUST_NOT", &[])];
        let a = analyse("bot", "wipe_db", &rules, &ONLY(), DefaultPolicy::Allow, &ctx(), false);
        assert_eq!(a.verdict(), "never");
        assert!(a.complete && a.allowed_example.is_none());
    }

    #[test]
    fn an_amount_cap_is_found_exactly() {
        let rules = vec![rule("bot", "refund", "MAY", &[("amount_at_most", "100")])];
        let a = analyse("bot", "refund", &rules, &ONLY(), DefaultPolicy::Deny, &ctx(), false);
        assert_eq!(a.verdict(), "sometimes");
        assert_eq!(a.max_allowed_amount, Some(100.0));
        // Sans plafond, et sans montant : refus prudent possible, mais montant illimite.
        let open = vec![rule("bot", "refund", "MAY", &[])];
        let b = analyse("bot", "refund", &open, &ONLY(), DefaultPolicy::Deny, &ctx(), false);
        assert_eq!(b.verdict(), "always");
        assert_eq!(b.max_allowed_amount, Some(f64::INFINITY));
    }

    #[test]
    fn a_fact_that_lifts_a_prohibition_gives_a_counterexample() {
        let rules = vec![
            rule("bot", "liquidate", "MAY", &[]),
            rule("bot", "liquidate", "MUST_NOT", &[("if_fact", "incident"), ("priority", "1")]),
        ];
        let a = analyse("bot", "liquidate", &rules, &ONLY(), DefaultPolicy::Deny, &ctx(), false);
        assert_eq!(a.verdict(), "sometimes");
        // Refuse quand l'incident est vrai OU inconnu (prudence) ; permis seulement s'il est faux.
        let ex = a.allowed_example.unwrap();
        assert_eq!(ex.facts, vec![("incident".to_string(), Some(false))]);
        assert!(a.denied_example.unwrap().describe().contains("incident:"));
    }

    #[test]
    fn sequences_time_windows_and_quotas_are_covered() {
        let rules = vec![
            rule("bot", "send_email", "MAY", &[("valid_until", "1800000100")]),
            rule("bot", "send_email", "MUST_NOT", &[("after_action", "read_secrets"), ("within_secs", "600"), ("priority", "1")]),
        ];
        let a = analyse("bot", "send_email", &rules, &ONLY(), DefaultPolicy::Deny, &ctx(), false);
        assert_eq!(a.verdict(), "sometimes");
        let quota = vec![rule("bot", "call_api", "MAY", &[("count_at_most", "3")])];
        let q = analyse("bot", "call_api", &quota, &ONLY(), DefaultPolicy::Deny, &ctx(), false);
        assert_eq!(q.verdict(), "sometimes");
        assert!(q.denied_example.unwrap().count >= 3);
    }

    #[test]
    fn roles_can_be_explored() {
        let rules = vec![rule("role:admin", "drop_table", "MAY", &[])];
        let now_only = analyse("bot", "drop_table", &rules, &ONLY(), DefaultPolicy::Deny, &ctx(), false);
        assert_eq!(now_only.verdict(), "never");
        let any = analyse("bot", "drop_table", &rules, &ONLY(), DefaultPolicy::Deny, &ctx(), true);
        assert_eq!(any.verdict(), "sometimes");
        assert_eq!(any.allowed_example.unwrap().roles, vec!["admin".to_string()]);
    }
}
