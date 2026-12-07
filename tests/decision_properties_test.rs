//! Proprietes du moteur de decision de la couche 9 (2026-12-05), verifiees
//! sur des politiques tirees au hasard par proptest. Ce n'est pas une preuve
//! formelle du moteur (comme celle de Cedar) : ce sont des invariants de
//! securite, chacun essaye sur des centaines de politiques, et proptest
//! reduit tout contre-exemple au plus petit.
use std::collections::{HashMap, HashSet};

use voidguard_parser::server::action_authorization::{
    decide, govern, Conditions, Decision, DefaultPolicy, GovernedActions, PolicyAuthors, RequestContext, Rule,
};
use voidguard_parser::server::emergency;
use proptest::prelude::*;

const ME: &str = "bot";
const ACTIONS: &[&str] = &["refund_order", "wipe_db", "read_logs"];
const MODALITIES: &[&str] = &["MAY", "PERMIT", "MUST", "REQUIRE", "MUST_NOT", "FORBID", "SHOULD"];

fn attrs() -> impl Strategy<Value = HashMap<String, String>> {
    let entry = prop_oneof![
        prop::sample::select(vec!["0", "50", "100", "abc", "-5"]).prop_map(|v| ("amount_above".to_string(), v.to_string())),
        prop::sample::select(vec!["0", "50", "100", "abc"]).prop_map(|v| ("amount_at_most".to_string(), v.to_string())),
        prop::sample::select(vec!["incident_open", "consent"]).prop_map(|v| ("if_fact".to_string(), v.to_string())),
        prop::sample::select(vec!["incident_open", "consent"]).prop_map(|v| ("unless_fact".to_string(), v.to_string())),
        prop::sample::select(vec!["1000", "3000", "bad"]).prop_map(|v| ("valid_from".to_string(), v.to_string())),
        prop::sample::select(vec!["1000", "3000", "bad"]).prop_map(|v| ("valid_until".to_string(), v.to_string())),
        prop::sample::select(vec!["0", "5", "-3", "x"]).prop_map(|v| ("priority".to_string(), v.to_string())),
    ];
    prop::collection::vec(entry, 0..3).prop_map(|v| v.into_iter().collect())
}

fn rule_strategy() -> impl Strategy<Value = Rule> {
    (
        prop::sample::select(vec![ME, ME, "role:ops", "group:team", "alice"]),
        prop::sample::select(ACTIONS.to_vec()),
        prop::sample::select(MODALITIES.to_vec()),
        prop::bool::weighted(0.8),
        attrs(),
    )
        .prop_map(|(s, o, m, authorized, a)| rule(s, o, m, authorized, a))
}

fn rule(subject: &str, object: &str, modality: &str, authorized: bool, attrs: HashMap<String, String>) -> Rule {
    Rule {
        subject: subject.into(),
        object: object.into(),
        modality: modality.into(),
        authorized,
        author: Some(if authorized { "owner" } else { "intruder" }.into()),
        reason: None,
        why_ignored: if authorized { None } else { Some("author_not_in_policy_authors") },
        conditions: Conditions::from_attrs(&attrs),
    }
}

fn ctx_strategy() -> impl Strategy<Value = RequestContext> {
    (
        prop::sample::select(vec![500u64, 2000, 4000]),
        prop::option::of(prop::sample::select(vec![0.0f64, 50.0, 99.99, 100.0, 5000.0])),
        prop::sample::select(vec![0u8, 1, 2]),
        prop::sample::select(vec![0u8, 1, 2]),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(now, amount, f1, f2, ops, team)| {
            let mut facts = HashSet::new();
            let mut false_facts = HashSet::new();
            for (name, state) in [("incident_open", f1), ("consent", f2)] {
                match state {
                    1 => { facts.insert(name.to_string()); }
                    2 => { false_facts.insert(name.to_string()); }
                    _ => {}
                }
            }
            RequestContext {
                now,
                amount,
                facts,
                false_facts,
                roles: if ops { ["ops".to_string()].into() } else { HashSet::new() },
                groups: if team { ["team".to_string()].into() } else { HashSet::new() },
                ..Default::default()
            }
        })
}

fn authors_strategy() -> impl Strategy<Value = PolicyAuthors> {
    prop_oneof![Just(PolicyAuthors::Anyone), Just(PolicyAuthors::Only(vec!["owner".into()]))]
}

fn default_strategy() -> impl Strategy<Value = DefaultPolicy> {
    prop_oneof![Just(DefaultPolicy::Allow), Just(DefaultPolicy::Deny)]
}

fn run(rules: &[Rule], action: &str, default: DefaultPolicy, authors: &PolicyAuthors, ctx: &RequestContext) -> Decision {
    decide(ME, Some(action), true, true, rules, default, authors, ctx)
}

fn forbid(attrs: &[(&str, &str)]) -> Rule {
    rule(ME, "wipe_db", "MUST_NOT", true, attrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Sans enregistrement, sans identite prouvee ou sans action valide :
    /// jamais permis, quelles que soient les regles.
    #[test]
    fn nothing_is_allowed_without_identity_or_valid_action(
        rules in prop::collection::vec(rule_strategy(), 0..8), ctx in ctx_strategy(),
        default in default_strategy(), authors in authors_strategy(),
    ) {
        prop_assert!(!decide(ME, Some("wipe_db"), true, false, &rules, default, &authors, &ctx).allowed);
        prop_assert!(!decide(ME, Some("wipe_db"), false, true, &rules, default, &authors, &ctx).allowed);
        prop_assert!(!decide(ME, None, true, true, &rules, default, &authors, &ctx).allowed);
        prop_assert!(!decide(ME, Some("bad action"), true, true, &rules, default, &authors, &ctx).allowed);
    }

    /// Mode `Anyone` : une interdiction sans condition l'emporte toujours.
    #[test]
    fn anyone_mode_a_plain_prohibition_always_wins(
        mut rules in prop::collection::vec(rule_strategy(), 0..8), ctx in ctx_strategy(),
        default in default_strategy(), at in 0usize..8,
    ) {
        let at = at.min(rules.len());
        rules.insert(at, forbid(&[]));
        let d = run(&rules, "wipe_db", default, &PolicyAuthors::Anyone, &ctx);
        prop_assert!(!d.allowed);
        prop_assert_eq!(d.reason, "forbidden");
    }

    /// Mode `Anyone` : ajouter une interdiction (quelles que soient ses
    /// conditions) ne rend jamais permis ce qui etait refuse.
    #[test]
    fn anyone_mode_adding_a_prohibition_never_allows_more(
        rules in prop::collection::vec(rule_strategy(), 0..8), extra in attrs(), ctx in ctx_strategy(),
        default in default_strategy(), action in prop::sample::select(ACTIONS.to_vec()),
    ) {
        let before = run(&rules, action, default, &PolicyAuthors::Anyone, &ctx);
        let mut more = rules.clone();
        more.push(rule(ME, action, "MUST_NOT", true, extra));
        let after = run(&more, action, default, &PolicyAuthors::Anyone, &ctx);
        prop_assert!(before.allowed || !after.allowed, "{:?} -> {:?}", before, after);
    }

    /// Un fait inconnu ne leve jamais une interdiction : `MUST_NOT if_fact=F`
    /// s'applique tant que F n'est pas declare, et `MAY if_fact=F` ne permet rien.
    #[test]
    fn an_unknown_fact_never_lifts_a_prohibition(
        rules in prop::collection::vec(rule_strategy(), 0..8), mut ctx in ctx_strategy(),
        default in default_strategy(), cond in prop::sample::select(vec!["if_fact", "unless_fact"]),
    ) {
        ctx.facts.remove("incident_open");
        ctx.false_facts.remove("incident_open");
        let mut with = rules.clone();
        with.push(forbid(&[(cond, "incident_open")]));
        prop_assert!(!run(&with, "wipe_db", default, &PolicyAuthors::Anyone, &ctx).allowed);
        // Seule, une permission sous un fait inconnu ne permet rien en refus par defaut.
        let only_may = vec![rule(ME, "wipe_db", "MAY", true, [(cond.to_string(), "incident_open".to_string())].into())];
        prop_assert!(!run(&only_may, "wipe_db", DefaultPolicy::Deny, &PolicyAuthors::Anyone, &ctx).allowed);
    }

    /// Un montant inconnu ou au-dessus du seuil : l'interdiction `amount_above` s'applique.
    #[test]
    fn an_amount_prohibition_applies_when_the_amount_is_missing_or_above(
        rules in prop::collection::vec(rule_strategy(), 0..8), mut ctx in ctx_strategy(),
        default in default_strategy(), above in prop::option::of(100.01f64..1e9),
    ) {
        ctx.amount = above;
        let mut with = rules.clone();
        with.push(forbid(&[("amount_above", "100")]));
        prop_assert!(!run(&with, "wipe_db", default, &PolicyAuthors::Anyone, &ctx).allowed);
    }

    /// Refus par defaut : sans aucune regle pour l'action, rien n'est permis ;
    /// ouvert par defaut : tout l'est.
    #[test]
    fn with_no_rule_the_default_decides(ctx in ctx_strategy(), authors in authors_strategy()) {
        prop_assert!(!run(&[], "wipe_db", DefaultPolicy::Deny, &authors, &ctx).allowed);
        prop_assert!(run(&[], "wipe_db", DefaultPolicy::Allow, &authors, &ctx).allowed);
    }

    /// Les regles sur d'autres agents ou d'autres actions ne changent rien.
    #[test]
    fn rules_about_others_change_nothing(
        rules in prop::collection::vec(rule_strategy(), 0..8),
        noise in prop::collection::vec(rule_strategy(), 0..8), ctx in ctx_strategy(),
        default in default_strategy(), authors in authors_strategy(),
    ) {
        let mut with = rules.clone();
        for mut n in noise {
            n.subject = "someone_else".into();
            with.push(n.clone());
            n.subject = ME.into();
            n.object = "other_action".into();
            with.push(n);
        }
        prop_assert_eq!(run(&rules, "wipe_db", default, &authors, &ctx).allowed,
                        run(&with, "wipe_db", default, &authors, &ctx).allowed);
    }

    /// Mode `Only` : les regles d'un non-auteur ne changent jamais la decision.
    #[test]
    fn only_mode_unauthorized_rules_change_nothing(
        rules in prop::collection::vec(rule_strategy(), 0..8),
        noise in prop::collection::vec(rule_strategy(), 0..8), ctx in ctx_strategy(),
        default in default_strategy(), action in prop::sample::select(ACTIONS.to_vec()),
    ) {
        let authors = PolicyAuthors::Only(vec!["owner".into()]);
        let mut with = rules.clone();
        for mut n in noise {
            n.authorized = false;
            with.push(n);
        }
        let (a, b) = (run(&rules, action, default, &authors, &ctx), run(&with, action, default, &authors, &ctx));
        prop_assert_eq!((a.allowed, a.reason, a.rule), (b.allowed, b.reason, b.rule));
    }

    /// Les actions gouvernees : `govern` ne permet jamais ce que `decide` refuse,
    /// et refuse une action gouvernee sans aucune regle.
    #[test]
    fn governed_actions_never_allow_more(
        rules in prop::collection::vec(rule_strategy(), 0..8), ctx in ctx_strategy(),
        default in default_strategy(), authors in authors_strategy(),
        action in prop::sample::select(ACTIONS.to_vec()),
    ) {
        let governed = GovernedActions::parse(Some("wipe_*,refund_order"));
        let d = run(&rules, action, default, &authors, &ctx);
        let g = govern(d.clone(), Some(action), &governed);
        prop_assert!(d.allowed || !g.allowed);
        if governed.includes(action) {
            prop_assert!(!govern(run(&[], action, default, &authors, &ctx), Some(action), &governed).allowed);
        }
    }

    /// Meme entree, meme decision (aucun etat cache, aucun hasard).
    #[test]
    fn decisions_are_deterministic(
        rules in prop::collection::vec(rule_strategy(), 0..8), ctx in ctx_strategy(),
        default in default_strategy(), authors in authors_strategy(),
        action in prop::sample::select(ACTIONS.to_vec()),
    ) {
        prop_assert_eq!(run(&rules, action, default, &authors, &ctx), run(&rules, action, default, &authors, &ctx));
    }

    /// Un arret d'urgence `all`, sur l'agent ou sur un motif qui couvre l'action
    /// la couvre toujours ; un arret sur un autre agent ne la couvre pas.
    #[test]
    fn emergency_stops_cover_what_they_name(action in "[a-z_]{1,12}", agent in "[a-z_]{1,12}") {
        prop_assert!(emergency::covering(["all"], &agent, Some(&action)).is_some());
        let own = format!("agent:{agent}");
        prop_assert!(emergency::covering([own.as_str()], &agent, Some(&action)).is_some());
        let pattern = format!("action:{}*", &action[..1]);
        prop_assert!(emergency::covering([pattern.as_str()], &agent, Some(&action)).is_some());
        let other = format!("agent:{agent}x");
        prop_assert!(emergency::covering([other.as_str()], &agent, Some(&action)).is_none());
    }
}
