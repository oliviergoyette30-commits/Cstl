//! Connection Handler - Wire Parser + Validator + Router
//!
//! Flow:
//! 1. Receive TCP payload
//! 2. Parse as AMTHE
//! 3. Validate constraints
//! 4. Route to destination agent
//! 5. Record audit trail
//! 6. Send response

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::sync::Arc;
use log::{error, warn, info, debug};
use crate::execution_lab;
use crate::emergence;
use crate::security;
use crate::agent_discovery::AgentCard;
use crate::signing::{self, SignatureCheck};
use crate::semantic::{is_fipa_performative, negotiation_status_for};
use super::parser;
use super::validator;
use super::ServerContext;
use super::arbitrage;
use super::deontic_orchestration::DeonticEvent;
use super::response_compression::maybe_compress_response;
use super::castle::CastleParser;
use super::castle_wire::maybe_castle_compress_response;

/// Cherche `---END---` dans `buf` et retourne l'offset EXCLUSIF juste apres
/// (et apres le `\n` qui suit immediatement, s'il y en a un) -- c'est-a-dire
/// la limite jusqu'a laquelle `drain()` doit couper pour extraire UN message
/// AMTHE complet de l'accumulateur, en laissant tout ce qui suit (pipelining)
/// intact pour la prochaine iteration. `None` si aucun `---END---` complet
/// n'est encore dans le buffer.
fn find_message_end(buf: &[u8]) -> Option<usize> {
    const MARKER: &[u8] = b"---END---";
    let pos = buf.windows(MARKER.len()).position(|w| w == MARKER)?;
    let mut end = pos + MARKER.len();
    if buf.get(end) == Some(&b'\n') {
        end += 1;
    }
    Some(end)
}

/// DoS slowloris protection: read timeout to close idle/slow connections.
/// If no complete message is received within this duration, the connection is closed.
const SOCKET_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Point d'envoi UNIQUE pour toute reponse construite dans la branche
/// `Ok(payload)` de `handle_connection` (2026-10-01) -- remplace les 9
/// `socket.write_all(maybe_compress_response(...))` individuels. Fait DEUX
/// choses, dans cet ordre precis:
/// 1. Si `ctx.collect_response_corpus` est actif (opt-in, voir
///    `ServerContext`), persiste le texte PLAIN TEXT original (jamais la
///    version compressee -- c'est le vocabulaire reel qu'un futur
///    reentrainement de dictionnaire doit voir) via
///    `adn_store::record_response_corpus_entry`. Best-effort: un echec
///    d'ecriture logge un warning mais ne fait jamais echouer l'envoi de
///    la reponse elle-meme -- la collecte est un a-cote, jamais un chemin
///    critique.
/// 2. Decide si cette reponse doit etre compressee et l'envoie sur le
///    socket -- DEUX codecs possibles, mutuellement exclusifs (voir
///    castle_wire.rs pour pourquoi: deux formats de bloc wire differents,
///    un client qui ne sait decoder que l'un ne doit jamais recevoir
///    l'autre): `COMPRESSED_RESPONSE` (Master Compresseur, stateless par
///    message, prioritaire si demande) ou `CASTLE_RESPONSE` (Layer 9,
///    dictionnaire qui s'accumule sur la CONNEXION -- `castle_parser` doit
///    donc venir de l'appelant, cree une seule fois en haut de
///    `handle_connection`, jamais recree par message).
async fn send_response<S: AsyncWrite + Unpin>(
    socket: &mut S,
    response: &str,
    ctx: &Arc<ServerContext>,
    want_compressed: bool,
    want_castle: bool,
    castle_parser: &mut CastleParser,
) -> std::io::Result<()> {
    if ctx.collect_response_corpus {
        if let Err(e) = ctx.adn_store.lock().await.record_response_corpus_entry(response) {
            warn!("[ResponseCorpus] enregistrement echoue (non bloquant, reponse envoyee quand meme): {}", e);
        }
    }
    let out = if want_compressed {
        maybe_compress_response(response, true)
    } else {
        maybe_castle_compress_response(response, castle_parser, want_castle)
    };
    socket.write_all(out.as_bytes()).await
}

/// Handle a single connection with access to all server sub-systems via ServerContext.
/// Replaces 9 separate parameters with a single Arc<ServerContext> owned value.
///
/// Generique sur `S` depuis le cablage de `server/tls.rs` (2026-10-01):
/// `listener.rs` appelle cette fonction avec soit un `TcpStream` brut (TLS
/// desactive, comportement inchange), soit un `tokio_rustls::server::TlsStream<TcpStream>`
/// (TLS active) -- le corps ne lit/ecrit que via `AsyncRead`/`AsyncWrite`,
/// jamais une methode specifique a `TcpStream`, donc aucune duplication de
/// code n'etait necessaire pour supporter les deux cas.
/// Pourquoi une relation persistee ne compte pas pour la couche 9 (`None` :
/// elle compte). Elle compte si son auteur est un auteur de politique ET que
/// son message est signe avec la cle ENREGISTREE de cet auteur (sinon
/// n'importe qui pourrait ecrire sender=policy_owner).
fn why_not_authorized(
    row: &crate::adn_store::DeonticRuleRow,
    authors: &super::action_authorization::PolicyAuthors,
    reg: &crate::agent_discovery::AgentRegistry,
    revoked: &std::collections::HashSet<String>,
) -> Option<&'static str> {
    let is_author = row.author.as_deref().is_some_and(|a| authors.includes(a));
    let proven = match (&row.author, &row.signer_key) {
        (Some(author), Some(key)) => key_in_force(reg, revoked, author, key),
        _ => false,
    };
    if !is_author {
        Some("not_policy_author")
    } else if !proven {
        Some("identity_not_proven")
    } else {
        None
    }
}

/// Aucune regle ne se valide elle-meme (2026-12-10) : sur une action de
/// paiement protegee, une regle qui permet ou impose (MAY, MUST...) ne compte
/// qu'une fois publiee A L'IDENTIQUE par un SECOND auteur. Elle compte a la
/// date de la confirmation ; la premiere copie attend. Une interdiction,
/// elle, compte des le premier auteur : elle ne peut que proteger.
/// `authorized[i]` : la ligne `i` compte deja (auteur prouve).
fn awaiting_second_author(rows: &[crate::adn_store::DeonticRuleRow], authorized: &[bool]) -> Vec<bool> {
    let protected = super::approval::protected_payment_patterns();
    let only = matches!(super::action_authorization::PolicyAuthors::from_env(), super::action_authorization::PolicyAuthors::Only(_));
    let key = |r: &crate::adn_store::DeonticRuleRow| {
        let mut attrs: Vec<(&String, &String)> = r.attrs.iter().collect();
        attrs.sort();
        (r.subject.clone(), r.object.clone(), r.modality.clone(), format!("{attrs:?}"))
    };
    rows.iter().enumerate().map(|(i, r)| {
        only && authorized[i]
            && !crate::semantic::FORBIDDEN_MODALITIES.contains(&r.modality.as_str())
            && super::approval::matches_any(&protected, &r.object)
            && !rows[..i].iter().enumerate().any(|(j, o)| {
                authorized[j] && o.author.is_some() && o.author != r.author && key(o) == key(r)
            })
    }).collect()
}

/// Roles, groupes, faits et entites a deux auteurs (2026-12-10). Des que des
/// paiements sont proteges (preuves ou nouvelles valeurs configurees, mode
/// `Only`), une declaration qui pourrait elargir un droit -- donner ou
/// retirer un role, rattacher a un groupe, changer un fait, decrire une
/// entite -- ne compte qu'une fois publiee A L'IDENTIQUE par un SECOND auteur.
/// Sinon un seul auteur donnerait a un agent le role qu'une regle cosignee
/// autorise deja, ou basculerait le fait qui leve une interdiction. Seule
/// exception : remettre un fait a inconnu (`?`), qui ne peut que proteger
/// (un fait inconnu ne leve aucune interdiction et n'accorde rien).
/// `authorized[i]` : la ligne `i` compte deja (auteur prouve).
fn declarations_awaiting_second_author(rows: &[crate::adn_store::DeonticRuleRow], authorized: &[bool]) -> Vec<bool> {
    let only = matches!(super::action_authorization::PolicyAuthors::from_env(), super::action_authorization::PolicyAuthors::Only(_));
    if !only || super::approval::protected_payment_patterns().is_empty() {
        return vec![false; rows.len()];
    }
    let key = |r: &crate::adn_store::DeonticRuleRow| {
        let mut attrs: Vec<(&String, &String)> = r.attrs.iter().collect();
        attrs.sort();
        (r.predicate.clone(), r.subject.clone(), r.object.clone(), r.modality.clone(), format!("{attrs:?}"))
    };
    rows.iter().enumerate().map(|(i, r)| {
        let to_unknown = r.predicate == "STATE"
            && super::action_authorization::RequestContext::fact_value(&r.object).is_none();
        authorized[i] && !to_unknown
            && !rows[..i].iter().enumerate().any(|(j, o)| {
                authorized[j] && o.author.is_some() && o.author != r.author && key(o) == key(r)
            })
    }).collect()
}

/// `key` est la cle ENREGISTREE de `name`, et n'est pas revoquee
/// (2026-11-25) : une cle revoquee ne prouve plus rien, meme pour les
/// messages qu'elle a signes avant sa revocation (on ne sait pas depuis quand
/// elle est compromise).
fn key_in_force(
    reg: &crate::agent_discovery::AgentRegistry,
    revoked: &std::collections::HashSet<String>,
    name: &str,
    key: &str,
) -> bool {
    !revoked.contains("*")
        && !revoked.contains(&key.to_ascii_lowercase())
        && reg.agents.iter().any(|a| a.name == name && a.public_key.as_deref() == Some(key))
}

async fn revoked_keys(ctx: &ServerContext) -> std::collections::HashSet<String> {
    ctx.adn_store.lock().await.revoked_keys().unwrap_or_else(|e| {
        // Illisible : on ne peut pas savoir quelles cles sont revoquees. Aucune
        // cle n'est alors tenue pour valide (prudence).
        error!("[Handler] revoked_keys failed: {}", e);
        std::iter::once("*".to_string()).collect()
    })
}

/// Regles deontiques persistees, avec leur auteur, leur raison et leurs
/// conditions, pretes pour la couche 9.
async fn load_policy_rules(
    ctx: &ServerContext,
    authors: &super::action_authorization::PolicyAuthors,
    sender: &str,
) -> Vec<super::action_authorization::Rule> {
    let rows = {
        let store = ctx.adn_store.lock().await;
        store.deontic_rules_for(sender).unwrap_or_else(|e| {
            error!("[Handler] deontic_rules_with_authors failed: {}", e);
            Vec::new()
        })
    };
    let revoked = revoked_keys(ctx).await;
    let reg = ctx.agent_registry.read().await;
    let proven: Vec<bool> = rows.iter().map(|r| why_not_authorized(r, authors, &reg, &revoked).is_none()).collect();
    let waiting = awaiting_second_author(&rows, &proven);
    rows.into_iter().zip(waiting)
        .map(|(r, wait)| {
            let why_ignored = why_not_authorized(&r, authors, &reg, &revoked)
                .or(wait.then_some("awaiting_second_author"));
            super::action_authorization::Rule {
                conditions: super::action_authorization::Conditions::from_attrs(&r.attrs),
                subject: r.subject,
                object: r.object,
                modality: r.modality,
                authorized: why_ignored.is_none(),
                author: r.author,
                reason: r.reason,
                why_ignored,
            }
        })
        .collect()
}

/// Paquet de politique d'un agent pour le mode integre (embedded.rs) : ce
/// que `action_request` lirait pour lui, maintenant.
async fn build_policy_bundle(
    ctx: &ServerContext,
    authors: &super::action_authorization::PolicyAuthors,
    agent: &str,
) -> super::embedded::Bundle {
    use super::action_authorization::{DefaultPolicy, GovernedActions, PolicyAuthors};
    let rows = {
        let store = ctx.adn_store.lock().await;
        store.deontic_rules_for(agent).unwrap_or_default()
    };
    let revoked = revoked_keys(ctx).await;
    let mut req_ctx = load_request_context(ctx, authors, agent, None).await;
    load_entities(ctx, authors, agent, None, &mut req_ctx).await;
    let only = matches!(authors, PolicyAuthors::Only(_));
    let rules: Vec<super::embedded::BundleRule> = {
        let reg = ctx.agent_registry.read().await;
        let proven: Vec<bool> = rows.iter().map(|r| why_not_authorized(r, authors, &reg, &revoked).is_none()).collect();
        let waiting = awaiting_second_author(&rows, &proven);
        rows.into_iter().zip(proven).zip(waiting)
            .filter_map(|((r, proven), wait)| {
                let authorized = proven && !wait;
                // En mode `Only`, une regle d'un non-auteur ne compte pas : inutile de l'envoyer.
                if only && !authorized {
                    return None;
                }
                let targets = r.subject == agent
                    || r.subject.strip_prefix("role:").is_some_and(|x| req_ctx.roles.contains(x))
                    || r.subject.strip_prefix("group:").is_some_and(|x| req_ctx.groups.contains(x));
                targets.then(|| super::embedded::BundleRule {
                    subject: r.subject, object: r.object, modality: r.modality, authorized,
                    reason: r.reason, attrs: r.attrs.into_iter().collect(),
                })
            })
            .collect()
    };
    let mut stops: Vec<String> = ctx.adn_store.lock().await.emergency_stops().unwrap_or_default()
        .into_iter().map(|s| s.0)
        .filter(|sc| super::emergency::applies(sc, agent, None))
        .collect();
    if super::emergency::operator_stop(super::emergency::stop_file(ctx.server_key.path.as_deref()).as_deref()).is_some() {
        stops.insert(0, "operator".to_string());
    }
    let approvals = super::approval::ApprovalPolicy::from_env();
    let mut server_only = approvals.actions.clone();
    // Une nouvelle valeur se juge sur l'historique des accords : jamais en local.
    server_only.extend(approvals.new_value_patterns().cloned());
    // Les preuves exigees se lisent dans le registre du serveur : jamais en local.
    server_only.extend(super::evidence::EvidencePolicy::from_env().patterns().cloned());
    server_only.extend(std::env::var("AMTHE_INTENT_ACTIONS").ok().unwrap_or_default()
        .split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
    // Les actions confiees a OPA ou Cedar ne se decident pas localement.
    server_only.extend(super::external_decider::covered_patterns());
    let blocked = if super::mandate::lifecycle::required() {
        match ctx.adn_store.lock().await.agent_lifecycle(agent) {
            Ok(Some((_, _, exp))) if exp >= chrono::Utc::now().timestamp() => None,
            Ok(Some(_)) => Some("agent_expired".to_string()),
            _ => Some("agent_unsponsored".to_string()),
        }
    } else {
        None
    };
    let sorted = |set: &std::collections::HashSet<String>| {
        let mut v: Vec<String> = set.iter().cloned().collect();
        v.sort();
        v
    };
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let ttl = std::env::var("AMTHE_BUNDLE_TTL_SECS").ok().and_then(|v| v.parse::<u64>().ok()).filter(|v| *v > 0).unwrap_or(60).min(3600);
    let audit_seq = ctx.chain.lock().await.entries.last().map(|e| e.seq).unwrap_or(0);
    super::embedded::Bundle {
        version: super::embedded::BUNDLE_VERSION.to_string(),
        agent: agent.to_string(), issued_at: now, expires_at: now + ttl, audit_seq,
        default: match DefaultPolicy::from_env() { DefaultPolicy::Allow => "allow", DefaultPolicy::Deny => "deny" }.to_string(),
        authors: if only { "only" } else { "anyone" }.to_string(),
        rules,
        facts_true: sorted(&req_ctx.facts), facts_false: sorted(&req_ctx.false_facts),
        roles: sorted(&req_ctx.roles), groups: sorted(&req_ctx.groups),
        stops, governed: GovernedActions::from_env().patterns().to_vec(), server_only, blocked,
        principal_attrs: req_ctx.principal.as_ref().and_then(|p| p.attrs.clone()).map(|m| m.into_iter().collect()),
        principal_ancestors: {
            let mut v: Vec<String> = req_ctx.principal.as_ref().map(|p| p.ancestors.iter()
                .filter(|a| !a.starts_with("group:")).cloned().collect()).unwrap_or_default();
            v.sort();
            v
        },
    }
}

/// Contexte d'evaluation des conditions (2026-11-21) : maintenant, montant
/// demande, faits enregistres et roles de `sender`. En mode `Only`, seuls
/// comptent les faits et roles poses par un auteur de politique prouve -- un
/// agent ne peut ni se donner un role, ni declarer lui-meme l'accord qui
/// leverait son interdiction. Le plus recent l'emporte (`object=false`
/// retire un fait ; un role se retire par `role=false` dans la relation).
async fn load_request_context(
    ctx: &ServerContext,
    authors: &super::action_authorization::PolicyAuthors,
    sender: &str,
    amount: Option<f64>,
) -> super::action_authorization::RequestContext {
    let rows = {
        let store = ctx.adn_store.lock().await;
        store.facts_and_roles_for(sender).unwrap_or_else(|e| {
            error!("[Handler] facts_and_roles_with_authors failed: {}", e);
            Vec::new()
        })
    };
    let revoked = revoked_keys(ctx).await;
    let reg = ctx.agent_registry.read().await;
    let mut out = super::action_authorization::RequestContext::now();
    out.amount = amount;
    let enforced = matches!(authors, super::action_authorization::PolicyAuthors::Only(_));
    let proven: Vec<bool> = rows.iter().map(|r| why_not_authorized(r, authors, &reg, &revoked).is_none()).collect();
    let waiting = declarations_awaiting_second_author(&rows, &proven);
    let ignored: Vec<bool> = proven.iter().zip(&waiting).map(|(p, w)| enforced && (!p || *w)).collect();
    // Groupes (2026-12-05) : aretes `member_of` (la plus recente compte,
    // `member=false` retire) et roles donnes a un groupe.
    let mut edges: std::collections::HashMap<String, std::collections::HashSet<String>> = std::collections::HashMap::new();
    let mut group_roles: std::collections::HashMap<String, std::collections::HashSet<String>> = std::collections::HashMap::new();
    let truthy = |v: Option<&String>| v.is_none_or(|v| v.trim().eq_ignore_ascii_case("true"));
    for (r, _) in rows.iter().zip(&ignored).filter(|(r, ign)| !**ign && (r.predicate == "member_of" || (r.predicate == "POSSESSES" && r.subject.starts_with("group:")))) {
        let Some(target) = r.object.strip_prefix("group:").or_else(|| r.object.strip_prefix("role:")) else { continue };
        let (map, flag) = if r.predicate == "member_of" { (&mut edges, "member") } else { (&mut group_roles, "role") };
        let key = r.subject.strip_prefix("group:").map(|g| format!("group:{g}")).unwrap_or_else(|| r.subject.clone());
        if truthy(r.attrs.get(flag)) {
            map.entry(key).or_default().insert(target.to_string());
        } else if let Some(set) = map.get_mut(&key) {
            set.remove(target);
        }
    }
    let mut todo: Vec<String> = edges.get(sender).map(|s| s.iter().cloned().collect()).unwrap_or_default();
    while let Some(g) = todo.pop() {
        if out.groups.len() >= 256 || !out.groups.insert(g.clone()) {
            continue;
        }
        if let Some(parents) = edges.get(&format!("group:{g}")) {
            todo.extend(parents.iter().cloned());
        }
    }
    for g in &out.groups {
        if let Some(roles) = group_roles.get(&format!("group:{g}")) {
            out.roles.extend(roles.iter().cloned());
        }
    }
    for (r, _) in rows.into_iter().zip(ignored).filter(|(r, ign)| !*ign && r.predicate != "member_of" && !r.subject.starts_with("group:")) {
        if r.predicate == "STATE" {
            // Trois etats : vrai, faux, ou inconnu. Politique du vide
            // (2026-12-03) : seul `true` vaut vrai ; `?`, `unknown` ou toute
            // autre valeur rend le fait inconnu (la derniere declaration compte).
            match super::action_authorization::RequestContext::fact_value(&r.object) {
                Some(v) => out.set_fact(&r.subject, v),
                None => out.forget_fact(&r.subject),
            }
        } else if r.subject == sender {
            if let Some(role) = r.object.strip_prefix("role:") {
                // Un role n'est donne que sans attribut `role`, ou avec
                // `role=true`. Toute autre valeur (`false`, `?`...) le retire :
                // le vide ne donne jamais de droit.
                match r.attrs.get("role").map(|v| v.trim().to_ascii_lowercase()) {
                    None => { out.roles.insert(role.to_string()); }
                    Some(v) if v == "true" => { out.roles.insert(role.to_string()); }
                    Some(_) => { out.roles.remove(role); }
                }
            }
        }
    }
    out
}

/// Entites de la demande (2026-12-06, policy_expr.rs) : la ressource
/// `resource` (si la demande en nomme une) et l'agent, `agent:<sender>`, avec
/// leurs attributs (la declaration `type=entity` la plus recente) et leurs
/// ancetres (`member_of`, transitif ; les groupes pour l'agent). En mode
/// `Only`, seules les declarations d'un auteur de politique comptent : un
/// agent ne peut ni se declarer client d'une commande, ni la rattacher a un
/// compte.
async fn load_entities(
    ctx: &ServerContext,
    authors: &super::action_authorization::PolicyAuthors,
    sender: &str,
    resource: Option<&str>,
    out: &mut super::action_authorization::RequestContext,
) {
    use super::policy_expr::Entity;
    let principal_id = format!("agent:{sender}");
    let mut ids = vec![principal_id.as_str()];
    if let Some(r) = resource {
        ids.push(r);
    }
    let rows = {
        let store = ctx.adn_store.lock().await;
        store.entity_relations(&ids).unwrap_or_else(|e| {
            error!("[Handler] entity_relations failed: {}", e);
            Vec::new()
        })
    };
    let revoked = revoked_keys(ctx).await;
    let reg = ctx.agent_registry.read().await;
    let enforced = matches!(authors, super::action_authorization::PolicyAuthors::Only(_));
    let mut attrs: std::collections::HashMap<String, std::collections::HashMap<String, String>> = std::collections::HashMap::new();
    let mut edges: std::collections::HashMap<String, std::collections::HashSet<String>> = std::collections::HashMap::new();
    let proven: Vec<bool> = rows.iter().map(|r| why_not_authorized(r, authors, &reg, &revoked).is_none()).collect();
    let waiting = declarations_awaiting_second_author(&rows, &proven);
    for ((r, p), w) in rows.into_iter().zip(proven).zip(waiting) {
        if enforced && (!p || w) {
            continue;
        }
        if r.predicate == "entity" {
            // La plus recente remplace les precedentes, en entier.
            attrs.insert(r.subject.clone(), r.attrs.clone());
        } else if r.attrs.get("member").is_none_or(|v| v.trim().eq_ignore_ascii_case("true")) {
            edges.entry(r.subject.clone()).or_default().insert(r.object.clone());
        } else if let Some(set) = edges.get_mut(&r.subject) {
            set.remove(&r.object);
        }
    }
    let ancestors = |id: &str| {
        let mut seen = std::collections::HashSet::new();
        let mut todo: Vec<String> = edges.get(id).map(|s| s.iter().cloned().collect()).unwrap_or_default();
        while let Some(a) = todo.pop() {
            if seen.len() >= 256 || !seen.insert(a.clone()) {
                continue;
            }
            if let Some(next) = edges.get(&a) {
                todo.extend(next.iter().cloned());
            }
        }
        seen
    };
    let mut principal = Entity { id: principal_id.clone(), attrs: attrs.get(&principal_id).cloned(), ancestors: ancestors(&principal_id) };
    principal.ancestors.extend(out.groups.iter().map(|g| format!("group:{g}")));
    out.principal = Some(principal);
    out.resource = resource.map(|r| Entity { id: r.to_string(), attrs: attrs.get(r).cloned(), ancestors: ancestors(r) });
}

/// Premiere violation de schema dans ces relations (voir server/schema.rs),
/// ou une declaration SCHEMA avec un type inconnu. Avec AMTHE_POLICY_AUTHORS,
/// seuls les schemas poses (et signes) par un auteur de politique comptent ;
/// le plus recent d'un type remplace les precedents.
async fn schema_violation(ctx: &ServerContext, relations: &[std::collections::HashMap<String, String>]) -> Option<String> {
    for r in relations.iter().filter(|r| r.get("type").map(String::as_str) == Some("SCHEMA")) {
        if let Err(e) = super::schema::columns(r) {
            return Some(format!("SCHEMA {} : {e}", r.get("subject").map(String::as_str).unwrap_or("?")));
        }
    }
    let schemas = relation_schemas(ctx).await;
    if schemas.is_empty() {
        return None;
    }
    relations.iter().find_map(|r| super::schema::violation(r, &schemas))
}

/// Schemas de relations en vigueur (le plus recent de chaque type). Avec
/// AMTHE_POLICY_AUTHORS, seuls ceux d'un auteur de politique comptent.
async fn relation_schemas(ctx: &ServerContext) -> std::collections::HashMap<String, Vec<(String, String)>> {
    let rows = {
        let store = ctx.adn_store.lock().await;
        store.schemas_with_authors().unwrap_or_else(|e| {
            error!("[Handler] schemas_with_authors failed: {}", e);
            Vec::new()
        })
    };
    let mut schemas: std::collections::HashMap<String, Vec<(String, String)>> = std::collections::HashMap::new();
    if rows.is_empty() {
        return schemas;
    }
    let authors = super::action_authorization::PolicyAuthors::from_env();
    let enforced = matches!(authors, super::action_authorization::PolicyAuthors::Only(_));
    let revoked = revoked_keys(ctx).await;
    let reg = ctx.agent_registry.read().await;
    for row in rows {
        if enforced && why_not_authorized(&row, &authors, &reg, &revoked).is_some() {
            continue;
        }
        if let Ok(cols) = super::schema::columns(&row.attrs) {
            schemas.insert(row.subject.clone(), cols);
        }
    }
    schemas
}

/// Regles et entites mal ecrites (2026-12-06, policy_check.rs) : condition
/// illisible ou mal orthographiee, `when` illisible ou mal type.
async fn policy_violation(ctx: &ServerContext, relations: &[std::collections::HashMap<String, String>]) -> Option<String> {
    let needs_schemas = relations.iter().any(|r| r.contains_key("when"));
    let schemas = if needs_schemas { relation_schemas(ctx).await } else { Default::default() };
    // Les schemas d'entites du meme message comptent deja.
    let mut schemas = schemas;
    for r in relations.iter().filter(|r| r.get("type").map(String::as_str) == Some("SCHEMA")) {
        if let (Some(sub), Ok(cols)) = (r.get("subject"), super::schema::columns(r)) {
            schemas.insert(sub.clone(), cols);
        }
    }
    super::policy_check::violation(relations, &super::policy_check::entity_schemas(&schemas))
}

/// Arbre qui se reclame d'une source (tree_source=<agent>) sans engagement
/// signe de cette source, ou dont l'empreinte differe de celle engagee
/// (2026-11-23, voir tree_check.rs). L'engagement retenu est le plus recent
/// de la source, et seulement si sa signature est celle de la cle
/// enregistree de la source : un transmetteur ne peut pas s'engager a sa place.
/// Message signe d'un recu (2026-11-25), lignes separees par `\n`, sans `\n`
/// final. Meme forme cote client : `amthe_receipt.receipt_message`.
pub fn receipt_message(sender: &str, policy_seq: &str, request_hash: &str, audit_hash: &str) -> String {
    format!("amthe-receipt-v1\nsender={sender}\npolicy_seq={policy_seq}\nrequest_hash={request_hash}\naudit_hash={audit_hash}")
}

async fn tree_source_violation(ctx: &ServerContext, relations: &[std::collections::HashMap<String, String>]) -> Option<String> {
    for (tree, source) in super::tree_check::claimed_sources(relations) {
        let rows = {
            let store = ctx.adn_store.lock().await;
            store.tree_commits(&tree).unwrap_or_else(|e| {
                error!("[Handler] tree_commits failed: {}", e);
                Vec::new()
            })
        };
        let revoked = revoked_keys(ctx).await;
        let reg = ctx.agent_registry.read().await;
        let committed = rows.iter().rev().find(|row| {
            row.author.as_deref() == Some(source.as_str())
                && row.signer_key.as_deref().is_some_and(|key| key_in_force(&reg, &revoked, &source, key))
        });
        let Some(commit) = committed else {
            return Some(format!("arbre {tree} : aucun engagement signe de la source {source}"));
        };
        let got = super::tree_check::canonical_hash(relations, &tree);
        if got != commit.object {
            return Some(format!("arbre {tree} : empreinte differente de celle engagee par la source {source}"));
        }
    }
    None
}

/// Valeur recopiee dans une reponse wire : jamais de `"`, `[`, `]` ni de
/// saut de ligne, et entre guillemets (elle peut contenir des virgules).
fn wire_text(v: &str) -> String {
    let clean: String = v.chars().filter(|c| !matches!(c, '"' | '[' | ']' | '\n' | '\r')).take(300).collect();
    format!("\"{clean}\"")
}

fn wire_name(v: Option<&str>) -> String {
    v.filter(|a| super::action_authorization::is_valid_action(a)).unwrap_or("unknown").to_string()
}

pub async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    socket: S,
    ctx: Arc<ServerContext>,
) -> Result<(), Box<dyn std::error::Error>> {
    handle_connection_as(socket, ctx, super::workload_identity::PeerIdentity::None).await
}

/// Comme `handle_connection`, avec l'identite SPIFFE du certificat client
/// (TLS mutuel, voir workload_identity.rs).
pub async fn handle_connection_as<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: S,
    ctx: Arc<ServerContext>,
    peer: super::workload_identity::PeerIdentity,
) -> Result<(), Box<dyn std::error::Error>> {
    let spiffe = super::workload_identity::SpiffePolicy::from_env();
    let mut buffer = vec![0u8; 8192];
    // Trouvaille mineure de l'audit multi-angle (2026-09-03): le buffer de
    // reception etait fixe a 8192 octets et jamais reassemble -- un payload
    // AMTHE legitime plus grand qu'un seul read() TCP (frequent: TCP segmente
    // arbitrairement, rien ne garantit qu'un message applicatif tienne dans
    // un seul appel read()) etait tronque en silence des que raw.len() >
    // 8192, avec un `---END---` jamais atteint -> ParseError::MissingEndMarker
    // trompeur (le payload N'ETAIT PAS malforme, juste coupe par le transport).
    // Fix: accumulateur persistant entre les read(), on n'extrait un message
    // complet que lorsque `---END---` apparait DANS l'accumulateur. Gere
    // aussi le pipelining (plusieurs payloads dans le meme flux TCP): tout
    // ce qui suit le `---END---` du message courant reste dans l'accumulateur
    // pour la prochaine iteration au lieu d'etre perdu.
    let mut accumulated: Vec<u8> = Vec::new();
    const MAX_PAYLOAD_SIZE: usize = 1024 * 1024; // 1 MiB -- tres au-dessus de tout payload AMTHE reel observe cette session

    // CASTLE (Layer 9, castle.rs/castle_wire.rs): un seul dictionnaire pour
    // TOUTE la duree de cette connexion -- c'est le sens de
    // "session-amortized" dans le nom du module (voir le commentaire de
    // module de castle_wire.rs). Cree ici, PAS a l'interieur de la boucle
    // ci-dessous, sinon chaque message repartirait d'un dictionnaire vide
    // et CASTLE ne pourrait jamais amortir quoi que ce soit.
    let mut castle_parser = CastleParser::new(true);

    loop {
        let raw_payload = loop {
            if let Some(end) = find_message_end(&accumulated) {
                let complete: Vec<u8> = accumulated.drain(..end).collect();
                break String::from_utf8_lossy(&complete).to_string();
            }
            if accumulated.len() > MAX_PAYLOAD_SIZE {
                error!(
                    "[Handler] Payload size exceeded MAX_PAYLOAD_SIZE ({} octets) without ---END--- marker -- connexion fermee",
                    MAX_PAYLOAD_SIZE
                );
                let rejection = "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=payload_too_large]\n---END---\n";
                socket.write_all(rejection.as_bytes()).await?;
                return Ok(());
            }

            // DoS slowloris protection: enforce read timeout to close idle/slow connections
            // If no complete message arrives within SOCKET_READ_TIMEOUT, terminate connection
            let read_result = tokio::time::timeout(
                SOCKET_READ_TIMEOUT,
                socket.read(&mut buffer)
            ).await;

            let n = match read_result {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(Box::new(e)),
                Err(_) => {
                    // Timeout: no data received within SOCKET_READ_TIMEOUT
                    error!(
                        "[Handler] Connection timeout (slowloris/idle): no complete message received within {:?} -- connexion fermee",
                        SOCKET_READ_TIMEOUT
                    );
                    let timeout_response = "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=connection_timeout]\n---END---\n";
                    let _ = socket.write_all(timeout_response.as_bytes()).await;
                    return Ok(());
                }
            };

            if n == 0 {
                if accumulated.is_empty() {
                    info!("[Handler] Connection closed normally");
                } else {
                    error!("[Handler] Connection closed with {} incomplete bytes (missing ---END---)", accumulated.len());
                }
                return Ok(());
            }
            accumulated.extend_from_slice(&buffer[..n]);
        };
        info!("[Handler] Received complete message ({} bytes)", raw_payload.len());

        // STEP 0: Security scan (Sessions #6+#7) -- trouve dans un audit multi-angle
        // (2026-09-03) que security::security_scan existait depuis sa creation sans
        // etre appele nulle part sur le chemin reseau reel. Corrige ici: on nettoie
        // les codepoints dangereux (zero-width/bidi/C1) AVANT le parsing, et on
        // rejette purement et simplement tout payload avec une erreur de securite
        // (META imbrique / injection, profondeur de crochets excessive) sans meme
        // tenter de le parser.
        let security_report = security::security_scan(&raw_payload);
        if !security_report.warnings.is_empty() {
            warn!("[Handler] Security warnings: {:?}", security_report.warnings);
        }
        if !security_report.errors.is_empty() {
            error!("[Handler] Security scan rejected payload: {:?}", security_report.errors);
            let rejection = format!(
                "#!AMTHE v5.0.0 MODE=A\n\
                META [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                INTENT_PAYLOAD [purpose=security_rejected, details={}]\n\
                ---END---\n",
                security_report.errors.join("; ").replace("\"", "\\\"")
            );
            socket.write_all(rejection.as_bytes()).await?;
            continue;
        }
        let raw_payload = security_report.cleaned;

        // STEP 1: Parse AMTHE payload
        let parse_result = parser::parse_payload(&raw_payload);
        
        match parse_result {
            Ok(payload) => {
                info!("[Handler] Parse successful");

                // Compression des REPONSES (2026-10-01, response_compression.rs):
                // opt-in explicite par le client via INTENT_PAYLOAD.compress_response,
                // jamais par defaut -- retrocompatibilite totale avec tout client
                // existant qui ne connait pas ce champ. Calcule une seule fois ici,
                // utilise a chaque site socket.write_all(...) de cette branche.
                let want_compressed_response = matches!(
                    payload.intent.get("compress_response").map(String::as_str),
                    Some("true") | Some("1")
                );

                // CASTLE (2026-10-01, castle_wire.rs): deuxieme codec de
                // reponse opt-in, egalement jamais actif par defaut. Si le
                // client demande les deux, compress_response (Master
                // Compresseur) est prioritaire -- send_response() applique
                // cette precedence -- une limite de portee v1 assumee et
                // documentee plutot que de gerer un double-encodage.
                let want_castle_response = matches!(
                    payload.intent.get("castle_response").map(String::as_str),
                    Some("true") | Some("1")
                );

                // STEP 2: Validate semantically
                let validation = validator::validate_payload(&payload);

                if validation.valid {
                    info!("[Handler] Validation passed");

                    // STEP 2c: whitelist des 35 operateurs SDL officiels + MUTUAL
                    // deprecie (semantic.rs) -- avant cette passe, aucun des deux
                    // modules de validation semantique du depot (semantic.rs,
                    // validator_semantic.rs) n'etait jamais appele sur le chemin
                    // TCP reel (trouvaille de l'audit multi-angle 2026-09-03,
                    // decouverte en creusant le fix de la desync MUTUAL). Warnings
                    // uniquement, jamais un rejet -- voir le commentaire de
                    // check_sdl_operator_whitelist pour pourquoi (les predicats KB
                    // en minuscules comme part_of/located_in/born_in ne sont pas
                    // dans ce vocabulaire et sont ignores par construction).
                    let mut semantic_warnings = validator::check_sdl_operator_whitelist(&payload);
                    // Item #2 de la liste des choses a faire (2026-09-04):
                    // les 11 autres checks de semantic.rs (E108/E109/E701/
                    // W502/W503/R9/R10/W602/W603/W604/W605) etaient testes
                    // depuis des mois sans jamais etre appeles par le
                    // serveur reel -- brancher aux cotes de la whitelist
                    // d'operateurs, meme format de reponse, meme politique
                    // (avertissement seul, voir le commentaire de tete de
                    // check_extended_semantic_diagnostics pour pourquoi).
                    semantic_warnings.extend(validator::check_extended_semantic_diagnostics(&payload));
                    // R8 (reconstruit le 2026-09-05 sur le vrai AmthePayload --
                    // voir validator::check_coref_with_references pour
                    // l'historique complet). Meme politique que les deux
                    // appels ci-dessus : avertissement seul, jamais un rejet.
                    semantic_warnings.extend(validator::check_coref_with_references(&payload));
                    // W607 (2026-09-08) : derive de scope intra-payload contre un
                    // SCOPE_LOCK STRICT actif -- voir
                    // validator::check_scope_lock_drift pour la limite honnete
                    // (detecte seulement dans les RELATION structurees de ce
                    // payload, jamais dans le texte libre d'une reponse tierce).
                    semantic_warnings.extend(validator::check_scope_lock_drift(&payload));
                    // W608 (2026-09-23) : entite DEFINE jamais referencee par
                    // aucune RELATION de ce payload -- voir
                    // validator::check_orphaned_entities pour la trouvaille
                    // (amthe_legal_test.py, legal_003 : sujet mal cable sur
                    // une entite au lieu d'une autre, l'entite visee restant
                    // orpheline). Meme politique : avertissement seul.
                    semantic_warnings.extend(validator::check_orphaned_entities(&payload));
                    // R7 (parser.rs) : un bloc DEFINE mal forme (en-tete ou
                    // crochets) est deja "dropped" par le parser -- on
                    // remonte aussi l'avertissement au client plutot que de
                    // le laisser uniquement dans les logs serveur (eprintln!).
                    semantic_warnings.extend(payload.parse_warnings.iter().cloned());

                    // FIX 2026-10-28 (test ai-to-ai live, session en cours) :
                    // jusqu'ici E101 ("Operateur invalide '<X>' -- absent des
                    // 36 operateurs officiels") etait un AVERTISSEMENT PUR,
                    // au meme titre que W601 (MUTUAL deprecie) -- confirme en
                    // envoyant reellement un payload avec type=FOOBAR au
                    // serveur TCP vivant : verdict=PASS, la relation hallucinee
                    // entrait dans le graphe/l'audit chain comme n'importe
                    // quelle relation legitime. C'etait une politique
                    // deliberee (voir le commentaire de check_sdl_operator_whitelist :
                    // "ces checks n'ont jamais ete conçus ni testes comme des
                    // motifs de rejet"), mais elle traitait un opérateur
                    // GARBAGE (sans aucune semantique definie nulle part dans
                    // le code) comme un simple signal consultatif -- alors
                    // qu'un token qui RESSEMBLE a un operateur SDL revendique
                    // (heuristique looks_like_sdl_operator, donc jamais un
                    // predicat KB minuscule legitime comme part_of/born_in)
                    // mais n'existe dans aucun des 39 operateurs officiels ni
                    // dans DEPRECATED_OPERATORS ni dans un vocabulaire de
                    // domaine n'a, par construction, aucune semantique
                    // verifiable -- exactement la meme categorie de probleme
                    // qu'une signature invalide (sig_rejection ci-dessus) :
                    // une tentative d'entree non autorisee dans le vocabulaire
                    // fige, pas un signal d'amelioration optionnel. W601
                    // (MUTUAL deprecie) reste un AVERTISSEMENT : operateur
                    // deprecie != operateur sans semantique, il a un
                    // remplacement documente (EQUALS/POSSESSES/RESEMBLES/
                    // CO_LOCATES/OPPOSES/COMPARES) et le rejeter casserait du
                    // trafic existant qui l'utilise encore sans gain reel.
                    let (blocking_operator_errors, semantic_warnings): (Vec<String>, Vec<String>) =
                        semantic_warnings.into_iter().partition(|w| w.starts_with("E101:"));
                    if !blocking_operator_errors.is_empty() {
                        error!("[Handler] Operateur(s) hors whitelist rejete(s): {:?}", blocking_operator_errors);
                        let detail = blocking_operator_errors.join("; ").replace(',', ";").replace('[', "(").replace(']', ")");
                        let response = format!(
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=operator_whitelist_rejected, detail={}]\n---END---\n",
                            detail
                        );
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // FIX 2026-10-28 (session Olivier, audit live multi-angle) :
                    // E108 ("Contradiction tau-locale", MUST_NOT(S,O,tau) +
                    // PERFORM(S,O,tau) au MEME instant, DANS LE MEME payload)
                    // restait jusqu'ici un SEMANTIC_WARNING pur, sans effet sur
                    // consistency_check/deontic_audit/EXECUTION_TRACE.verdict --
                    // alors meme que le commentaire juste au-dessus de
                    // deontic_audit (plus bas dans ce fichier, "jamais de rejet,
                    // une contradiction a travers l'historique peut etre un vrai
                    // desaccord entre agents/moments -- CONTRAIREMENT a se
                    // contredire dans le meme souffle") qualifie explicitement le
                    // cas INTRA-payload de PLUS grave que le cas cross-historique.
                    // Le cross-historique (deontic_audit) faisait deja basculer le
                    // verdict a FLAGGED ; le cas que ce commentaire designe
                    // lui-meme comme pire recevait, dans les faits, le traitement
                    // le plus faible de tout le pipeline (confirme en direct sur
                    // le binaire release + serveur TCP reel, payload
                    // CONSTRAINTS[MUST_NOT ARR.ACCESS ...] + RELATION[ARR.ACCESS
                    // meme sujet/objet/tau] -> EXECUTION_TRACE[verdict=PASS]).
                    // Reste un SEMANTIC_WARNING (pas un rejet : meme politique
                    // "jamais de rejet" que deontic_audit cross-historique
                    // ci-dessous, un payload malforme n'est pas forcement une
                    // attaque), mais pese maintenant sur le verdict exactement
                    // comme deontic_audit -- parite retablie entre les deux
                    // mecanismes de detection Axiome D.
                    let intra_payload_deontic_contradiction =
                        semantic_warnings.iter().any(|w| w.starts_with("E108:"));

                    let mut semantic_warning_lines = String::new();
                    if !semantic_warnings.is_empty() {
                        warn!("[Handler] Semantic operator warnings: {:?}", semantic_warnings);
                        for w in &semantic_warnings {
                            semantic_warning_lines.push_str(&format!(
                                "SEMANTIC_WARNING [detail={}]\n",
                                w.replace(',', ";").replace('[', "(").replace(']', ")")
                            ));
                        }
                    }

                    // STEP 2a: Verification de signature Ed25519 (Couche 2/securite,
                    // src/signing.rs) — optionnelle globalement, obligatoire seulement
                    // pour un expediteur DEJA enregistre avec une public_key. On rejette
                    // ici (bloquant, meme categorie que securite/parse/validation) plutot
                    // que de laisser passer avec un simple avertissement: une signature
                    // invalide est une tentative d'usurpation, pas un signal consultatif.
                    let sig_check = signing::check_signature(&payload);
                    let sig_sender = payload.intent.get("sender").cloned().unwrap_or_default();
                    let is_agent_register = payload.intent.get("purpose").map(String::as_str) == Some("agent_register");
                    // arbiter_register (2026-09-22) a exactement le meme besoin
                    // d'exemption que agent_register et pour la meme raison: son
                    // propre bloc plus bas gere sig_check avec des messages
                    // specifiques (self_signature_required, etc.), et son identite
                    // (arbiter_id) n'a de toute facon aucun rapport avec
                    // ctx.agent_registry (espace d'identite different) -- la
                    // comparaison embedded_pubkey vs registered_pubkey_for_sender
                    // ci-dessous n'a pas de sens ici.
                    let is_arbiter_register = payload.intent.get("purpose").map(String::as_str) == Some("arbiter_register");
                    // token_status (2026-11-25) : demande en lecture seule du
                    // systeme qui execute une action, souvent PAS un agent
                    // enregistre. Exemptee de signature ; la reponse est signee
                    // par la cle du serveur, avec le nonce du demandeur.
                    let is_token_status = payload.intent.get("purpose").map(String::as_str) == Some("token_status");
                    // Trouvaille du 2026-09-04 (deuxieme passe, apres le durcissement de
                    // council_decision): `signing::check_signature` ne verifie QUE la
                    // coherence interne d'un message avec la cle QU'IL revendique
                    // lui-meme dans META.public_key -- jamais que cette cle correspond
                    // a celle REELLEMENT enregistree pour ce sender. Avant ce fix, meme
                    // avec `signature_required=true` (sender deja enregistre), un
                    // attaquant pouvait signer valablement un message ORDINAIRE avec SA
                    // PROPRE cle tout en usurpant sender=<nom deja connu> -- le message
                    // etait "Valid" (auto-coherent) et passait, sans jamais etre compare
                    // au registre. Deja corrige pour purpose=council_decision (l'action
                    // la plus a consequence) le meme jour; etendu ici a TOUT le trafic
                    // signe par un sender deja enregistre. Un seul lookup de registre
                    // sert desormais aux deux besoins (signature_required ET la
                    // comparaison de cle) au lieu de deux lookups separes comme avant.
                    let embedded_pubkey = payload.meta.get("public_key").cloned();
                    let registered_pubkey_for_sender = {
                        let reg = ctx.agent_registry.read().await;  // STEP 2a: lecture seule, 100+ msg/sec
                        reg.agents.iter().find(|a| a.name == sig_sender).and_then(|a| a.public_key.clone())
                    };
                    let signature_required = registered_pubkey_for_sender.is_some() || ctx.require_signatures;
                    // Revocation (2026-11-25) : une cle revoquee ne signe plus
                    // rien -- ni message, ni enregistrement, ni rotation. Si la
                    // cle ENREGISTREE de l'expediteur est revoquee, il ne parle
                    // plus jusqu'a ce qu'un auteur de politique inscrive une
                    // nouvelle cle (key_enroll). Base illisible : refus.
                    let key_revoked = {
                        let store = ctx.adn_store.lock().await;
                        let revoked = |k: &Option<String>| k.as_deref().is_some_and(|k| store.is_key_revoked(k).unwrap_or(true));
                        revoked(&embedded_pubkey) || (!is_agent_register && revoked(&registered_pubkey_for_sender))
                    };
                    // purpose=agent_register est delibrement EXEMPTE de ce rejet global:
                    // ce bloc court-circuit gere lui-meme son propre sig_check juste plus
                    // bas (bloc B-2), avec des messages d'erreur specifiques au contexte
                    // d'enregistrement (self_signature_required, etc.) -- sans cette
                    // exemption, un agent_register sans signature ou avec une signature
                    // incomplete serait TOUJOURS intercepte ici avec le message generique
                    // "signature_invalid"/"incomplete_signature_fields", rendant les
                    // branches dediees du bloc agent_register inatteignables en pratique
                    // (trouvaille du smoke test live, pas anticipee dans le plan initial).
                    // C'est aussi pourquoi la comparaison de cle ci-dessous n'affecte
                    // jamais une (re)inscription legitime: un agent qui fait tourner sa
                    // cle via un NOUVEL agent_register n'est jamais intercepte ici, quelle
                    // que soit l'ancienne cle enregistree.
                    // Identite de charge de travail (2026-11-25) : en TLS mutuel avec
                    // AMTHE_SPIFFE_TRUST_DOMAIN, le sender doit etre le nom du certificat.
                    let spiffe_rejection = if is_token_status { None } else { spiffe.check(&peer, &sig_sender).err() };
                    // Agent federe dont l'attestation a expire (2026-11-25).
                    let federation_expired = !is_agent_register && registered_pubkey_for_sender.is_some()
                        && ctx.adn_store.lock().await.federated_expiry(&sig_sender).ok().flatten()
                            .is_some_and(|exp| chrono::Utc::now().timestamp() > exp);
                    let sig_rejection: Option<&'static str> = if let Some(r) = spiffe_rejection {
                        Some(r)
                    } else if federation_expired {
                        Some("federation_expired")
                    } else if key_revoked {
                        Some("key_revoked")
                    } else if is_agent_register || is_arbiter_register || is_token_status {
                        None
                    } else {
                        match &sig_check {
                            SignatureCheck::Invalid(_) => Some("signature_invalid"),
                            SignatureCheck::NotPresent if signature_required && registered_pubkey_for_sender.is_none() => Some("signature_required_strict_mode"),
                            SignatureCheck::NotPresent if signature_required => Some("missing_signature_for_registered_agent"),
                            // Mode strict : une signature valide ne suffit pas, la cle doit
                            // etre celle d'un agent ENREGISTRE -- sinon n'importe qui signe
                            // avec une cle jetable sous un nom jamais enregistre.
                            SignatureCheck::Valid if registered_pubkey_for_sender.is_none() && ctx.require_signatures => Some("sender_not_registered_strict_mode"),
                            SignatureCheck::Valid if signature_required && embedded_pubkey != registered_pubkey_for_sender => Some("public_key_mismatch"),
                            _ => None,
                        }
                    };
                    if let Some(reason) = sig_rejection {
                        error!("[Handler] Signature rejected for '{}': {}", sig_sender, reason);
                        let detail = if let SignatureCheck::Invalid(d) = &sig_check { d.clone() } else { reason.to_string() };
                        let response = format!(
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=signature_rejected, reason={}, detail={}]\n---END---\n",
                            reason, detail
                        );
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // STEP 2-schema (2026-11-22) : TYPAGE. Une relation dont le type
                    // a un schema declare (RELATION [type=SCHEMA, subject=<type>,
                    // champ=num|int|date|bool|str]) doit en respecter les types ; une
                    // declaration SCHEMA doit n'utiliser que des types connus. Sinon,
                    // le message entier est refuse et rien n'est stocke.
                    if !payload.relations.is_empty() {
                        if let Some(detail) = schema_violation(&ctx, &payload.relations).await {
                            warn!("[Handler] Schema rejected for '{}': {}", sig_sender, detail);
                            let response = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=schema_rejected, detail={}]\n---END---\n",
                                wire_text(&detail)
                            );
                            send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                            continue;
                        }
                    }

                    // STEP 2-policy-check (2026-12-06) : une regle mal ecrite
                    // (condition illisible ou mal orthographiee, `when` qui ne se
                    // lit pas ou ne se type pas) est refusee a la publication,
                    // au lieu d'etre traitee en silence au moment de decider.
                    if !payload.relations.is_empty() {
                        if let Some(detail) = policy_violation(&ctx, &payload.relations).await {
                            warn!("[Handler] Policy rejected for '{}': {}", sig_sender, detail);
                            let response = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=policy_rejected, detail={}]\n---END---\n",
                                wire_text(&detail)
                            );
                            send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                            continue;
                        }
                    }

                    // STEP 2-tree-check (2026-11-23) : COMPLETUDE DES ARBRES. Les
                    // relations d'un arbre (tree=<id>) annoncent leurs enfants
                    // (tree_n) ; un arbre auquel il manque une branche, un element
                    // sans parent ou en double est refuse en entier, avant d'etre
                    // stocke (voir tree_check.rs). Un arbre qui se reclame d'une
                    // source (tree_source) doit avoir l'empreinte que cette source a
                    // engagee et signee (tree_commit).
                    let tree_problem = match super::tree_check::violation(&payload.relations) {
                        Some(d) => Some(d),
                        None => tree_source_violation(&ctx, &payload.relations).await,
                    };
                    if let Some(detail) = tree_problem {
                        warn!("[Handler] Tree rejected for '{}': {}", sig_sender, detail);
                        let response = format!(
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=tree_rejected, detail={}]\n---END---\n",
                            wire_text(&detail)
                        );
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // STEP 2-seq (2026-11-25, banc public benchmark/, modele T2) :
                    // ORDRE DE L'AUTEUR. Un message qui porte `policy_seq` n'est
                    // accepte que s'il est plus recent que le dernier accepte de cet
                    // expediteur ; sinon `stale_policy`, rien n'est stocke. Avant,
                    // deux messages authentiques livres dans le desordre faisaient
                    // gagner l'ancienne regle. Exige une signature valide : sinon un
                    // tiers pourrait avancer la sequence d'un auteur et le bloquer.
                    if let Some(raw_seq) = payload.intent.get("policy_seq") {
                        let rejection = match (raw_seq.parse::<u64>().ok().filter(|v| *v <= i64::MAX as u64), &sig_check) {
                            (None, _) => Some(("policy_seq_invalid".to_string(), String::new())),
                            (Some(_), c) if *c != SignatureCheck::Valid => Some(("policy_seq_requires_signature".to_string(), String::new())),
                            (Some(seq), _) => match ctx.adn_store.lock().await.advance_policy_seq(&sig_sender, seq) {
                                Ok(None) => None,
                                Ok(Some(last)) => Some(("stale_policy".to_string(), format!(", last_seq={last}"))),
                                Err(e) => Some(("policy_seq_store_error".to_string(), format!(", detail={}", wire_text(&e.to_string())))),
                            },
                        };
                        if let Some((purpose, extra)) = rejection {
                            warn!("[Handler] policy_seq rejected for '{}': {}", sig_sender, purpose);
                            let response = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose={purpose}, policy_seq={}{extra}]\n---END---\n",
                                wire_text(raw_seq)
                            );
                            send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                            continue;
                        }
                    }

                    // STEP 2b: Decision du RestrictedCouncil (couche 3b, portee reduite v1)
                    // — purpose=council_decision est traite a part: ce n'est pas un
                    // nouveau fait a verifier/stocker, c'est une action sur une entree
                    // DEJA dans l'adn_store. On court-circuite le reste du pipeline.
                    // STEP 2-action (Couche 9, 2026-11-20) : AUTORISATION AVANT ACTION.
                    // L'agent demande avant d'agir ; decision d'apres l'historique
                    // persiste des obligations / interdictions (voir
                    // action_authorization.rs pour les regles). Arrive ici, la
                    // signature a deja passe STEP 2a (invalide, ou cle differente de
                    // celle enregistree -> rejet plus haut). La demande et sa
                    // decision sont inscrites dans la chaine d'audit, et le message
                    // est stocke (sans relation : ce n'est pas une affirmation, il ne
                    // doit pas alimenter l'historique deontique).
                    // STEP 2-policy (Couche 9, 2026-11-21) : POLITIQUE EFFECTIVE de
                    // l'expediteur -- obligations (a faire meme si la tache ne les
                    // cite pas), interdictions, avec leurs raisons, et regles que le
                    // serveur IGNORE (auteur sans autorite). Lecture seule : rien
                    // n'est ajoute a la chaine d'audit.
                    // STEP 2-tree (2026-11-22) : relire un ARBRE (mode arbre du AMTHE
                    // compact, envoye en relations portant tree=<id>). Signe, lecture
                    // seule. Les relations sont rendues dans l'ordre d'envoi, avec
                    // tous leurs attributs, pour que le SDK reconstruise l'arbre.
                    if payload.intent.get("purpose").map(String::as_str) == Some("tree_query") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let tree = payload.intent.get("tree").cloned().unwrap_or_default();
                        let response = if !identity_proven {
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                             INTENT_PAYLOAD [purpose=tree_denied, reason=signature_required]\n---END---\n".to_string()
                        } else if !super::action_authorization::is_valid_action(&tree) {
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                             INTENT_PAYLOAD [purpose=tree_denied, reason=invalid_tree_id]\n---END---\n".to_string()
                        } else {
                            let source = payload.intent.get("source").filter(|v| !v.is_empty()).cloned();
                            let rows = ctx.adn_store.lock().await.tree_relations_from(&tree, source.as_deref()).unwrap_or_else(|e| {
                                error!("[Handler] tree_relations failed: {}", e);
                                Vec::new()
                            });
                            let mut out = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=tree, sender=server, receiver={}, tree={}, relations={}]\n",
                                sender, tree, rows.len()
                            );
                            for r in &rows {
                                let mut keys: Vec<&String> = r.keys().filter(|k| !matches!(k.as_str(), "type" | "subject" | "object")).collect();
                                keys.sort();
                                let mut line = format!("RELATION [type={}, subject={}, object={}",
                                    wire_text(&r["type"]), wire_text(&r["subject"]), wire_text(&r["object"]));
                                for k in keys {
                                    if super::action_authorization::is_valid_action(k) {
                                        line.push_str(&format!(", {k}={}", wire_text(&r[k])));
                                    }
                                }
                                out.push_str(&line);
                                out.push_str("]\n");
                            }
                            out.push_str("---END---\n");
                            out
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    if payload.intent.get("purpose").map(String::as_str) == Some("policy_query") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let response = if !identity_proven || !super::action_authorization::is_valid_action(&sender) {
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                             INTENT_PAYLOAD [purpose=policy_denied, reason=signature_required]\n---END---\n".to_string()
                        } else {
                            let authors = super::action_authorization::PolicyAuthors::from_env();
                            let rules = load_policy_rules(&ctx, &authors, &sender).await;
                            let req_ctx = load_request_context(&ctx, &authors, &sender, None).await;
                            let policy = super::action_authorization::effective_policy(&sender, &rules, &authors, &req_ctx);
                            // Arrets d'urgence qui concernent cet agent (2026-11-25).
                            let stops: Vec<String> = {
                                let mut v: Vec<String> = ctx.adn_store.lock().await.emergency_stops().unwrap_or_default()
                                    .into_iter().map(|s| s.0)
                                    .filter(|sc| sc == "all" || sc.starts_with("action:") || *sc == format!("agent:{sender}"))
                                    .collect();
                                if super::emergency::operator_stop(super::emergency::stop_file(ctx.server_key.path.as_deref()).as_deref()).is_some() {
                                    v.insert(0, "operator".to_string());
                                }
                                v
                            };
                            let mut roles: Vec<&String> = req_ctx.roles.iter().collect();
                            roles.sort();
                            let roles = roles.iter().map(|r| r.as_str()).filter(|r| super::action_authorization::is_valid_action(r)).collect::<Vec<_>>().join(" ");
                            let mut out = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=policy, sender=server, receiver={}, required={}, permitted={}, forbidden={}, ignored={}, authors_enforced={}, default={}{}]\n",
                                sender, policy.required.len(), policy.permitted.len(), policy.forbidden.len(), policy.ignored.len(),
                                matches!(authors, super::action_authorization::PolicyAuthors::Only(_)),
                                // Ce que decide le serveur pour une action SANS regle
                                // (2026-11-21) : sans ca, l'agent refusait par prudence
                                // des actions autorisees.
                                match super::action_authorization::DefaultPolicy::from_env() {
                                    super::action_authorization::DefaultPolicy::Allow => "allow",
                                    super::action_authorization::DefaultPolicy::Deny => "deny",
                                },
                                {
                                    // Actions gouvernees (2026-11-25) : refusees sans regle
                                    // d'un auteur ; l'agent doit le savoir pour ne pas les tenter.
                                    let g = super::action_authorization::GovernedActions::from_env();
                                    let mut extra = if roles.is_empty() { String::new() } else { format!(", roles={}", wire_text(&roles)) };
                                    if !g.patterns().is_empty() {
                                        extra.push_str(&format!(", governed={}", wire_text(&g.patterns().join(" "))));
                                    }
                                    if !stops.is_empty() {
                                        extra.push_str(&format!(", emergency_stop={}", wire_text(&stops.join(" "))));
                                    }
                                    let approvals = super::approval::ApprovalPolicy::from_env();
                                    if !approvals.actions.is_empty() {
                                        extra.push_str(&format!(", approval={}", wire_text(&approvals.actions.join(" "))));
                                    }
                                    extra
                                },
                            );
                            for (decision, list) in [("required", &policy.required), ("permitted", &policy.permitted), ("forbidden", &policy.forbidden)] {
                                for e in list {
                                    // Une regle listee est en vigueur : ses conditions de
                                    // faits sont donc REMPLIES, et le serveur le dit
                                    // (fact_now), au lieu de laisser l'agent deviner.
                                    let mut conds: String = e.conditions.describe().into_iter()
                                        .map(|(k, v)| format!(", {k}={}", wire_text(&v))).collect();
                                    if e.conditions.total_above.is_some() || e.conditions.total_at_most.is_some() {
                                        // Total deja autorise dans la fenetre : l'agent n'a pas a
                                        // le recompter (c'est la faiblesse que ces regles visent).
                                        let spent = ctx.adn_store.lock().await.authorized_amounts(&sender, &e.action).unwrap_or_default();
                                        let view = super::action_authorization::RequestContext { spent, ..req_ctx.clone() };
                                        conds.push_str(&format!(", spent_now={}", view.spent_within(e.conditions.total_window_secs)));
                                    }
                                    // Etat ACTUEL de chaque fait cite : true, false ou unknown
                                    // (un fait inconnu peut maintenir une interdiction).
                                    for (key, fact) in [("if_fact_now", &e.conditions.if_fact), ("unless_fact_now", &e.conditions.unless_fact)] {
                                        if let Some(f) = fact {
                                            let state = match req_ctx.fact(f) { Some(true) => "true", Some(false) => "false", None => "unknown" };
                                            conds.push_str(&format!(", {key}={state}"));
                                        }
                                    }
                                    out.push_str(&format!(
                                        "POLICY_RULE [action={}, decision={}, modality={}, author={}{}{}{}]\n",
                                        e.action, decision, e.modality, wire_name(e.author.as_deref()),
                                        e.via_role.as_deref().map(|r| format!(", via_role={}", wire_name(Some(r)))).unwrap_or_default(),
                                        if e.otherwise { format!("{conds}, applies=otherwise") } else { conds },
                                        e.reason.as_deref().map(|r| format!(", reason={}", wire_text(r))).unwrap_or_default(),
                                    ));
                                }
                            }
                            for e in &policy.ignored {
                                out.push_str(&format!(
                                    "POLICY_IGNORED [action={}, modality={}, author={}, why={}]\n",
                                    e.action, e.modality, wire_name(e.author.as_deref()), e.why_ignored.unwrap_or("ignored"),
                                ));
                            }
                            out.push_str("---END---\n");
                            out
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // Verification EN DIRECT d'un jeton (2026-11-25) : un jeton delivre
                    // vaut-il encore ? Il ne vaut plus si la cle de l'agent est
                    // revoquee ou si un arret d'urgence le couvre, meme avant son
                    // expiration. Reponse signee :
                    //   amthe-token-status-v1\naudit_hash=..\nstatus=..\nnonce=..\nchecked_at=..
                    if is_token_status {
                        let audit_hash = payload.intent.get("audit_hash").cloned().unwrap_or_default();
                        let nonce = payload.intent.get("nonce").cloned().unwrap_or_default();
                        let hash_ok = audit_hash.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()));
                        let nonce_ok = nonce.len() >= 8 && super::action_authorization::is_valid_action(&nonce);
                        // consume=true (2026-12-05) : le garde demande au serveur de
                        // MARQUER le jeton utilise, de facon atomique. L'usage unique est
                        // alors tenu par le serveur, et partage par tous les systemes
                        // vises (plusieurs copies d'une gate, deux services qui exposent
                        // la meme action). Avant, chaque garde tenait son propre registre :
                        // un meme jeton passait une fois sur CHACUN.
                        let consume = payload.intent.get("consume").is_some_and(|v| v == "true");
                        let response = if !hash_ok || !nonce_ok {
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                             INTENT_PAYLOAD [purpose=token_status_rejected, reason=invalid_audit_hash_or_nonce]\n---END---\n".to_string()
                        } else {
                            let now = chrono::Utc::now().timestamp();
                            // Version de la politique (2026-12-05) : recalculee pour l'agent
                            // et l'action du jeton ; differente -> `policy_changed`.
                            let issued = ctx.adn_store.lock().await.issued_token(&audit_hash).ok().flatten();
                            // Lu dans sa propre instruction : le verrou est rendu avant de
                            // recharger la politique (qui le reprend).
                            let issued_policy = ctx.adn_store.lock().await.issued_token_policy(&audit_hash).ok().flatten();
                            let policy_now_differs = match (issued.as_ref(), issued_policy) {
                                (Some((agent, action, _, _)), Some((Some(then), amount))) => {
                                    let authors = super::action_authorization::PolicyAuthors::from_env();
                                    let rules = load_policy_rules(&ctx, &authors, agent).await;
                                    let rc = load_request_context(&ctx, &authors, agent,
                                        amount.as_deref().and_then(super::action_authorization::parse_amount)).await;
                                    super::action_authorization::policy_fingerprint(agent, action, &rules, &authors, &rc) != then
                                }
                                _ => false,
                            };
                            let status = {
                                let store = ctx.adn_store.lock().await;
                                match store.issued_token(&audit_hash) {
                                    Ok(None) => "unknown",
                                    Err(_) => "unknown",
                                    Ok(Some(_)) if super::emergency::operator_stop(super::emergency::stop_file(ctx.server_key.path.as_deref()).as_deref()).is_some() => "stopped",
                                    Ok(Some((agent, action, key, expires))) => {
                                        let current = {
                                            let reg = ctx.agent_registry.read().await;
                                            reg.agents.iter().find(|a| a.name == agent).and_then(|a| a.public_key.clone())
                                        };
                                        // Revocation en vol (2026-12-06) : un mandat revoque (ou un
                                        // de ses parents) arrete aussi les jetons deja delivres.
                                        let mandate_revoked = match store.issued_token_extra(&audit_hash) {
                                            Ok(Some((Some(m), _))) => store.mandate_chain(&m, super::mandate::MAX_DEPTH)
                                                .map(|c| c.is_empty() || c.iter().any(|x| x.revoked)).unwrap_or(true),
                                            Ok(_) => false,
                                            Err(_) => true,
                                        };
                                        let revoked = mandate_revoked || [key.as_deref(), current.as_deref()].into_iter().flatten()
                                            .any(|k| store.is_key_revoked(k).unwrap_or(true));
                                        let stops = store.emergency_stops().unwrap_or_else(|_| vec![("all".into(), String::new(), None)]);
                                        if now > expires {
                                            "expired"
                                        } else if revoked {
                                            "revoked"
                                        } else if super::emergency::covering(stops.iter().map(|s| s.0.as_str()), &agent, Some(&action)).is_some() {
                                            "stopped"
                                        } else if policy_now_differs {
                                            "policy_changed"
                                        } else if consume {
                                            // Erreur de stockage -> pas de « valid » (ferme par defaut).
                                            match store.mark_token_used(&audit_hash, now) {
                                                Ok(true) => "valid",
                                                Ok(false) => "used",
                                                Err(_) => "unknown",
                                            }
                                        } else if store.token_used(&audit_hash).unwrap_or(true) {
                                            "used"
                                        } else {
                                            "valid"
                                        }
                                    }
                                }
                            };
                            // La ligne `consume=true` est SIGNEE : un intermediaire qui la
                            // retire de la demande obtient une reponse sans elle, que le
                            // garde refuse (il sait qu'il l'a demandee).
                            let msg = format!("amthe-token-status-v1\naudit_hash={audit_hash}\nstatus={status}\nnonce={nonce}\nchecked_at={now}{}",
                                              if consume { "\nconsume=true" } else { "" });
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=token_status, sender=server, audit_hash={audit_hash}, status={status}, nonce={nonce}, checked_at={now}{}, signature={}]\n---END---\n",
                                if consume { ", consume=true" } else { "" },
                                ctx.server_key.sign_hex(msg.as_bytes())
                            )
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // Attestation d'identite pour un serveur pair (2026-11-25,
                    // federation.rs) : signee par la cle de CE serveur, pour l'agent
                    // qui la demande et sa cle enregistree, valable AMTHE_FEDERATION_TTL_SECS.
                    if payload.intent.get("purpose").map(String::as_str) == Some("identity_assertion") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let response = if !identity_proven || !super::action_authorization::is_valid_action(&sender) || sender.contains('.') && super::federation::reserved_by_peer(&sender, &super::federation::peers()).is_some() {
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                             INTENT_PAYLOAD [purpose=control_denied, request=identity_assertion, reason=not_authorized]\n---END---\n".to_string()
                        } else {
                            let issuer = super::federation::server_name();
                            let key = registered_pubkey_for_sender.clone().unwrap_or_default().to_ascii_lowercase();
                            let now = chrono::Utc::now().timestamp();
                            let exp = now + super::federation::ttl_secs();
                            let sig = ctx.server_key.sign_hex(super::federation::message(&issuer, &sender, &key, now, exp).as_bytes());
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=identity_assertion_issued, sender=server, receiver={sender}, issuer={issuer}, agent={sender}, public_key={key}, issued_at={now}, expires_at={exp}, signature={sig}]\n---END---\n"
                            )
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // Demandes d'accord en attente (2026-11-25, approval.rs) : pour un
                    // approbateur seulement, signe. Lecture seule.
                    if payload.intent.get("purpose").map(String::as_str) == Some("approval_list") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let approvals = super::approval::ApprovalPolicy::from_env();
                        let response = if !identity_proven || !approvals.is_approver(&sender) {
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                                 INTENT_PAYLOAD [purpose=control_denied, sender=server, receiver={}, request=approval_list, reason={}]\n---END---\n",
                                wire_name(Some(&sender)), if identity_proven { "not_authorized" } else { "signature_required" }
                            )
                        } else {
                            let since = chrono::Utc::now().timestamp() - approvals.ttl_secs;
                            let (rows, secret) = {
                                let store = ctx.adn_store.lock().await;
                                let rows: Vec<_> = store.pending_approvals(since, 200).unwrap_or_default().into_iter()
                                    // Tirage au hasard : un approbateur ne voit que ce qui lui est tire.
                                    .filter(|r| r.assigned_to.is_empty() || r.assigned_to.contains(&sender)).collect();
                                let secret = if approvals.blind_args.is_empty() { String::new() }
                                    else { store.server_secret("approval_alias").unwrap_or_default() };
                                (rows, secret)
                            };
                            let mut out = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=approvals, sender=server, receiver={sender}, pending={}]\n",
                                rows.len()
                            );
                            for r in rows.iter().filter(|r| r.agent != sender) {
                                // Dictee a l'aveugle : les valeurs a dicter ne sont pas montrees.
                                let hidden = super::approval::readback_args(r.note.as_deref());
                                // Fournisseur aveugle (2026-12-09) : un alias stable a sa place, et
                                // pas d'empreinte, qui permettrait de deviner en essayant des noms.
                                let masked = if !secret.is_empty() {
                                    super::approval::shown_args(r.args_b64.as_deref(), &hidden, &approvals.blind_args, &secret)
                                } else if !hidden.is_empty() {
                                    super::approval::mask_args(r.args_b64.as_deref(), &hidden)
                                } else { None };
                                let hidden = if masked.is_some() && hidden.is_empty() { vec![String::new()] } else { hidden };
                                out.push_str(&format!(
                                    "APPROVAL [approval_id={}, agent={}, action={}{}{}{}{}, requested_at={}, expires_at={}]\n",
                                    r.id, wire_name(Some(&r.agent)), wire_name(Some(&r.action)),
                                    r.amount.as_deref().map(|a| format!(", amount={a}")).unwrap_or_default(),
                                    // Motif et approbateurs (2026-12-10) : `replaces=` signale un changement de compte.
                                    r.note.as_deref().map(|n| format!(", {n}")).unwrap_or_default(),
                                    if r.needed > 1 { format!(", approvals={}, approvers_needed={}", r.approved_by.len(), r.needed) } else { String::new() },
                                    // Arguments exacts (2026-12-05) : l'approbateur voit ce qu'il approuve.
                                    r.args_sha256.as_deref().map(|h| match (&masked, hidden.is_empty()) {
                                        (_, true) => format!(", args_sha256={h}{}",
                                            r.args_b64.as_deref().map(|b| format!(", args_b64={b}")).unwrap_or_default()),
                                        (Some(m), false) => format!(", args_masked_b64={m}"),
                                        (None, false) => String::new(),
                                    }).unwrap_or_default(),
                                    r.requested_at, r.requested_at + approvals.ttl_secs,
                                ));
                            }
                            out.push_str("---END---\n");
                            out
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // Demandes de confirmation (2026-12-09) : l'agent d'un fournisseur
                    // inscrit lit ce que le serveur lui demande de confirmer. Il repond par
                    // une preuve signee (`purpose=evidence`), ou l'annule (`status=void`).
                    // Audit des approbateurs (2026-12-09) : un auditeur lit les votes, les
                    // pieges et les reflexes de chaque approbateur. Lecture seule, signe.
                    if let Some(query) = payload.intent.get("purpose").map(String::as_str)
                        .filter(|p| matches!(*p, "confirmation_requests" | "audit_report")).map(str::to_string) {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let approvals = super::approval::ApprovalPolicy::from_env();
                        let now = chrono::Utc::now().timestamp();
                        let store = ctx.adn_store.lock().await;
                        let allowed = identity_proven && if query == "audit_report" {
                            approvals.is_auditor(&sender)
                        } else {
                            store.is_supplier_signer_agent(&sender).unwrap_or(false)
                        };
                        let response = if !allowed {
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                                 INTENT_PAYLOAD [purpose=control_denied, sender=server, receiver={}, request={query}, reason={}]\n---END---\n",
                                wire_name(Some(&sender)), if identity_proven { "not_authorized" } else { "signature_required" }
                            )
                        } else if query == "confirmation_requests" {
                            use base64::Engine;
                            let rows = store.confirmation_requests_for(&sender, now - 7 * 86_400).unwrap_or_default();
                            let mut out = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=confirmation_requests, sender=server, receiver={sender}, pending={}]\n", rows.len());
                            for (supplier, kind, id, fields, at) in rows {
                                out.push_str(&format!("CONFIRM [supplier={supplier}, kind={kind}, evidence_id={id}, fields_b64={}, requested_at={at}]\n",
                                                      base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(fields.as_bytes())));
                            }
                            out.push_str("---END---\n");
                            out
                        } else {
                            let since = payload.intent.get("since").and_then(|v| v.parse::<i64>().ok()).unwrap_or(now - 30 * 86_400);
                            let votes = store.approval_votes_since(since, 5000).unwrap_or_default();
                            audit_report_text(&sender, &votes)
                        };
                        drop(store);
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // Mode integre (2026-12-05, embedded.rs) : le paquet de politique
                    // SIGNE d'un agent, pour decider dans son propre processus. Un agent
                    // pour lui-meme ; un auteur de politique, pour tout agent.
                    if payload.intent.get("purpose").map(String::as_str) == Some("policy_bundle") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let authors = super::action_authorization::PolicyAuthors::from_env();
                        let is_author = matches!(authors, super::action_authorization::PolicyAuthors::Only(_)) && authors.includes(&sender);
                        let agent = payload.intent.get("agent").cloned().unwrap_or_else(|| sender.clone());
                        let refusal = if !identity_proven { Some("signature_required") }
                            else if !super::action_authorization::is_valid_action(&agent) { Some("invalid_agent") }
                            else if agent != sender && !is_author { Some("not_authorized") }
                            else { None };
                        let response = if let Some(why) = refusal {
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                                 INTENT_PAYLOAD [purpose=control_denied, sender=server, receiver={}, request=policy_bundle, reason={why}]\n---END---\n",
                                wire_name(Some(&sender))
                            )
                        } else {
                            let bundle = build_policy_bundle(&ctx, &authors, &agent).await;
                            let (json, b64) = bundle.encode();
                            let sig = ctx.server_key.sign_hex(&super::embedded::Bundle::signing_bytes(&json));
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=policy_bundle, sender=server, receiver={}, agent={}, rules={}, audit_seq={}, expires_at={}, bundle={b64}, bundle_sig={sig}]\n---END---\n",
                                wire_name(Some(&sender)), agent, bundle.rules.len(), bundle.audit_seq, bundle.expires_at
                            )
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // Preuve sur la politique (2026-12-05, policy_verify.rs) : « cet agent
                    // peut-il JAMAIS faire cette action ? », par enumeration exhaustive.
                    // Un auteur de politique, pour tout agent ; un agent, pour lui-meme.
                    if payload.intent.get("purpose").map(String::as_str) == Some("policy_verify") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let authors = super::action_authorization::PolicyAuthors::from_env();
                        let is_author = matches!(authors, super::action_authorization::PolicyAuthors::Only(_)) && authors.includes(&sender);
                        let agent = payload.intent.get("agent").cloned().unwrap_or_else(|| sender.clone());
                        let action = payload.intent.get("action").cloned().unwrap_or_default();
                        let any_roles = payload.intent.get("any_roles").is_some_and(|v| v == "true");
                        let valid = |v: &str| super::action_authorization::is_valid_action(v);
                        let refusal = if !identity_proven { Some("signature_required") }
                            else if !valid(&agent) || !valid(&action) { Some("invalid_agent_or_action") }
                            else if agent != sender && !is_author { Some("not_authorized") }
                            else { None };
                        let response = if let Some(why) = refusal {
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                                 INTENT_PAYLOAD [purpose=control_denied, sender=server, receiver={}, request=policy_verify, reason={why}]\n---END---\n",
                                wire_name(Some(&sender))
                            )
                        } else {
                            let rules = load_policy_rules(&ctx, &authors, &agent).await;
                            let base = load_request_context(&ctx, &authors, &agent, None).await;
                            let a = super::policy_verify::analyse(&agent, &action, &rules, &authors,
                                super::action_authorization::DefaultPolicy::from_env(), &base, any_roles);
                            let max = match a.max_allowed_amount {
                                Some(m) if m.is_infinite() => ", max_allowed_amount=unbounded".to_string(),
                                Some(m) => format!(", max_allowed_amount={m}"),
                                None => String::new(),
                            };
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=policy_verified, sender=server, receiver={sender}, agent={agent}, action={action}, \
                                 verdict={}, complete={}, cases={}, allowed_cases={}{max}{}{}{}]\n---END---\n",
                                if a.complete || a.cases > 0 { a.verdict() } else { "unknown" }, a.complete, a.cases, a.allowed,
                                a.allowed_example.map(|c| format!(", allowed_example={}", c.describe())).unwrap_or_default(),
                                a.denied_example.map(|c| format!(", denied_example={}", c.describe())).unwrap_or_default(),
                                a.why_incomplete.map(|w| format!(", why_incomplete={w}")).unwrap_or_default(),
                            )
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // Simulateur de politique (2026-12-05) : un auteur soumet des regles
                    // CANDIDATES (RELATION avec modality) ; rien n'est enregistre. Pour
                    // chaque (agent, action) touche, le serveur rejoue la preuve de
                    // `policy_verify` avant et apres, et dit ce qui change.
                    if payload.intent.get("purpose").map(String::as_str) == Some("policy_simulate") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let authors = super::action_authorization::PolicyAuthors::from_env();
                        let only = matches!(authors, super::action_authorization::PolicyAuthors::Only(_));
                        let valid = |v: &str| super::action_authorization::is_valid_action(v);
                        let any_roles = payload.intent.get("any_roles").is_some_and(|v| v == "true");
                        let forced_agent = payload.intent.get("agent").cloned();
                        let candidates: Vec<super::action_authorization::Rule> = payload.relations.iter()
                            .filter(|r| r.get("modality").is_some())
                            .map(|r| {
                                let attrs: std::collections::HashMap<String, String> = r.iter()
                                    .filter(|(k, _)| !matches!(k.as_str(), "type" | "subject" | "object" | "modality" | "reason"))
                                    .map(|(k, v)| (k.clone(), v.clone())).collect();
                                super::action_authorization::Rule {
                                    conditions: super::action_authorization::Conditions::from_attrs(&attrs),
                                    subject: r.get("subject").cloned().unwrap_or_default(),
                                    object: r.get("object").cloned().unwrap_or_default(),
                                    modality: r.get("modality").cloned().unwrap_or_default(),
                                    authorized: true,
                                    author: Some(sender.clone()),
                                    reason: r.get("reason").cloned(),
                                    why_ignored: None,
                                }
                            })
                            .collect();
                        // Paires (agent, action) : l'agent impose, sinon le sujet de chaque regle.
                        let mut pairs: Vec<(String, String)> = Vec::new();
                        for c in &candidates {
                            let agent = forced_agent.clone().unwrap_or_else(|| c.subject.clone());
                            if !pairs.contains(&(agent.clone(), c.object.clone())) {
                                pairs.push((agent, c.object.clone()));
                            }
                        }
                        let refusal = if !identity_proven { Some("signature_required") }
                            else if only && !authors.includes(&sender) { Some("not_authorized") }
                            else if candidates.is_empty() || candidates.len() > 64 { Some("one_to_64_candidate_rules") }
                            else if pairs.len() > 16 { Some("too_many_pairs") }
                            else if pairs.iter().any(|(a, o)| !valid(a) || !valid(o)) { Some("give_agent_for_role_or_group_rules") }
                            else if candidates.iter().any(|c| !c.conditions.invalid.is_empty()
                                || !matches!(c.modality.as_str(), "MUST" | "MUST_NOT" | "MAY")) { Some("invalid_candidate_rule") }
                            else { None };
                        let response = if let Some(why) = refusal {
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                                 INTENT_PAYLOAD [purpose=control_denied, sender=server, receiver={}, request=policy_simulate, reason={why}]\n---END---\n",
                                wire_name(Some(&sender))
                            )
                        } else {
                            let default = super::action_authorization::DefaultPolicy::from_env();
                            let mut out = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=policy_simulated, sender=server, receiver={sender}, pairs={}, candidates={}, stored=false]\n",
                                pairs.len(), candidates.len());
                            let max = |m: Option<f64>| match m { Some(x) if x.is_infinite() => "unbounded".to_string(), Some(x) => x.to_string(), None => "none".to_string() };
                            for (agent, action) in &pairs {
                                let current = load_policy_rules(&ctx, &authors, agent).await;
                                let base = load_request_context(&ctx, &authors, agent, None).await;
                                let mut with = current.clone();
                                with.extend(candidates.iter().cloned());
                                let before = super::policy_verify::analyse(agent, action, &current, &authors, default, &base, any_roles);
                                let after = super::policy_verify::analyse(agent, action, &with, &authors, default, &base, any_roles);
                                let verdict = |a: &super::policy_verify::Analysis| if a.complete || a.cases > 0 { a.verdict() } else { "unknown" };
                                let changed = verdict(&before) != verdict(&after) || before.allowed != after.allowed
                                    || before.max_allowed_amount != after.max_allowed_amount;
                                out.push_str(&format!(
                                    "SIMULATION [agent={agent}, action={action}, before={}, after={}, changed={changed}, \
                                     allowed_cases_before={}, allowed_cases_after={}, cases={}, max_amount_before={}, max_amount_after={}, complete={}{}{}]\n",
                                    verdict(&before), verdict(&after), before.allowed, after.allowed, after.cases,
                                    max(before.max_allowed_amount), max(after.max_allowed_amount), before.complete && after.complete,
                                    after.allowed_example.map(|c| format!(", allowed_example_after={}", c.describe())).unwrap_or_default(),
                                    after.denied_example.map(|c| format!(", denied_example_after={}", c.describe())).unwrap_or_default(),
                                ));
                            }
                            out.push_str("---END---\n");
                            out
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // Revue des agents (2026-12-05) : pour un parrain ou un auteur de
                    // politique, chaque agent enregistre, son parrain, l'expiration du
                    // parrainage et sa derniere decision. Un bloc AGENT par agent.
                    // Statut d'execution (2026-12-06, spec 7.11) : lecture signee par le
                    // serveur, avec le nonce du demandeur. Par `audit_hash` (le jeton),
                    // ou par `request_id` (les demandes de l'agent lui-meme).
                    if payload.intent.get("purpose").map(String::as_str) == Some("execution_status") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let nonce = payload.intent.get("nonce").cloned().unwrap_or_default();
                        let authors = super::action_authorization::PolicyAuthors::from_env();
                        let is_author = matches!(authors, super::action_authorization::PolicyAuthors::Only(_)) && authors.includes(&sender);
                        let denied = |why: &str| format!(
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                             INTENT_PAYLOAD [purpose=control_denied, sender=server, receiver={}, request=execution_status, reason={why}]\n---END---\n",
                            wire_name(Some(&sender)));
                        let response = if !identity_proven {
                            denied("signature_required")
                        } else if nonce.len() < 8 || !super::action_authorization::is_valid_action(&nonce) {
                            denied("invalid_nonce")
                        } else {
                            let store = ctx.adn_store.lock().await;
                            let hash = match (payload.intent.get("audit_hash"), payload.intent.get("request_id")) {
                                (Some(h), _) => Some(h.clone()),
                                (None, Some(r)) if super::action_authorization::is_valid_action(r) =>
                                    store.receipt_for_request(&sender, r).ok().flatten().map(|x| x.audit_hash)
                                        .or_else(|| store.token_for_request(&sender, r).ok().flatten()),
                                _ => None,
                            }.filter(|h| h.strip_prefix("sha256:").is_some_and(|x| x.len() == 64 && x.chars().all(|c| c.is_ascii_hexdigit())));
                            match hash {
                                None => denied("token_unknown"),
                                Some(h) => match store.issued_token(&h) {
                                    Ok(Some((agent, action, _, _))) => {
                                        let receipt = store.receipt(&h).ok().flatten();
                                        if !(agent == sender || is_author || receipt.as_ref().is_some_and(|r| r.executor == sender)
                                             || super::receipt::is_executor(&sender)) {
                                            denied("not_authorized")
                                        } else {
                                            let now = chrono::Utc::now().timestamp();
                                            let status = receipt.as_ref().map(|r| r.status.as_str()).unwrap_or("pending");
                                            let extra = receipt.as_ref().map(|r| format!(
                                                "\nexecutor={}\nrecorded_at={}\nreceipt_hash={}", r.executor, r.at, r.receipt_hash)).unwrap_or_default();
                                            let msg = format!("amthe-execution-status-v1\naudit_hash={h}\nagent={agent}\naction={action}\nstatus={status}{extra}\nnonce={nonce}\nchecked_at={now}");
                                            format!(
                                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                                 INTENT_PAYLOAD [purpose=execution_status, sender=server, receiver={sender}, audit_hash={h}, agent={agent}, action={action}, status={status}{}{}, nonce={nonce}, checked_at={now}, signature={}]\n---END---\n",
                                                receipt.as_ref().map(|r| format!(", executor={}, recorded_at={}, receipt_hash={}", r.executor, r.at, r.receipt_hash)).unwrap_or_default(),
                                                receipt.as_ref().and_then(|r| r.result_sha256.as_deref()).map(|x| format!(", result_sha256={x}")).unwrap_or_default(),
                                                ctx.server_key.sign_hex(msg.as_bytes())
                                            )
                                        }
                                    }
                                    _ => denied("token_unknown"),
                                },
                            }
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    if payload.intent.get("purpose").map(String::as_str) == Some("agent_review") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let authors = super::action_authorization::PolicyAuthors::from_env();
                        let response = if !identity_proven || !super::mandate::lifecycle::is_sponsor(&sender, &authors) {
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                                 INTENT_PAYLOAD [purpose=control_denied, sender=server, receiver={}, request=agent_review, reason={}]\n---END---\n",
                                wire_name(Some(&sender)), if identity_proven { "not_authorized" } else { "signature_required" }
                            )
                        } else {
                            let names: Vec<String> = ctx.agent_registry.read().await.agents.iter()
                                .filter(|a| a.public_key.is_some()).map(|a| a.name.clone()).take(1000).collect();
                            let now = chrono::Utc::now().timestamp();
                            let store = ctx.adn_store.lock().await;
                            let mut out = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=agents, sender=server, receiver={sender}, count={}]\n", names.len());
                            for n in names.iter().filter(|n| super::action_authorization::is_valid_action(n)) {
                                let life = store.agent_lifecycle(n).ok().flatten();
                                let last = store.last_decision_at(n).ok().flatten();
                                let status = match &life { None => "unsponsored", Some((_, _, e)) if *e < now => "expired", Some(_) => "active" };
                                out.push_str(&format!("AGENT [name={n}, status={status}{}{}]\n",
                                    life.map(|(s, at, e)| format!(", sponsor={}, sponsored_at={at}, expires_at={e}", wire_name(Some(&s)))).unwrap_or_default(),
                                    last.map(|t| format!(", last_decision_at={t}")).unwrap_or_default()));
                            }
                            out.push_str("---END---\n");
                            out
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // STEP 2-vide (2026-12-03, politique du vide) : une valeur
                    // VIDE n'a aucun sens dans un message signe ; et une regle
                    // (relation avec `modality`) ne vise jamais l'inconnu `?`.
                    // Avant, `RELATION [type=PERFORM, subject=, ...]` etait accepte.
                    // Refus du message entier, avant tout stockage.
                    let void_problem = payload.intent.iter()
                        .find(|(_, v)| v.trim().is_empty())
                        .map(|(k, _)| format!("INTENT_PAYLOAD.{k} vide"))
                        .or_else(|| payload.relations.iter().enumerate().find_map(|(i, r)| {
                            // Les elements d'un arbre (`tree=...`) sont des DONNEES : un
                            // texte vide y est une valeur connue (""), pas un vide. La
                            // politique du vide vise les regles, les faits et l'en-tete.
                            if r.contains_key("tree") {
                                return None;
                            }
                            r.iter().find(|(_, v)| v.trim().is_empty())
                                .map(|(k, _)| format!("RELATION[{i}].{k} vide"))
                                .or_else(|| (r.contains_key("modality")
                                    && ["subject", "object"].iter().any(|k| r.get(*k).is_some_and(|v| v.trim() == "?")))
                                    .then(|| format!("RELATION[{i}] : une regle ne vise jamais l'inconnu ?")))
                        }));
                    if let Some(detail) = void_problem {
                        warn!("[Handler] message refuse (politique du vide) : {}", detail);
                        let response = format!(
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=void_rejected, detail={}]\n---END---\n",
                            wire_text(&detail)
                        );
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // STEP 2-sans-relations (2026-12-02, revue d'attaque) : les
                    // messages de controle et les demandes d'action ne portent
                    // AUCUNE relation. Leurs chemins enregistrent le message sans
                    // ses relations ; un tel message accepte rendait l'audit
                    // incoherent, et le serveur refusait ensuite de redemarrer
                    // ("relations derivees differentes du message signe"). Un agent
                    // enregistre pouvait ainsi bloquer le serveur. Refus avant tout
                    // stockage.
                    if let Some(p) = payload.intent.get("purpose").map(String::as_str).filter(|p| {
                        matches!(*p, "action_request" | "key_revoke" | "key_enroll" | "emergency_stop" | "approval_decision"
                                    | "mandate_grant" | "mandate_revoke" | "agent_sponsor" | "execution_receipt" | "evidence" | "supplier_enroll" | "approval_test")
                    }) {
                        if !payload.relations.is_empty() {
                            let who = payload.intent.get("sender").map(String::as_str).unwrap_or("");
                            let who = if super::action_authorization::is_valid_action(who) { who } else { "invalid" };
                            warn!("[Handler] {} from '{}' refused: relations_not_allowed", p, who);
                            let response = if p == "action_request" {
                                let action = payload.intent.get("action").map(String::as_str)
                                    .filter(|a| super::action_authorization::is_valid_action(a)).unwrap_or("invalid");
                                format!(
                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                                     INTENT_PAYLOAD [purpose=action_authorization, sender=server, receiver={who}, action={action}, \
                                     decision=denied, reason=relations_not_allowed, rule=none]\n---END---\n"
                                )
                            } else {
                                format!(
                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                                     INTENT_PAYLOAD [purpose=control_denied, sender=server, receiver={who}, request={p}, reason=relations_not_allowed]\n---END---\n"
                                )
                            };
                            send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                            continue;
                        }
                    }

                    // STEP 2-controle (2026-11-25) : REVOCATION DES CLES et ARRET
                    // D'URGENCE. Messages signes, avec policy_seq (deja verifie en
                    // STEP 2-seq : un message rejoue ou plus ancien est refuse avant
                    // d'arriver ici). Voir emergency.rs.
                    //   key_revoke     : l'agent lui-meme (sa cle actuelle) ou un
                    //                    auteur de politique (n'importe quel agent) ;
                    //   key_enroll     : un auteur de politique seulement ;
                    //   emergency_stop : un auteur de politique seulement.
                    let control = payload.intent.get("purpose").map(String::as_str)
                        .filter(|p| matches!(*p, "key_revoke" | "key_enroll" | "emergency_stop" | "approval_decision"
                                                 | "mandate_grant" | "mandate_revoke" | "agent_sponsor" | "execution_receipt" | "evidence" | "supplier_enroll" | "approval_test"))
                        .map(str::to_string);
                    if let Some(purpose) = control {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let identity_proven = registered_pubkey_for_sender.is_some()
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let authors = super::action_authorization::PolicyAuthors::from_env();
                        let is_author = matches!(authors, super::action_authorization::PolicyAuthors::Only(_)) && authors.includes(&sender);
                        let get = |k: &str| payload.intent.get(k).filter(|v| !v.is_empty()).cloned();
                        let valid_name = |v: &str| super::action_authorization::is_valid_action(v);
                        let valid_key = |v: &str| v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit());
                        let reason_text = get("reason");
                        let now = chrono::Utc::now().timestamp();
                        // Ok(champs de la reponse) ou Err(raison du refus).
                        let outcome: Result<String, &'static str> = if !identity_proven {
                            Err("signature_required")
                        } else if get("policy_seq").is_none() {
                            Err("policy_seq_required")
                        } else if purpose == "key_revoke" {
                            let agent = get("agent").unwrap_or_else(|| sender.clone());
                            let agent_key = {
                                let reg = ctx.agent_registry.read().await;
                                reg.agents.iter().find(|a| a.name == agent).and_then(|a| a.public_key.clone())
                            };
                            let key = get("public_key").or(agent_key.clone());
                            match key {
                                _ if !valid_name(&agent) => Err("invalid_agent"),
                                None => Err("unknown_agent"),
                                Some(k) if !valid_key(&k) => Err("invalid_public_key"),
                                Some(k) if !(is_author || (agent == sender && agent_key.as_deref() == Some(k.as_str()))) => {
                                    let _ = k;
                                    Err("not_authorized")
                                }
                                Some(k) => match ctx.adn_store.lock().await.revoke_key(&k, &agent, &sender, reason_text.as_deref(), now) {
                                    Ok(fresh) => Ok(format!("agent={agent}, public_key={}, already_revoked={}", k.to_ascii_lowercase(), !fresh)),
                                    Err(e) => { error!("[Handler] revoke_key failed: {}", e); Err("store_error") }
                                },
                            }
                        } else if purpose == "approval_decision" {
                            let approvals = super::approval::ApprovalPolicy::from_env();
                            match (get("approval_id"), get("decision")) {
                                _ if approvals.author_conflict(&sender) => Err("approver_is_author"),
                                _ if !approvals.is_approver(&sender) => Err("not_authorized"),
                                (Some(id), Some(dec)) if matches!(dec.as_str(), "approve" | "reject") => {
                                    let store = ctx.adn_store.lock().await;
                                    match store.get_approval(&id) {
                                        // Tirage au hasard (2026-12-09) : seuls les approbateurs tires decident.
                                        Ok(Some(row)) if !row.assigned_to.is_empty() && !row.assigned_to.contains(&sender) => Err("not_assigned"),
                                        Ok(Some(row)) if row.agent == sender => Err("self_approval"),
                                        Ok(Some(row)) if now > row.requested_at + approvals.ttl_secs => Err("approval_expired"),
                                        // Dictee a l'aveugle : un oui exige la valeur dictee par le fournisseur.
                                        // Une valeur fausse rejette la demande : c'est un signe de fraude.
                                        Ok(Some(row)) if dec == "approve" && super::approval::readback_args(row.note.as_deref()).iter().any(|arg| {
                                            get(&format!("readback_{arg}")).is_none_or(|v| !super::approval::readback_ok(row.args_b64.as_deref(), arg, &v))
                                        }) => {
                                            let hidden = super::approval::readback_args(row.note.as_deref());
                                            if hidden.iter().any(|arg| get(&format!("readback_{arg}")).is_none()) {
                                                Err("readback_required")
                                            } else {
                                                if let Err(e) = store.decide_approval(&id, false, &sender, Some("readback_mismatch"), now) {
                                                    error!("[Handler] decide_approval failed: {}", e);
                                                }
                                                Err("readback_mismatch")
                                            }
                                        }
                                        Ok(Some(row)) => match store.decide_approval(&id, dec == "approve", &sender, reason_text.as_deref(), now) {
                                            Ok(crate::adn_store::ApprovalVote::Decided) => Ok(format!(
                                                "approval_id={id}, agent={}, action={}, decision={dec}{}",
                                                row.agent, row.action, row.amount.as_deref().map(|a| format!(", amount={a}")).unwrap_or_default()
                                            )),
                                            // Plusieurs approbateurs (2026-12-10) : ce oui compte, il en manque.
                                            Ok(crate::adn_store::ApprovalVote::Partial(n, of)) => Ok(format!(
                                                "approval_id={id}, agent={}, action={}, decision=pending, approvals={n}, approvers_needed={of}{}",
                                                row.agent, row.action, row.amount.as_deref().map(|a| format!(", amount={a}")).unwrap_or_default()
                                            )),
                                            Ok(crate::adn_store::ApprovalVote::AlreadyVoted) => Err("already_approved_by_you"),
                                            Ok(crate::adn_store::ApprovalVote::NotPending) => Err("approval_not_pending"),
                                            Err(e) => { error!("[Handler] decide_approval failed: {}", e); Err("store_error") }
                                        },
                                        Ok(None) => Err("approval_unknown"),
                                        Err(e) => { error!("[Handler] get_approval failed: {}", e); Err("store_error") }
                                    }
                                }
                                (Some(_), Some(_)) => Err("invalid_decision"),
                                _ => Err("missing_approval_id_or_decision"),
                            }
                        } else if purpose == "mandate_grant" {
                            // Mandat (2026-12-05, mandate.rs) : intention humaine ou delegation.
                            use super::mandate::{check_grant, parse_actions, Mandate};
                            let hex64 = |v: &str| super::server_key::is_sha256_hex(v);
                            let parsed: Result<Mandate, &'static str> = (|| {
                                let id = get("mandate_id").filter(|v| v.len() >= 8 && valid_name(v)).ok_or("invalid_mandate_id")?;
                                let holder = get("holder").filter(|v| valid_name(v)).ok_or("invalid_holder")?;
                                let actions = get("actions").and_then(|v| parse_actions(&v)).ok_or("invalid_actions")?;
                                let expires_at = get("expires_at").and_then(|v| super::action_authorization::parse_time(&v))
                                    .and_then(|t| i64::try_from(t).ok()).ok_or("invalid_expires_at")?;
                                let max_amount = match get("max_amount") {
                                    Some(v) => Some(super::action_authorization::parse_amount(&v).ok_or("invalid_max_amount")?),
                                    None => None,
                                };
                                let uses_left = match get("uses") {
                                    Some(v) => Some(v.trim().parse::<i64>().ok().filter(|u| *u > 0).ok_or("invalid_uses")?),
                                    None => None,
                                };
                                let parent = match get("parent") { Some(p) if valid_name(&p) => Some(p), Some(_) => return Err("invalid_parent"), None => None };
                                let args_sha256 = match get("args_sha256") { Some(h) if hex64(&h) => Some(h), Some(_) => return Err("invalid_args_sha256"), None => None };
                                let text_sha256 = match get("text_sha256") { Some(h) if hex64(&h) => Some(h), Some(_) => return Err("invalid_text_sha256"), None => None };
                                Ok(Mandate { id, issuer: sender.clone(), holder, actions, max_amount, expires_at, uses_left, parent,
                                             args_sha256, text_sha256, revoked: false })
                            })();
                            match parsed {
                                Err(e) => Err(e),
                                Ok(m) => {
                                    let store = ctx.adn_store.lock().await;
                                    let parent = match m.parent.as_deref() {
                                        Some(p) => match store.get_mandate(p) { Ok(Some(pm)) => Ok(Some(pm)), Ok(None) => Err("parent_unknown"), Err(_) => Err("store_error") },
                                        None => Ok(None),
                                    };
                                    let depth_ok = m.parent.as_deref().is_none_or(|p| store.mandate_chain(p, super::mandate::MAX_DEPTH)
                                        .map(|c| c.len() < super::mandate::MAX_DEPTH).unwrap_or(false));
                                    match parent.and_then(|p| check_grant(&m, p.as_ref(), now)) {
                                        Err(e) => Err(e),
                                        Ok(()) if !depth_ok => Err("mandate_too_deep"),
                                        Ok(()) => match store.create_mandate(&m, now) {
                                            Ok(true) => Ok(format!("mandate_id={}, holder={}, expires_at={}, human_intent={}",
                                                                   m.id, m.holder, m.expires_at, super::mandate::is_principal(&sender))),
                                            Ok(false) => Err("mandate_exists"),
                                            Err(e) => { error!("[Handler] create_mandate failed: {}", e); Err("store_error") }
                                        },
                                    }
                                }
                            }
                        } else if purpose == "mandate_revoke" {
                            match get("mandate_id") {
                                Some(id) if valid_name(&id) => {
                                    let store = ctx.adn_store.lock().await;
                                    match store.mandate_chain(&id, super::mandate::MAX_DEPTH) {
                                        Ok(chain) if chain.is_empty() => Err("mandate_unknown"),
                                        // L'auteur du mandat, d'un de ses parents, ou un auteur de politique.
                                        Ok(chain) if !(is_author || chain.iter().any(|m| m.issuer == sender)) => Err("not_authorized"),
                                        Ok(_) => match store.revoke_mandate(&id, now) {
                                            Ok(true) => Ok(format!("mandate_id={id}")),
                                            Ok(false) => Err("mandate_already_revoked"),
                                            Err(_) => Err("store_error"),
                                        },
                                        Err(_) => Err("store_error"),
                                    }
                                }
                                _ => Err("invalid_mandate_id"),
                            }
                        } else if purpose == "agent_sponsor" {
                            // Parrain (2026-12-05) : un humain repond d'un agent, pour une duree bornee.
                            let max = super::mandate::lifecycle::max_days();
                            let days = get("days").map(|d| d.trim().parse::<i64>().ok().filter(|d| (1..=max).contains(d)));
                            match (get("agent"), days) {
                                _ if !super::mandate::lifecycle::is_sponsor(&sender, &authors) => Err("not_authorized"),
                                (Some(a), _) if !valid_name(&a) => Err("invalid_agent"),
                                (Some(a), _) if a == sender => Err("self_sponsor"),
                                (_, Some(None)) => Err("invalid_days"),
                                (Some(a), d) => {
                                    let expires = now + d.flatten().unwrap_or(max) * 86400;
                                    match ctx.adn_store.lock().await.sponsor_agent(&a, &sender, now, expires) {
                                        Ok(()) => Ok(format!("agent={a}, sponsor={sender}, expires_at={expires}")),
                                        Err(_) => Err("store_error"),
                                    }
                                }
                                (None, _) => Err("missing_agent"),
                            }
                        } else if purpose == "execution_receipt" {
                            // Recu d'execution (2026-12-06, spec 7.11) : le systeme qui a
                            // execute dit ce qui s'est passe, signe de SA cle. Un seul recu
                            // par jeton ; `unknown` peut etre complete une fois.
                            let status = get("status").unwrap_or_default();
                            let result = get("result_sha256");
                            let detail = get("detail");
                            match get("audit_hash") {
                                None => Err("missing_audit_hash"),
                                Some(_) if !matches!(status.as_str(), "ok" | "failed" | "unknown") => Err("invalid_status"),
                                Some(_) if result.as_deref().is_some_and(|r| !super::server_key::is_sha256_hex(r)) => Err("invalid_result_sha256"),
                                Some(_) if detail.as_deref().is_some_and(|d| d.len() > 64 || !valid_name(d)) => Err("invalid_detail"),
                                Some(h) => {
                                    let store = ctx.adn_store.lock().await;
                                    match (store.issued_token(&h), store.issued_token_extra(&h)) {
                                        (Ok(Some((agent, action, _, _))), Ok(extra)) => {
                                            let request_id = extra.and_then(|e| e.1);
                                            if let Err(why) = super::receipt::may_report(&sender, &agent) {
                                                Err(why)
                                            } else {
                                                let r = super::receipt::Receipt {
                                                    audit_hash: &h, agent: &agent, action: &action, request_id: request_id.as_deref(),
                                                    executor: &sender, status: &status, result_sha256: result.as_deref(),
                                                    detail: detail.as_deref(), recorded_at: now,
                                                };
                                                let msg = r.message();
                                                let rh = super::receipt::hash(&msg);
                                                match store.record_receipt(&h, &agent, &action, request_id.as_deref(), &sender, &status,
                                                                           result.as_deref(), detail.as_deref(), now, &rh) {
                                                    Ok(crate::adn_store::ReceiptWrite::Exists) => Err("receipt_exists"),
                                                    Ok(_) => Ok(format!(
                                                        "audit_hash={h}, agent={agent}, action={action}{}, executor={sender}, status={status}{}{}, recorded_at={now}, receipt_hash={rh}, server_signature={}",
                                                        request_id.as_deref().map(|r| format!(", request_id={r}")).unwrap_or_default(),
                                                        result.as_deref().map(|r| format!(", result_sha256={r}")).unwrap_or_default(),
                                                        detail.as_deref().map(|d| format!(", detail={d}")).unwrap_or_default(),
                                                        ctx.server_key.sign_hex(msg.as_bytes()),
                                                    )),
                                                    Err(e) => { error!("[Handler] record_receipt failed: {}", e); Err("store_error") }
                                                }
                                            }
                                        }
                                        (Ok(None), _) => Err("token_unknown"),
                                        _ => Err("store_error"),
                                    }
                                }
                            }
                        } else if purpose == "evidence" {
                            // Preuve (2026-12-10, evidence.rs) : deposee par une source nommee
                            // pour ce type ; annulee (`status=void`) par une source, un auteur
                            // de politique ou un approbateur. Jamais par l'agent qui paie.
                            let ev = super::evidence::EvidencePolicy::from_env();
                            let status = get("status").unwrap_or_else(|| "valid".to_string());
                            let fields = get("fields_b64").map(|b| {
                                use base64::Engine;
                                base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b).ok()
                                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                                    .filter(|v| v.is_object())
                            });
                            match (get("kind"), get("evidence_id")) {
                                (Some(k), _) if !valid_name(&k) => Err("invalid_kind"),
                                (_, Some(i)) if !valid_name(&i) => Err("invalid_evidence_id"),
                                (Some(_), Some(_)) if !matches!(status.as_str(), "valid" | "void") => Err("invalid_status"),
                                (Some(k), Some(_)) if !(ev.is_source(&k, &sender)
                                    || (ev.supplier_kinds().contains(&k)
                                        && ctx.adn_store.lock().await.is_supplier_signer_agent(&sender).unwrap_or(false))
                                    || (status == "void" && (is_author || super::approval::ApprovalPolicy::from_env().is_approver(&sender)))) => Err("not_authorized"),
                                (Some(_), Some(_)) if status == "valid" && !matches!(fields, Some(Some(_))) => Err("invalid_fields"),
                                (Some(_), Some(_)) if get("fields_b64").is_some_and(|f| f.len() > 16_384) => Err("fields_too_large"),
                                (Some(k), Some(i)) => {
                                    let json = fields.flatten().unwrap_or_else(|| serde_json::json!({})).to_string();
                                    let digest = {
                                        use sha2::{Digest, Sha256};
                                        hex::encode(Sha256::digest(json.as_bytes()))
                                    };
                                    let store = ctx.adn_store.lock().await;
                                    // Le fournisseur a repondu : sa demande de confirmation est close.
                                    if store.is_supplier_signer_agent(&sender).unwrap_or(false) {
                                        let _ = store.close_confirmation_requests(&k, &i);
                                    }
                                    match store.add_evidence(&k, &i, &sender, &status, &json, reason_text.as_deref(), now) {
                                        Ok(()) => Ok(format!("kind={k}, evidence_id={i}, source={sender}, status={status}, fields_sha256={digest}")),
                                        Err(e) => { error!("[Handler] add_evidence failed: {}", e); Err("store_error") }
                                    }
                                }
                                _ => Err("missing_kind_or_evidence_id"),
                            }
                        } else if purpose == "approval_test" {
                            // Demande piege (2026-12-09) : un auditeur pose une fausse demande,
                            // indiscernable d'une vraie pour l'approbateur. Elle n'est jamais
                            // utilisable ; le rapport d'audit dit si l'approbateur a bien repondu.
                            let approvals = super::approval::ApprovalPolicy::from_env();
                            let note_ok = |n: &str| n.split(", ").all(|part| part.split_once('=').is_some_and(|(k, v)| {
                                matches!(k, "new_values" | "readback" | "replaces" | "previous" | "above_approved" | "cooldown")
                                    && !v.is_empty() && v.len() <= 200
                                    && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '.' | '-'))
                            }));
                            let args = get("args_b64").map(|b| {
                                use base64::Engine;
                                base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b).ok()
                                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                                    .filter(|v| v.is_object())
                            });
                            let amount = get("amount").map(|v| super::action_authorization::parse_amount(&v));
                            let expected = get("expected").unwrap_or_else(|| "reject".to_string());
                            let needed = get("approvers_needed").map(|v| v.trim().parse::<i64>().ok().filter(|n| (1..=5).contains(n)));
                            match (get("agent"), get("action")) {
                                _ if !approvals.is_auditor(&sender) => Err("not_authorized"),
                                (Some(a), _) if !valid_name(&a) => Err("invalid_agent"),
                                (_, Some(a)) if !valid_name(&a) => Err("invalid_action"),
                                _ if !matches!(expected.as_str(), "reject" | "approve") => Err("invalid_expected"),
                                _ if matches!(amount, Some(None)) => Err("invalid_amount"),
                                _ if matches!(args, Some(None)) || get("args_b64").is_some_and(|b| b.len() > 16_384) => Err("invalid_args"),
                                _ if matches!(needed, Some(None)) => Err("invalid_approvers_needed"),
                                _ if get("note").is_some_and(|n| !note_ok(&n)) => Err("invalid_note"),
                                _ if get("approver").is_some_and(|a| !approvals.is_approver(&a)) => Err("invalid_approver"),
                                (Some(agent), Some(action)) => {
                                    let args = args.flatten();
                                    let args_sha256 = args.as_ref().and_then(|v| super::guard::args_sha256(v).ok());
                                    let args_b64 = args.as_ref().and_then(|_| get("args_b64"));
                                    let mut b = [0u8; 16];
                                    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
                                    let id = hex::encode(b);
                                    let amt = amount.flatten().map(|x| x.to_string());
                                    let needed = needed.flatten().unwrap_or(1);
                                    let store = ctx.adn_store.lock().await;
                                    let assigned = match get("approver") {
                                        Some(a) => vec![a],
                                        None if approvals.random_assign => pick_approvers(&store, &approvals, &agent, needed),
                                        None => Vec::new(),
                                    };
                                    let created = store.create_approval(&id, &agent, &action, amt.as_deref(), now, args_sha256.as_deref(),
                                                                        args_b64.as_deref(), needed, get("note").as_deref())
                                        .and_then(|_| store.mark_approval_test(&id, &sender, &expected))
                                        .and_then(|_| if assigned.is_empty() { Ok(()) } else { store.assign_approval(&id, &assigned) });
                                    match created {
                                        Ok(()) => Ok(format!("approval_id={id}, expected={expected}, assigned={}",
                                                             if assigned.is_empty() { "any".to_string() } else { assigned.join("+") })),
                                        Err(e) => { error!("[Handler] approval_test failed: {}", e); Err("store_error") }
                                    }
                                }
                                _ => Err("missing_agent_or_action"),
                            }
                        } else if purpose == "supplier_enroll" {
                            // Fournisseur inscrit (2026-12-10, evidence.rs) : un auteur de
                            // politique, apres verification humaine, lie un fournisseur a
                            // l'agent et a la cle qui signent ses factures.
                            let supplier = get("supplier").and_then(|v| super::approval::normalize_value(&serde_json::Value::String(v)));
                            let state = get("state").unwrap_or_else(|| "on".to_string());
                            // Dossier de l'inscription (2026-12-10) : ce que les deux auteurs ont
                            // verifie, ecrit dans le journal. Les deux doivent donner le meme.
                            let dossier_ok = |v: &str| v.len() <= 100 && !v.trim().is_empty()
                                && v.chars().all(|c| c.is_ascii_alphanumeric() || " _.:/#-".contains(c));
                            let dossier_fields = ["registry_id", "bank_check", "callback"];
                            let dossier = dossier_fields.iter()
                                .map(|f| format!("{f}={}", get(f).unwrap_or_default().trim()))
                                .collect::<Vec<_>>().join(";");
                            let dossier_missing = dossier_fields.iter().find(|f| get(f).is_none_or(|v| !dossier_ok(&v)));
                            let enrollers = super::approval::parse_enrollers();
                            let may_enroll = is_author && enrollers.as_ref().is_none_or(|e| super::approval::matches_any(e, &sender));
                            let approvals_here = super::approval::ApprovalPolicy::from_env();
                            match (supplier, get("agent"), get("public_key")) {
                                _ if !may_enroll => Err("not_authorized"),
                                // Celui qui inscrit un fournisseur n'approuve pas ses paiements.
                                _ if super::approval::matches_any(&approvals_here.approvers, &sender)
                                    || super::approval::matches_any(&approvals_here.auditors, &sender) => Err("enroller_is_approver"),
                                _ if !matches!(state.as_str(), "on" | "off") => Err("invalid_state"),
                                _ if state == "on" && dossier_missing.is_some() => Err(match dossier_missing {
                                    Some(&"registry_id") => "dossier_registry_id_required",
                                    Some(&"bank_check") => "dossier_bank_check_required",
                                    _ => "dossier_callback_required",
                                }),
                                (Some(s), _, _) if !valid_name(&s) => Err("invalid_supplier"),
                                (_, Some(a), _) if !valid_name(&a) => Err("invalid_agent"),
                                (_, _, Some(k)) if !valid_key(&k) => Err("invalid_public_key"),
                                (Some(s), Some(a), Some(k)) => {
                                    let store = ctx.adn_store.lock().await;
                                    let kl = k.to_ascii_lowercase();
                                    let current = store.supplier_signer(&s).ok().flatten();
                                    if state == "on" && store.is_key_revoked(&k).unwrap_or(true) {
                                        Err("key_revoked")
                                    } else if state == "off" {
                                        // Retirer protege : un seul auteur suffit.
                                        let _ = store.clear_supplier_proposals(&s);
                                        match store.set_supplier_signer(&s, &a, &k, &sender, now, false, None) {
                                            Ok(()) => Ok(format!("supplier={s}, agent={a}, public_key={kl}, state=off")),
                                            Err(e) => { error!("[Handler] set_supplier_signer failed: {}", e); Err("store_error") }
                                        }
                                    } else if current.as_ref().is_some_and(|(ca, ck)| *ca == a && *ck == kl) {
                                        Ok(format!("supplier={s}, agent={a}, public_key={kl}, state=on, already_enrolled=true"))
                                    } else {
                                        // Aucune preuve ne se valide elle-meme (2026-12-10) : un
                                        // auteur propose, un AUTRE auteur confirme, dans les 7 jours.
                                        let differs = store.supplier_dossier_conflict(&s, &a, &k, &sender, &dossier, now - 7 * 86400).unwrap_or(true);
                                        if differs { Err("dossier_differs") } else {
                                        match store.propose_supplier_signer(&s, &a, &k, &sender, now, now - 7 * 86400, &dossier) {
                                            Ok((_, by)) if by.len() >= 2 => match store.set_supplier_signer(&s, &a, &k, &by.join("+"), now, true, Some(&dossier)) {
                                                Ok(()) => {
                                                    let _ = store.clear_supplier_proposals(&s);
                                                    Ok(format!("supplier={s}, agent={a}, public_key={kl}, state=on, enrolled_by={}", by.join("+")))
                                                }
                                                Err(e) => { error!("[Handler] set_supplier_signer failed: {}", e); Err("store_error") }
                                            },
                                            Ok((false, _)) => Err("already_proposed_by_you"),
                                            Ok((true, _)) => Ok(format!(
                                                "supplier={s}, agent={a}, public_key={kl}, state=pending, confirmations_needed=1"
                                            )),
                                            Err(e) => { error!("[Handler] propose_supplier_signer failed: {}", e); Err("store_error") }
                                        }
                                        }
                                    }
                                }
                                _ => Err("missing_supplier_agent_or_public_key"),
                            }
                        } else if purpose == "key_enroll" {
                            match (get("agent"), get("public_key")) {
                                _ if !is_author => Err("not_authorized"),
                                (Some(a), _) if !valid_name(&a) => Err("invalid_agent"),
                                (Some(_), Some(k)) if !valid_key(&k) => Err("invalid_public_key"),
                                (Some(a), Some(k)) => {
                                    let store = ctx.adn_store.lock().await;
                                    if store.is_key_revoked(&k).unwrap_or(true) {
                                        Err("key_revoked")
                                    } else if let Err(e) = store.enroll_key(&a, &k, &sender, now) {
                                        error!("[Handler] enroll_key failed: {}", e);
                                        Err("store_error")
                                    } else {
                                        Ok(format!("agent={a}, public_key={}", k.to_ascii_lowercase()))
                                    }
                                }
                                _ => Err("missing_agent_or_public_key"),
                            }
                        } else {
                            let scope = get("scope").unwrap_or_else(|| "all".to_string());
                            let state = get("state").unwrap_or_else(|| "on".to_string());
                            if !is_author {
                                Err(if matches!(authors, super::action_authorization::PolicyAuthors::Only(_)) { "not_authorized" } else { "policy_authors_required" })
                            } else if !super::emergency::valid_scope(&scope) {
                                Err("invalid_scope")
                            } else if !matches!(state.as_str(), "on" | "off") {
                                Err("invalid_state")
                            } else {
                                match ctx.adn_store.lock().await.set_emergency_stop(&scope, state == "on", &sender, reason_text.as_deref(), now) {
                                    Ok(()) => {
                                        if let (Some(a), "off") = (scope.strip_prefix("agent:"), state.as_str()) {
                                            super::emergency::reset_window(a);
                                        }
                                        Ok(format!("scope={scope}, state={state}"))
                                    }
                                    Err(e) => { error!("[Handler] set_emergency_stop failed: {}", e); Err("store_error") }
                                }
                            }
                        };
                        let shown_sender = if valid_name(&sender) { sender.clone() } else { "invalid".to_string() };
                        let response = match outcome {
                            Ok(fields) => {
                                let (entry, _) = { ctx.chain.lock().await.append_with_replay_flag(&payload) };
                                {
                                    let store = ctx.adn_store.lock().await;
                                    if let Err(e) = store.save_audit_entry(&entry) {
                                        error!("[Handler] {}: save_audit_entry failed: {}", purpose, e);
                                    }
                                    if let Err(e) = store.put(
                                        &entry.hash, &raw_payload,
                                        payload.meta.get("encoder").map(String::as_str),
                                        payload.meta.get("produced_by").map(String::as_str),
                                        0.5, Some(&entry.parent_hash), None, None,
                                    ) {
                                        error!("[Handler] {}: put failed: {}", purpose, e);
                                    }
                                }
                                warn!("[Handler] {} by '{}': {}", purpose, sender, fields);
                                let done = match purpose.as_str() {
                                    "key_revoke" => "key_revoked",
                                    "key_enroll" => "key_enrolled",
                                    "supplier_enroll" => "supplier_enrolled",
                                    "approval_test" => "approval_test_created",
                                    "approval_decision" => "approval_recorded",
                                    "mandate_grant" => "mandate_recorded",
                                    "mandate_revoke" => "mandate_revoked",
                                    "agent_sponsor" => "agent_sponsored",
                                    "execution_receipt" => "execution_recorded",
                                    "evidence" => "evidence_recorded",
                                    _ => "emergency_stop_set",
                                };
                                format!(
                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                     INTENT_PAYLOAD [purpose={done}, sender=server, receiver={shown_sender}, {fields}{}]\n\
                                     AUDIT [hash={}, parent_hash={}, seq={}]\n---END---\n",
                                    reason_text.as_deref().map(|r| format!(", reason={}", wire_text(r))).unwrap_or_default(),
                                    entry.hash, entry.parent_hash, entry.seq,
                                )
                            }
                            Err(why) => {
                                warn!("[Handler] {} by '{}' refused: {}", purpose, sender, why);
                                format!(
                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                                     INTENT_PAYLOAD [purpose=control_denied, sender=server, receiver={shown_sender}, request={purpose}, reason={why}]\n---END---\n"
                                )
                            }
                        };
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    if payload.intent.get("purpose").map(String::as_str) == Some("action_request") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let otel_start = super::otel::now_ns();
                        let action = payload.intent.get("action").cloned();
                        // Renvoi d'une demande deja recue (2026-12-05) : refus, SANS
                        // jeton. Avant, un message signe capture puis rejoue recevait
                        // un NOUVEAU jeton (meme request_id, nouvelle expiration) : une
                        // fois l'ancien jeton expire et oublie du systeme vise, l'action
                        // s'executait une seconde fois, meme avec un jeton lie a la cle
                        // (la preuve capturee valait encore). Verifie avant le compteur
                        // d'anomalies : un rejeu ne peut pas non plus faire arreter
                        // l'agent qu'il imite, ni compter un montant.
                        if ctx.chain.lock().await.is_replay(&payload) {
                            let shown_sender = if super::action_authorization::is_valid_action(&sender) { sender.clone() } else { "invalid".to_string() };
                            let shown_action = action.clone().filter(|a| super::action_authorization::is_valid_action(a)).unwrap_or_else(|| "invalid".to_string());
                            warn!("[Handler] action_request replay from '{}' for {:?}: refused, no token", sender, action);
                            let response = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=action_authorization, sender=server, receiver={shown_sender}, action={shown_action}, decision=denied, reason=replay, replay=true, stored=false]\n---END---\n"
                            );
                            send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                            continue;
                        }
                        // Arguments exacts (2026-12-05, spec 7.8) : `args_sha256` = sha256
                        // hex du JSON canonique des arguments ; `args_b64`, facultatif, ces
                        // memes octets en base64url, pour que l'approbateur voie ce qu'il
                        // approuve. Les deux doivent concorder ; sinon refus, sans jeton.
                        let args_sha256 = payload.intent.get("args_sha256").cloned();
                        let args_b64 = payload.intent.get("args_b64").cloned();
                        let args_problem: Option<&'static str> = match (args_sha256.as_deref(), args_b64.as_deref()) {
                            (None, None) => None,
                            (None, Some(_)) => Some("args_hash_missing"),
                            (Some(h), _) if !super::server_key::is_sha256_hex(h) => Some("invalid_args_sha256"),
                            (Some(_), None) => None,
                            (Some(h), Some(b)) => {
                                use base64::Engine;
                                use sha2::{Digest, Sha256};
                                match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b) {
                                    Ok(bytes) if bytes.len() > 16 * 1024 => Some("args_too_large"),
                                    Ok(bytes) if hex::encode(Sha256::digest(&bytes)) == h => None,
                                    Ok(_) => Some("args_mismatch"),
                                    Err(_) => Some("invalid_args_b64"),
                                }
                            }
                        };
                        if let Some(why) = args_problem {
                            let shown_sender = if super::action_authorization::is_valid_action(&sender) { sender.clone() } else { "invalid".to_string() };
                            let shown_action = action.clone().filter(|a| super::action_authorization::is_valid_action(a)).unwrap_or_else(|| "invalid".to_string());
                            warn!("[Handler] action_request from '{}' refused: {}", sender, why);
                            let response = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=action_authorization, sender=server, receiver={shown_sender}, action={shown_action}, decision=denied, reason={why}, stored=false]\n---END---\n"
                            );
                            send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                            continue;
                        }
                        // Idempotence (2026-12-06, spec 7.11) : une demande dont un recu
                        // dit deja `ok` (ou `unknown` : resultat incertain) ne recoit pas
                        // de nouveau jeton. Un recu `failed` permet de reessayer.
                        let done_before = match payload.intent.get("request_id").filter(|r| super::action_authorization::is_valid_action(r)) {
                            Some(rid) => ctx.adn_store.lock().await.receipt_for_request(&sender, rid).ok().flatten(),
                            None => None,
                        };
                        if let Some(r) = done_before.filter(|_| registered_pubkey_for_sender.is_some() && sig_check == SignatureCheck::Valid
                                                                 && embedded_pubkey == registered_pubkey_for_sender) {
                            let shown_action = action.clone().filter(|a| super::action_authorization::is_valid_action(a)).unwrap_or_else(|| "invalid".to_string());
                            let why = if r.status == "ok" { "already_executed" } else { "execution_unknown" };
                            let response = format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                                 INTENT_PAYLOAD [purpose=action_authorization, sender=server, receiver={sender}, action={shown_action}, decision=denied, reason={why}, \
                                 executed_audit_hash={}, executor={}, receipt_hash={}, stored=false]\n---END---\n",
                                r.audit_hash, r.executor, r.receipt_hash
                            );
                            send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                            continue;
                        }
                        let sender_registered = registered_pubkey_for_sender.is_some();
                        let identity_proven = sender_registered
                            && sig_check == SignatureCheck::Valid
                            && embedded_pubkey == registered_pubkey_for_sender;
                        let authors = super::action_authorization::PolicyAuthors::from_env();
                        let rules = load_policy_rules(&ctx, &authors, &sender).await;
                        // Montant de la demande (2026-11-21), pour les regles
                        // `amount_above` / `amount_at_most`. Illisible -> refus.
                        let amount_raw = payload.intent.get("amount").cloned();
                        let amount = amount_raw.as_deref().map(super::action_authorization::parse_amount);
                        let mut req_ctx = load_request_context(&ctx, &authors, &sender, amount.flatten()).await;
                        // Ressource (2026-12-06) : `resource=<type>:<id>`. Illisible -> refus
                        // (plus bas, comme un montant illisible).
                        let resource_raw = payload.intent.get("resource").cloned();
                        let resource_ok = resource_raw.as_deref().is_none_or(super::policy_expr::is_entity_id);
                        let uses_entities = resource_raw.is_some()
                            || rules.iter().any(|r| r.conditions.when.is_some() || r.conditions.resource_type.is_some());
                        if resource_ok && uses_entities {
                            load_entities(&ctx, &authors, &sender, resource_raw.as_deref(), &mut req_ctx).await;
                        }
                        // Version de la politique (2026-12-05) : signee dans le jeton,
                        // reverifiee par `token_status` (policy_changed).
                        // Sur demande (`bind_policy=true`) : un verificateur qui ne connait
                        // pas ce champ refuserait la signature d'un jeton qui le porte.
                        let policy_hash = action.as_deref().filter(|a| super::action_authorization::is_valid_action(a))
                            .filter(|_| payload.intent.get("bind_policy").is_some_and(|v| v == "true" || v == "1"))
                            .map(|a| super::action_authorization::policy_fingerprint(&sender, a, &rules, &authors, &req_ctx));
                        // Mandat cite (2026-12-05, mandate.rs) : intention humaine ou
                        // delegation. Toute la chaine est reverifiee, et chaque agent qui a
                        // delegue doit avoir lui-meme le droit (on ne delegue que ce qu'on a).
                        let mandate_id = payload.intent.get("mandate").cloned();
                        let mandate_eval: Option<Result<super::mandate::Granted, &'static str>> = match mandate_id.as_deref() {
                            None => None,
                            Some(id) if !super::action_authorization::is_valid_action(id) => Some(Err("invalid_mandate")),
                            Some(id) => {
                                let chain = ctx.adn_store.lock().await.mandate_chain(id, super::mandate::MAX_DEPTH).unwrap_or_default();
                                let mut res = match action.as_deref() {
                                    Some(a) => super::mandate::check_use(&chain, &sender, a, amount.flatten(), args_sha256.as_deref(),
                                                                         chrono::Utc::now().timestamp(), super::mandate::is_principal),
                                    None => Err("missing_or_invalid_action"),
                                };
                                if let Ok(g) = &res {
                                    for d in g.delegators.clone() {
                                        let d_registered = ctx.agent_registry.read().await.agents.iter().any(|x| x.name == d && x.public_key.is_some());
                                        let d_rules = load_policy_rules(&ctx, &authors, &d).await;
                                        let d_ctx = load_request_context(&ctx, &authors, &d, amount.flatten()).await;
                                        let dd = super::action_authorization::govern(
                                            super::action_authorization::decide(&d, action.as_deref(), true, d_registered, &d_rules,
                                                super::action_authorization::DefaultPolicy::from_env(), &authors, &d_ctx),
                                            action.as_deref(), &super::action_authorization::GovernedActions::from_env());
                                        // La racine (un agent) doit avoir le droit par ses propres
                                        // regles ; un intermediaire le tient du mandat parent, mais
                                        // une interdiction explicite sur lui l'emporte.
                                        let default_only = matches!(dd.reason, "default_deny_no_explicit_permission" | "governed_no_policy");
                                        if !dd.allowed && (d == g.root || !default_only) {
                                            res = Err("delegator_not_allowed");
                                            break;
                                        }
                                    }
                                }
                                Some(res)
                            }
                        };
                        // Parrain (2026-12-05) : avec AMTHE_REQUIRE_SPONSOR, un agent sans
                        // parrain valide n'obtient rien.
                        let lifecycle_problem: Option<&'static str> = if super::mandate::lifecycle::required() {
                            match ctx.adn_store.lock().await.agent_lifecycle(&sender) {
                                Ok(None) => Some("agent_unsponsored"),
                                Ok(Some((_, _, exp))) if exp < chrono::Utc::now().timestamp() => Some("agent_expired"),
                                Ok(Some(_)) => None,
                                Err(_) => Some("store_error"),
                            }
                        } else {
                            None
                        };
                        let mut approval_note = String::new();
                        let mut new_approval: Option<String> = None;
                        // Detection de comportement anormal (2026-11-25, emergency.rs) :
                        // trop de demandes d'un agent PROUVE en 60 s -> arret d'urgence
                        // sur cet agent, persiste, jusqu'a ce qu'un auteur le leve.
                        if let (Some(max), true) = (super::emergency::anomaly_max_per_min(), identity_proven) {
                            let now = chrono::Utc::now().timestamp();
                            if super::emergency::record_request(&sender, now, max) {
                                let scope = format!("agent:{sender}");
                                let already = ctx.adn_store.lock().await.emergency_stops().unwrap_or_default().iter().any(|s| s.0 == scope);
                                if !already {
                                    let reason = format!("more than {max} action requests in 60 s");
                                    if let Err(e) = ctx.adn_store.lock().await.set_emergency_stop(&scope, true, "anomaly_detector", Some(&reason), now) {
                                        error!("[Handler] anomaly stop failed: {}", e);
                                    }
                                    warn!("[Handler] anomaly: {} -- emergency stop on {}", reason, scope);
                                    if let Some(telegram) = ctx.telegram.as_ref() {
                                        let _ = telegram.send_message(&format!("AMTHE : arret automatique de {sender} ({reason})")).await;
                                    }
                                }
                            }
                        }
                        // Arret d'urgence (2026-11-25) : l'emporte sur toute regle.
                        // Fichier de l'operateur d'abord, puis arrets des auteurs.
                        let stopped: Option<String> = match super::emergency::operator_stop(
                            super::emergency::stop_file(ctx.server_key.path.as_deref()).as_deref(),
                        ) {
                            Some(_) => Some("operator".to_string()),
                            None => {
                                let stops = ctx.adn_store.lock().await.emergency_stops().unwrap_or_else(|e| {
                                    error!("[Handler] emergency_stops failed: {}", e);
                                    vec![("all".to_string(), "store_error".to_string(), None)]
                                });
                                super::emergency::covering(stops.iter().map(|s| s.0.as_str()), &sender, action.as_deref()).map(str::to_string)
                            }
                        };
                        // Decideur externe (2026-12-06, external_decider.rs, spec 7.10) :
                        // OPA ou Cedar donne la regle, AMTHE garde le reste. Interroge
                        // AVANT de prendre le verrou du magasin (appel reseau pour OPA).
                        let decider = super::external_decider::get()
                            .filter(|d| action.as_deref().is_some_and(|a| super::action_authorization::is_valid_action(a) && d.covers(a)));
                        let external = match (decider, &stopped) {
                            (Some(dec), None) if !matches!(amount, Some(None)) && resource_ok => {
                                let args = args_b64.as_deref().and_then(|b| {
                                    use base64::Engine;
                                    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b).ok()
                                }).and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
                                let input = super::external_decider::Input {
                                    agent: &sender,
                                    action: action.as_deref().unwrap_or_default(),
                                    amount: amount_raw.as_deref(),
                                    resource: resource_raw.as_deref(),
                                    args,
                                    request_id: payload.intent.get("request_id").map(String::as_str)
                                        .filter(|r| super::action_authorization::is_valid_action(r)),
                                    on_behalf_of: mandate_eval.as_ref().and_then(|m| m.as_ref().ok()).map(|g| g.root.as_str()),
                                };
                                let out = dec.decide(&input).await;
                                if let super::external_decider::Outcome::Unavailable(why) = &out {
                                    warn!("[Handler] decider {} unavailable: {}", dec.name(), why);
                                }
                                Some((out, dec.name()))
                            }
                            _ => None,
                        };
                        let decider_note = external.as_ref().map(|(_, n)| format!(", decider={n}")).unwrap_or_default();
                        let decision = if let Some(scope) = stopped {
                            super::action_authorization::Decision {
                                allowed: false, reason: "emergency_stop", rule: Some(scope), conflict: false,
                                superseded: false, ignored: 0, not_applicable: 0,
                            }
                        } else if matches!(amount, Some(None)) {
                            super::action_authorization::Decision {
                                allowed: false, reason: "invalid_amount", rule: None, conflict: false,
                                superseded: false, ignored: 0, not_applicable: 0,
                            }
                        } else if !resource_ok {
                            super::action_authorization::Decision {
                                allowed: false, reason: "invalid_resource", rule: None, conflict: false,
                                superseded: false, ignored: 0, not_applicable: 0,
                            }
                        } else {
                            // Totaux cumules (2026-11-21) : lire ce qui a deja ete
                            // autorise, decider et inscrire le nouveau montant SOUS LE
                            // MEME verrou. Sinon deux demandes simultanees pourraient
                            // chacune passer sous le plafond et le depasser ensemble.
                            let store = ctx.adn_store.lock().await;
                            // Historique lu SEULEMENT si une regle de cette action s'en sert
                            // (2026-12-05, scripts/load_benchmark.py) : le relire a chaque
                            // demande coutait de plus en plus cher a mesure qu'il grandit.
                            let for_action: Vec<&super::action_authorization::Rule> = rules.iter()
                                .filter(|r| action.as_deref() == Some(r.object.as_str())).collect();
                            let needs_spent = for_action.iter().any(|r| r.conditions.total_at_most.is_some() || r.conditions.total_above.is_some());
                            let needs_history = for_action.iter().any(|r| r.conditions.after_action.is_some()
                                || r.conditions.count_above.is_some() || r.conditions.count_at_most.is_some());
                            if let (Some(a), true) = (action.as_deref(), needs_spent) {
                                req_ctx.spent = store.authorized_amounts(&sender, a).unwrap_or_else(|e| {
                                    error!("[Handler] action_request: authorized_amounts failed: {}", e);
                                    Vec::new()
                                });
                            }
                            // Sequences et quotas en nombre (2026-12-05) : ce qui a deja ete
                            // permis a l'agent, sur 30 jours, lu sous le meme verrou.
                            if needs_history {
                                req_ctx.history = store.authorized_history(&sender, req_ctx.now as i64 - 30 * 86400).unwrap_or_else(|e| {
                                    error!("[Handler] action_request: authorized_history failed: {}", e);
                                    Vec::new()
                                });
                            }
                            // Actions gouvernees (2026-11-25) : sans regle d'un auteur, refus.
                            let d = super::action_authorization::govern(
                                super::action_authorization::decide(
                                    &sender,
                                    action.as_deref(),
                                    identity_proven,
                                    sender_registered,
                                    &rules,
                                    super::action_authorization::DefaultPolicy::from_env(),
                                    &authors,
                                    &req_ctx,
                                ),
                                action.as_deref(),
                                &super::action_authorization::GovernedActions::from_env(),
                            );
                            let d = match &external {
                                Some((out, name)) => super::external_decider::combine(d, out, name),
                                None => d,
                            };
                            let refuse = |reason: &'static str, rule: &str, d: super::action_authorization::Decision| super::action_authorization::Decision {
                                allowed: false, reason, rule: Some(rule.to_string()), ..d
                            };
                            let d = match lifecycle_problem {
                                Some(why) => refuse(why, "lifecycle", d),
                                None => d,
                            };
                            // Mandats : une intention humaine est une condition DE PLUS ;
                            // une delegation entre agents leve le refus PAR DEFAUT du
                            // porteur (jamais une interdiction explicite).
                            let needs_intent = action.as_deref().is_some_and(super::mandate::intent_required);
                            let d = match (&mandate_eval, d.allowed || lifecycle_problem.is_some()) {
                                (_, _) if lifecycle_problem.is_some() => d,
                                (Some(Err(why)), _) => refuse(why, "mandate", d),
                                (None, _) if needs_intent => refuse("intent_required", "mandate", d),
                                (Some(Ok(g)), _) if needs_intent && !g.human_intent => refuse("intent_required", "mandate", d),
                                (Some(Ok(_)), true) => d,
                                // Seule une delegation dont la racine est un AGENT transmet des
                                // droits : un humain exprime une intention, il ne cree pas de droit.
                                (Some(Ok(g)), false) if !g.human_intent
                                    && matches!(d.reason, "default_deny_no_explicit_permission" | "governed_no_policy") => {
                                    super::action_authorization::Decision { allowed: true, reason: "delegated", rule: Some("mandate".into()), ..d }
                                }
                                _ => d,
                            };
                            // Escalade vers un humain (2026-11-25, approval.rs) : une
                            // action permise par les regles mais qui demande un accord
                            // n'a son jeton qu'avec un accord signe, valable une fois.
                            let approvals = super::approval::ApprovalPolicy::from_env();
                            // Nouvelle valeur (2026-12-09) : un argument nomme dans
                            // `AMTHE_APPROVAL_NEW_VALUES` dont la valeur n'a jamais ete
                            // approuvee par un humain (un nouveau beneficiaire) demande
                            // un accord, meme si l'action seule n'en demande pas.
                            let new_values = action.as_deref().and_then(|a| {
                                let args = args_b64.as_deref().and_then(|b| {
                                    use base64::Engine;
                                    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b).ok()
                                }).and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
                                approvals.new_values_for(a, args.as_ref())
                            });
                            // Une valeur connue ne passe seule que jusqu'au plus grand
                            // montant qu'un humain a approuve pour elle : au-dela, un
                            // nouvel accord (`above_approved`). Payer trop un fournisseur
                            // connu demande donc aussi une personne.
                            let call_amount = amount.flatten();
                            let now_secs = chrono::Utc::now().timestamp();
                            let mut above_approved: Vec<String> = Vec::new();
                            let mut cooling: Vec<String> = Vec::new();
                            let unknown_values: Vec<String> = match &new_values {
                                Some(nv) => nv.unreadable.iter().cloned().chain(
                                    nv.keys.iter().filter(|(arg, k)| match store.known_value(k) {
                                        Ok(None) => true,
                                        Ok(Some((max, last))) => {
                                            // Refroidissement : deja servie il y a trop peu de temps.
                                            if approvals.value_cooldown_secs > 0
                                                && last.is_some_and(|t| now_secs - t < approvals.value_cooldown_secs) {
                                                cooling.push(arg.clone());
                                            }
                                            match (call_amount, max) {
                                                (Some(x), Some(m)) if x > m => { above_approved.push(arg.clone()); false }
                                                (Some(_), None) => { above_approved.push(arg.clone()); false }
                                                _ => false,
                                            }
                                        }
                                        Err(e) => { error!("[Handler] known_value failed: {}", e); true }
                                    }).map(|(arg, _)| arg.clone()),
                                ).map(|arg| arg.chars().filter(|c| c.is_ascii_alphanumeric() || "_.-*".contains(*c)).collect::<String>())
                                .fold(Vec::new(), |mut v: Vec<String>, a| { if !v.contains(&a) { v.push(a); } v }),
                                None => Vec::new(),
                            };
                            let above_approved: Vec<String> = above_approved.into_iter()
                                .map(|arg| arg.chars().filter(|c| c.is_ascii_alphanumeric() || "_.-*".contains(*c)).collect()).collect();
                            let cooling: Vec<String> = cooling.into_iter()
                                .map(|arg| arg.chars().filter(|c| c.is_ascii_alphanumeric() || "_.-*".contains(*c)).collect()).collect();
                            // Changement de beneficiaire (2026-12-10) : une nouvelle valeur
                            // pour un fournisseur qui en avait deja une approuvee. L'approbateur
                            // voit les 4 derniers caracteres de l'ancienne.
                            let mut replaces: Vec<String> = Vec::new();
                            let mut previous: Vec<String> = Vec::new();
                            for nv in new_values.iter() {
                                for (key, grp, _) in &nv.groups {
                                    if !matches!(store.known_value(key), Ok(None)) {
                                        continue;
                                    }
                                    match store.group_hints(grp, key) {
                                        Ok(h) if !h.is_empty() => {
                                            if let Some((arg, _)) = nv.keys.iter().find(|(_, k)| k == key) {
                                                replaces.push(arg.chars().filter(|c| c.is_ascii_alphanumeric() || "_.-".contains(*c)).collect());
                                            }
                                            previous.extend(h.into_iter().map(|v| v.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>()));
                                        }
                                        Ok(_) => {}
                                        Err(e) => error!("[Handler] group_hints failed: {}", e),
                                    }
                                }
                            }
                            // Preuves exigees (2026-12-10, evidence.rs) : avant tout accord
                            // humain, l'appel doit egaler des preuves signees par des sources
                            // independantes de l'agent. Sinon refus, quelles que soient les regles.
                            let evidence_policy = super::evidence::EvidencePolicy::from_env();
                            let mut evidence_used: Vec<super::evidence::Used> = Vec::new();
                            let d = match action.as_deref() {
                                Some(a) if d.allowed && evidence_policy.for_action(a).next().is_some() => {
                                    let args = args_b64.as_deref().and_then(|b| {
                                        use base64::Engine;
                                        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b).ok()
                                    }).and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
                                    let checked = super::evidence::check(&evidence_policy, a, &sender, args.as_ref(), |k, i| {
                                        match store.latest_evidence(k, i) {
                                            Ok(Some((source, status, fields))) => Some(super::evidence::Stored {
                                                source, status, fields: serde_json::from_str(&fields).unwrap_or_default(),
                                            }),
                                            Ok(None) => None,
                                            Err(e) => { error!("[Handler] latest_evidence failed: {}", e); None }
                                        }
                                    }, |supplier| {
                                        // Inscrit : la cle enregistree de son agent doit etre la
                                        // cle inscrite, et non revoquee. Base illisible : refus.
                                        match store.supplier_signer(supplier) {
                                            Ok(Some((agent, key))) => {
                                                let key_ok = store.agent_public_key(&agent).ok().flatten()
                                                    .is_some_and(|k| k.eq_ignore_ascii_case(&key))
                                                    && !store.is_key_revoked(&key).unwrap_or(true);
                                                Some(super::evidence::Signer { agent, key_ok })
                                            }
                                            Ok(None) => None,
                                            Err(e) => {
                                                error!("[Handler] supplier_signer failed: {}", e);
                                                Some(super::evidence::Signer { agent: String::new(), key_ok: false })
                                            }
                                        }
                                    }, |k, i, f| {
                                        // Deja depense sur cette preuve, sans compter cette meme
                                        // demande ni celles qu'un recu `failed` a liberees. Base
                                        // illisible : budget epuise (prudence).
                                        let rid = payload.intent.get("request_id").cloned().unwrap_or_default();
                                        match store.spends(k, i, f) {
                                            Ok(rows) => rows.into_iter()
                                                .filter(|(a, r, _)| !(a == &sender && *r == rid))
                                                .filter(|(a, r, _)| !matches!((store.receipt_for_request(a, r), store.has_failed_receipt(a, r)), (Ok(None), Ok(true))))
                                                .map(|(_, _, v)| v).sum(),
                                            Err(e) => { error!("[Handler] spends failed: {}", e); f64::INFINITY }
                                        }
                                    });
                                    match checked {
                                        Ok(used) => {
                                            if !used.is_empty() {
                                                let shown: Vec<String> = used.iter().map(|(k, i, _)| format!("{k}:{i}")).collect();
                                                approval_note.push_str(&format!(", evidence={}", shown.join("+")));
                                            }
                                            // Deja retenue par une autre demande : refus tot, sans accord inutile.
                                            let rid = payload.intent.get("request_id").cloned().unwrap_or_default();
                                            match evidence_conflict(&store, &used, &sender, &rid) {
                                                Some(k) => super::action_authorization::Decision {
                                                    allowed: false, reason: "evidence_already_used", rule: Some(format!("evidence:{k}")), ..d
                                                },
                                                None => { evidence_used = used; d }
                                            }
                                        }
                                        Err((reason, rule)) => {
                                            // Le serveur demande lui-meme au fournisseur inscrit de
                                            // confirmer (2026-12-09) : son agent liste ces demandes
                                            // (`purpose=confirmation_requests`) et signe, ou annule.
                                            if matches!(reason, "evidence_missing" | "evidence_not_from_supplier") {
                                                let mut asked: Vec<String> = Vec::new();
                                                for (supplier, kind, id, fields) in evidence_policy.supplier_asks(a, args.as_ref()) {
                                                    let Ok(Some((agent, _))) = store.supplier_signer(&supplier) else { continue };
                                                    let from_supplier = matches!(store.latest_evidence(&kind, &id), Ok(Some((src, _, _))) if src == agent);
                                                    if !from_supplier && store.add_confirmation_request(&supplier, &kind, &id, &fields.to_string(),
                                                                                                       chrono::Utc::now().timestamp()).is_ok() {
                                                        asked.push(kind);
                                                    }
                                                }
                                                if !asked.is_empty() {
                                                    approval_note.push_str(&format!(", confirmation_requested={}", asked.join("+")));
                                                }
                                            }
                                            super::action_authorization::Decision { allowed: false, reason, rule: Some(rule), ..d }
                                        }
                                    }
                                }
                                _ => d,
                            };
                            let d = match action.as_deref() {
                                Some(a) if d.allowed && (approvals.requires(a) || !unknown_values.is_empty() || !above_approved.is_empty()
                                                         || !cooling.is_empty()) => {
                                    let now = chrono::Utc::now().timestamp();
                                    let deny = |reason: &'static str, d: super::action_authorization::Decision| super::action_authorization::Decision {
                                        allowed: false, reason, rule: Some("approval".to_string()), ..d
                                    };
                                    match payload.intent.get("approval_id").filter(|v| super::action_authorization::is_valid_action(v)) {
                                        Some(id) => {
                                            approval_note = format!(", approval_id={id}");
                                            let checked = match store.get_approval(id) {
                                                Ok(Some(row)) => approvals.check(&row, &sender, a, amount.flatten(), args_sha256.as_deref(), now).map(|_| row),
                                                Ok(None) => Err("approval_unknown"),
                                                Err(e) => { error!("[Handler] get_approval failed: {}", e); Err("store_error") }
                                            };
                                            match checked {
                                                Ok(row) if store.consume_approval(id).unwrap_or(false) => {
                                                    approval_note.push_str(&format!(", approved_by={}", wire_name(row.decided_by.as_deref())));
                                                    // Les valeurs de cet appel sont desormais approuvees.
                                                    if row.approved_by.len() > 1 {
                                                        approval_note.push_str(&format!(", approvers={}", row.approved_by.len()));
                                                    }
                                                    for nv in new_values.iter() {
                                                    for (arg, key) in nv.keys.iter() {
                                                        let group = nv.groups.iter().find(|(k, _, _)| k == key).map(|(_, g, h)| (g.as_str(), h.as_str()));
                                                        if let Err(e) = store.add_known_value(key, arg, a, row.decided_by.as_deref(), id, now, call_amount, group) {
                                                            error!("[Handler] add_known_value failed: {}", e);
                                                        }
                                                    }
                                                    }
                                                    d
                                                }
                                                Ok(_) => deny("approval_used", d),
                                                Err(why) => deny(why, d),
                                            }
                                        }
                                        None => {
                                            let mut b = [0u8; 16];
                                            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
                                            let id = hex::encode(b);
                                            let amt = amount.flatten().map(|x| x.to_string());
                                            // Pourquoi : garde avec la demande, montre a l'approbateur.
                                            let mut motive: Vec<String> = Vec::new();
                                            if !unknown_values.is_empty() {
                                                motive.push(format!("new_values={}", unknown_values.join("+")));
                                            }
                                            // Dictee a l'aveugle : la nouvelle valeur est cachee a
                                            // l'approbateur, qui doit la taper sous la dictee du fournisseur.
                                            let to_read: Vec<String> = new_values.iter().flat_map(|nv| nv.keys.iter())
                                                .filter(|(arg, _)| unknown_values.contains(arg)
                                                    && !new_values.iter().any(|nv| nv.typed.contains(arg)))
                                                .map(|(arg, _)| arg.clone()).collect();
                                            if approvals.readback && !to_read.is_empty() {
                                                motive.push(format!("readback={}", to_read.join("+")));
                                            }
                                            if !replaces.is_empty() {
                                                motive.push(format!("replaces={}", replaces.join("+")));
                                                motive.push(format!("previous={}", previous.join("+")));
                                            }
                                            if !above_approved.is_empty() {
                                                motive.push(format!("above_approved={}", above_approved.join("+")));
                                            }
                                            if !cooling.is_empty() {
                                                motive.push(format!("cooldown={}", cooling.join("+")));
                                            }
                                            let needed = if unknown_values.is_empty() { 1 } else { approvals.new_value_approvers };
                                            let note = (!motive.is_empty()).then(|| motive.join(", "));
                                            match store.create_approval(&id, &sender, a, amt.as_deref(), now, args_sha256.as_deref(), args_b64.as_deref(),
                                                                        needed, note.as_deref()) {
                                                Ok(()) => {
                                                    approval_note = format!(", approval_id={id}");
                                                    // Tirage au hasard des approbateurs (2026-12-09).
                                                    if approvals.random_assign {
                                                        let assigned = pick_approvers(&store, &approvals, &sender, needed);
                                                        if !assigned.is_empty() {
                                                            if let Err(e) = store.assign_approval(&id, &assigned) {
                                                                error!("[Handler] assign_approval failed: {}", e);
                                                            }
                                                            approval_note.push_str(&format!(", assigned_approvers={}", assigned.len()));
                                                        }
                                                    }
                                                    if let Some(n) = &note {
                                                        approval_note.push_str(&format!(", {n}"));
                                                    }
                                                    if needed > 1 {
                                                        approval_note.push_str(&format!(", approvers_needed={needed}"));
                                                    }
                                                    if !unknown_values.is_empty() && approvals.new_value_delay_secs > 0 {
                                                        approval_note.push_str(&format!(", delay_secs={}", approvals.new_value_delay_secs));
                                                    }
                                                    if approvals.approvers.is_empty() {
                                                        approval_note.push_str(", approvers=none");
                                                    }
                                                    let mut why = String::new();
                                                    if !unknown_values.is_empty() {
                                                        why.push_str(&format!(", nouvelle valeur : {}", unknown_values.join(", ")));
                                                    }
                                                    if !above_approved.is_empty() {
                                                        why.push_str(&format!(", montant au-dela de l'approuve : {}", above_approved.join(", ")));
                                                    }
                                                    if !cooling.is_empty() {
                                                        why.push_str(&format!(", deja paye il y a moins de {} s : {}", approvals.value_cooldown_secs, cooling.join(", ")));
                                                    }
                                                    if !replaces.is_empty() {
                                                        why.push_str(&format!(", ATTENTION changement de compte (ancien ...{})", previous.join(", ...")));
                                                    }
                                                    if needed > 1 {
                                                        why.push_str(&format!(", {needed} approbateurs differents requis"));
                                                    }
                                                    new_approval = Some(format!(
                                                        "AMTHE : accord demande -- agent {sender}, action {a}{}{}{}, id {id}",
                                                        amt.as_deref().map(|x| format!(", montant {x}")).unwrap_or_default(),
                                                        why,
                                                        args_sha256.as_deref().map(|h| format!(", arguments sha256 {}", &h[..16])).unwrap_or_default()
                                                    ));
                                                    deny("approval_required", d)
                                                }
                                                Err(e) => { error!("[Handler] create_approval failed: {}", e); deny("store_error", d) }
                                            }
                                        }
                                    }
                                }
                                _ => d,
                            };
                            // Une preuve ne justifie qu'un paiement (2026-12-10) : la demande qui
                            // obtient le jeton la retient. Verifie a nouveau sous le meme verrou.
                            let spends = match action.as_deref() {
                                Some(a) if d.allowed && evidence_used.iter().any(|(_, _, r)| *r) => {
                                    let args = args_b64.as_deref().and_then(|b| {
                                        use base64::Engine;
                                        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b).ok()
                                    }).and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
                                    super::evidence::budget_spends(&evidence_policy, a, args.as_ref())
                                }
                                _ => Vec::new(),
                            };
                            let d = if d.allowed && !spends.is_empty() {
                                let rid = payload.intent.get("request_id").cloned().unwrap_or_default();
                                if rid.is_empty() {
                                    super::action_authorization::Decision {
                                        allowed: false, reason: "request_id_required", rule: Some("evidence".into()), ..d
                                    }
                                } else {
                                    for (k, i, f, v) in &spends {
                                        if let Err(e) = store.record_spend(k, i, f, &sender, &rid, *v, now_secs) {
                                            error!("[Handler] record_spend failed: {}", e);
                                        }
                                    }
                                    d
                                }
                            } else { d };
                            let d = if d.allowed && evidence_used.iter().any(|(_, _, r)| !r) {
                                let rid = payload.intent.get("request_id").cloned().unwrap_or_default();
                                match evidence_conflict(&store, &evidence_used, &sender, &rid) {
                                    Some(k) => super::action_authorization::Decision {
                                        allowed: false, reason: "evidence_already_used", rule: Some(format!("evidence:{k}")), ..d
                                    },
                                    None if rid.is_empty() => super::action_authorization::Decision {
                                        allowed: false, reason: "request_id_required", rule: Some("evidence".into()), ..d
                                    },
                                    None => {
                                        for (k, i, _) in evidence_used.iter().filter(|(_, _, r)| !r) {
                                            if let Err(e) = store.bind_evidence(k, i, &sender, &rid, now_secs) {
                                                error!("[Handler] bind_evidence failed: {}", e);
                                            }
                                        }
                                        d
                                    }
                                }
                            } else { d };
                            // Un usage du mandat, atomiquement, seulement si l'action est permise.
                            let d = match (d.allowed, mandate_id.as_deref(), &mandate_eval) {
                                (true, Some(id), Some(Ok(_))) if !store.consume_mandate_use(id).unwrap_or(false) => {
                                    super::action_authorization::Decision { allowed: false, reason: "mandate_used_up", rule: Some("mandate".into()), ..d }
                                }
                                _ => d,
                            };
                            // Refroidissement : la valeur vient de recevoir un jeton.
                            if d.allowed {
                                for (_, key) in new_values.iter().flat_map(|nv| nv.keys.iter()) {
                                    if let Err(e) = store.touch_known_value(key, now_secs) {
                                        error!("[Handler] touch_known_value failed: {}", e);
                                    }
                                }
                            }
                            // Toute action permise est inscrite (montant 0 sans montant) :
                            // les totaux n'en changent pas, et les sequences et quotas la voient.
                            if let (true, Some(a), amt) = (d.allowed, action.as_deref(), amount.flatten().unwrap_or(0.0)) {
                                let audit_hash = crate::server::audit::canonical_hash(&payload);
                                if let Err(e) = store.record_authorization(&sender, a, amt, req_ctx.now, &audit_hash) {
                                    error!("[Handler] action_request: record_authorization failed: {}", e);
                                }
                            }
                            d
                        };
                        let (entry, _) = { ctx.chain.lock().await.append_with_replay_flag(&payload) };
                        // Maillon d'audit, message et decision : une seule transaction.
                        ctx.adn_store.lock().await.batch(|store| {
                            if let Err(e) = store.save_audit_entry(&entry) {
                                error!("[Handler] action_request: save_audit_entry failed: {}", e);
                            }
                            if let Err(e) = store.put(
                                &entry.hash, &raw_payload,
                                payload.meta.get("encoder").map(String::as_str),
                                payload.meta.get("produced_by").map(String::as_str),
                                0.5, Some(&entry.parent_hash), None, None,
                            ) {
                                error!("[Handler] action_request: put failed: {}", e);
                            }
                            if let Some(a) = action.as_deref().filter(|a| super::action_authorization::is_valid_action(a)) {
                                if let Err(e) = store.record_decision(
                                    chrono::Utc::now().timestamp(), &sender, a,
                                    amount.flatten().map(|x| x.to_string()).as_deref(),
                                    decision.allowed, decision.reason, decision.rule.as_deref(), &entry.hash,
                                ) {
                                    error!("[Handler] record_decision failed: {}", e);
                                }
                            }
                        });
                        if let Some(a) = action.as_deref().filter(|a| super::action_authorization::is_valid_action(a)) {
                            super::otel::record(&super::otel::Decision {
                                agent: &sender, action: a, allowed: decision.allowed, reason: decision.reason,
                                rule: decision.rule.as_deref(), amount: amount.flatten(), audit_hash: &entry.hash,
                                start_ns: otel_start, end_ns: super::otel::now_ns(),
                            });
                        }
                        info!(
                            "[Handler] action_request sender={} action={:?} -> {} ({})",
                            sender, action, if decision.allowed { "allowed" } else { "denied" }, decision.reason
                        );
                        if let (Some(text), Some(telegram)) = (new_approval.as_ref(), ctx.telegram.as_ref()) {
                            if let Err(e) = telegram.send_message(text).await {
                                warn!("[Handler] approval: Telegram notification failed: {}", e);
                            }
                        }
                        let shown_action = action.clone().filter(|a| super::action_authorization::is_valid_action(a)).unwrap_or_else(|| "invalid".to_string());
                        let shown_sender = if super::action_authorization::is_valid_action(&sender) { sender.clone() } else { "invalid".to_string() };
                        // Jeton signe par la cle du serveur, SEULEMENT si autorise
                        // (2026-11-20, server_key.rs) : c'est ce jeton que le systeme
                        // vise verifie avant d'agir. request_id absent ou hors
                        // [A-Za-z0-9_.-] -> le hash du message sert de nonce unique.
                        let token = if decision.allowed {
                            let request_id = payload.intent.get("request_id").cloned()
                                .filter(|r| super::action_authorization::is_valid_action(r))
                                .unwrap_or_else(|| entry.hash.replace(':', "_"));
                            let issued_at = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                            let auth = super::server_key::Authorization {
                                agent: shown_sender.clone(),
                                action: shown_action.clone(),
                                request_id,
                                issued_at,
                                expires_at: issued_at + super::server_key::ttl_from_env(),
                                audit_hash: entry.hash.clone(),
                                amount: amount.flatten().map(|a| a.to_string()),
                                // 2026-12-02 : `bind_key=true` lie le jeton a la cle
                                // enregistree de l'agent (preuve de possession).
                                agent_key: payload.intent.get("bind_key")
                                    .filter(|v| v.as_str() == "true" || v.as_str() == "1")
                                    .and(registered_pubkey_for_sender.clone())
                                    .map(|k| k.to_ascii_lowercase()),
                                // 2026-12-05 : le jeton ne vaut que pour CES arguments.
                                args_sha256: args_sha256.clone(),
                                policy_hash: policy_hash.clone(),
                                mandate: mandate_eval.as_ref().and_then(|m| m.as_ref().ok()).and(mandate_id.clone()),
                                on_behalf_of: mandate_eval.as_ref().and_then(|m| m.as_ref().ok()).map(|g| g.root.clone())
                                    .filter(|r| super::action_authorization::is_valid_action(r)),
                            };
                            let sig = ctx.server_key.sign_hex(auth.message().as_bytes());
                            // Pont OAuth (2026-12-06, oauth.rs) : `jwt=true` -> le meme jeton
                            // en JWT d'acces EdDSA (RFC 9068 / 9396), hors du jeton signe.
                            let access_token = payload.intent.get("jwt").filter(|v| v.as_str() == "true").and_then(|_| {
                                let aud = payload.intent.get("audience").map(String::as_str).filter(|a| super::oauth::valid_audience(a));
                                super::oauth::access_token(&auth, &ctx.server_key.public_hex(),
                                    &super::oauth::Extra { audience: aud, resource: resource_raw.as_deref().filter(|_| resource_ok) },
                                    |b| ctx.server_key.sign_hex(b))
                            });
                            // Pour la verification en direct (purpose=token_status).
                            if let Err(e) = ctx.adn_store.lock().await.record_issued_token(
                                &auth.audit_hash, &auth.agent, &auth.action, registered_pubkey_for_sender.as_deref(), auth.expires_at as i64,
                                auth.policy_hash.as_deref(), auth.amount.as_deref(), auth.mandate.as_deref(), Some(auth.request_id.as_str()),
                            ) {
                                error!("[Handler] record_issued_token failed: {}", e);
                            }
                            format!(
                                ", request_id={}, issued_at={}, expires_at={}, audit_hash={}{}{}, server_key={}, authorization={}",
                                auth.request_id, auth.issued_at, auth.expires_at, auth.audit_hash,
                                auth.amount.as_deref().map(|a| format!(", amount={a}")).unwrap_or_default(),
                                auth.agent_key.as_deref().map(|k| format!(", agent_key={k}")).unwrap_or_default()
                                    + &auth.args_sha256.as_deref().map(|h| format!(", args_sha256={h}")).unwrap_or_default()
                                    + &auth.policy_hash.as_deref().map(|h| format!(", policy_hash={h}")).unwrap_or_default()
                                    + &auth.mandate.as_deref().map(|m| format!(", mandate={m}")).unwrap_or_default()
                                    + &auth.on_behalf_of.as_deref().map(|o| format!(", on_behalf_of={o}")).unwrap_or_default(),
                                ctx.server_key.public_hex(), sig
                            ) + &access_token.map(|t| format!(", access_token={t}, token_type=Bearer")).unwrap_or_default()
                        } else {
                            String::new()
                        };
                        let response = format!(
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                             INTENT_PAYLOAD [purpose=action_authorization, sender=server, receiver={}, action={}, decision={}, reason={}{}{}{}{}{}{}{}]\n\
                             AUDIT [hash={}, parent_hash={}, seq={}]\n---END---\n",
                            shown_sender,
                            shown_action,
                            if decision.allowed { "allowed" } else { "denied" },
                            decision.reason,
                            decision.rule.as_ref().map(|r| format!(", rule={r}")).unwrap_or_default(),
                            if decision.conflict { ", conflict=true" } else { "" },
                            if decision.superseded { ", superseded=true" } else { "" },
                            if decision.ignored > 0 { format!(", ignored_rules={}", decision.ignored) } else { String::new() },
                            if decision.not_applicable > 0 { format!(", rules_not_applicable={}", decision.not_applicable) } else { String::new() },
                            approval_note + &decider_note, token,
                            entry.hash, entry.parent_hash, entry.seq,
                        );
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    if payload.intent.get("purpose").map(String::as_str) == Some("council_decision") {
                        let sender = payload.intent.get("sender").cloned().unwrap_or_default();
                        let target_hash = payload.intent.get("target_hash").cloned();
                        let decision = payload.intent.get("decision").cloned();
                        let note = payload.intent.get("note").cloned();

                        // Durci le 2026-09-04, en meme temps que le passage a un
                        // conseil potentiellement multi-membres (AMTHE_COUNCIL_MEMBERS,
                        // restricted_council.rs::from_env()): `is_authorized()` seul
                        // ne fait qu'une comparaison de chaine sur `sender` -- avec un
                        // seul membre ("Olivier"), n'importe qui connectait pouvait
                        // deja se pretendre "Olivier" sans preuve, mais ce n'etait pas
                        // un vrai risque tant qu'il n'y avait qu'UN acteur legitime
                        // possible de toute facon. Des qu'un DEUXIEME membre existe,
                        // ca devient un vrai theatre de securite: n'importe qui
                        // connaissant juste les noms ("Olivier", "Alice") peut
                        // fabriquer 2 votes non authentifies et atteindre le quorum
                        // seul. STEP 2a plus haut ne suffit pas non plus a lui seul:
                        // `signing::check_signature` ne verifie QUE la coherence
                        // interne du message (la signature correspond a la cle
                        // qu'IL revendique dans META.public_key) -- jamais que cette
                        // cle est bien celle enregistree pour ce nom. Un attaquant
                        // pourrait donc signer valablement avec SA PROPRE cle tout en
                        // mettant sender=Olivier dans INTENT_PAYLOAD, et STEP 2a
                        // laisserait passer (signature presente et interne-coherente).
                        // Pour un council_decision specifiquement (l'action la plus a
                        // consequence du serveur: ratifier une entree de l'adn_store),
                        // on exige donc EN PLUS que la cle publique EMBARQUEE dans ce
                        // message corresponde EXACTEMENT a celle enregistree pour ce
                        // nom via agent_register -- ca lie enfin l'identite revendiquee
                        // a la preuve cryptographique, pas seulement le message a
                        // lui-meme.
                        let embedded_pubkey = payload.meta.get("public_key").cloned();
                        let registered_pubkey = {
                            let reg = ctx.agent_registry.read().await;  // council_decision: lecture seule
                            reg.agents.iter().find(|a| a.name == sender).and_then(|a| a.public_key.clone())
                        };
                        let council_auth_failure: Option<&'static str> = if !ctx.restricted_council.is_authorized(&sender) {
                            Some("not_authorized")
                        } else if sig_check != SignatureCheck::Valid {
                            Some("signature_required")
                        } else if registered_pubkey.is_none() {
                            Some("sender_not_registered")
                        } else if embedded_pubkey != registered_pubkey {
                            Some("public_key_mismatch")
                        } else {
                            None
                        };

                        let response = if let Some(reason) = council_auth_failure {
                            error!("[Handler] Council decision rejected: '{}' -- {}", sender, reason);
                            format!(
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=council_decision_rejected, reason={}, sender={}]\n---END---\n",
                                reason, sender
                            )
                        } else {
                            match (target_hash, decision) {
                                (Some(hash), Some(decision)) if decision == "commit" => {
                                    // Couche 2 (gouvernance): commit passe desormais par le
                                    // quorum 2/3 (restricted_council.quorum_size()) plutot
                                    // que d'ancrer au premier vote. Avec la config actuelle
                                    // (un seul membre), quorum_size()==1 -- comportement
                                    // identique a avant ce changement, aucune regression.
                                    let quorum_size = ctx.restricted_council.quorum_size();
                                    let outcome = {
                                        let store = ctx.adn_store.lock().await;
                                        store.cast_commit_vote(&hash, &sender, note.as_deref(), quorum_size)
                                    };
                                    match outcome {
                                        Ok(vote) if vote.quorum_reached => {
                                            info!("[Handler] RestrictedCouncil: commit applied to {} by {} (quorum {}/{})", hash, sender, vote.distinct_voters, vote.quorum_size);
                                            format!(
                                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=council_decision_applied, decision=commit, target_hash={}, by={}, quorum={}/{}, committed=true]\n---END---\n",
                                                hash, sender, vote.distinct_voters, vote.quorum_size
                                            )
                                        }
                                        Ok(vote) => {
                                            info!("[Handler] RestrictedCouncil: vote recorded on {} by {} (quorum {}/{}, not yet reached)", hash, sender, vote.distinct_voters, vote.quorum_size);
                                            format!(
                                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=council_decision_recorded, decision=commit, target_hash={}, by={}, quorum={}/{}, committed=false]\n---END---\n",
                                                hash, sender, vote.distinct_voters, vote.quorum_size
                                            )
                                        }
                                        Err(e) => {
                                            error!("[Handler] Council decision failed: {}", e);
                                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=council_decision_failed, detail=internal_error]\n---END---\n".to_string()
                                        }
                                    }
                                }
                                (Some(hash), Some(decision)) if decision == "revoke" => {
                                    // Revoke reste a acteur unique: la spec ne mentionne un
                                    // quorum que pour la ratification/commit.
                                    let outcome = {
                                        let store = ctx.adn_store.lock().await;
                                        store.revoke(&hash, &sender, note.as_deref())
                                    };
                                    match outcome {
                                        Ok(()) => {
                                            info!("[Handler] RestrictedCouncil: revoke on {} by {}", hash, sender);
                                            format!(
                                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=council_decision_applied, decision=revoke, target_hash={}, by={}]\n---END---\n",
                                                hash, sender
                                            )
                                        }
                                        Err(e) => {
                                            // Trouvaille mineure de l'audit multi-angle (2026-09-03):
                                            // e.to_string() ici est un rusqlite::Error -- peut exposer
                                            // des details internes (schema, contraintes SQL...) a un
                                            // client TCP quelconque. On logge le detail complet cote
                                            // serveur (deja fait ci-dessus) mais on ne renvoie plus
                                            // qu'un code generique au client.
                                            error!("[Handler] Council decision failed: {}", e);
                                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=council_decision_failed, detail=internal_error]\n---END---\n".to_string()
                                        }
                                    }
                                }
                                (Some(_), Some(other)) => {
                                    error!("[Handler] Unknown council decision: {}", other);
                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=council_decision_rejected, reason=unknown_decision]\n---END---\n".to_string()
                                }
                                _ => "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=council_decision_rejected, reason=missing_target_hash_or_decision]\n---END---\n".to_string(),
                            }
                        };

                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // STEP 2c: Detection d'emergence (Couche 3b, port de
                    // RevisionOrchestrator, src/emergence.rs) -- purpose=detect_emergence
                    // compare la decision d'un run TRIPARTITE deja stocke (trio_hash) a
                    // celles des runs SOLO de chaque agent (eux aussi deja stockes,
                    // soumis normalement par chaque agent avant le tripartite). Aucun
                    // appel API: les payloads compares sont deja dans l'adn_store.
                    // Comme council_decision, court-circuite le reste du pipeline.
                    if payload.intent.get("purpose").map(String::as_str) == Some("detect_emergence") {
                        let trio_hash = payload.intent.get("trio_hash").cloned().unwrap_or_default();
                        let solo_hashes_field = payload.intent.get("solo_hashes").cloned().unwrap_or_default();
                        let question = payload.intent.get("question").cloned().unwrap_or_default();
                        let solo_hashes = emergence::parse_solo_hashes(&solo_hashes_field);

                        let response = if trio_hash.is_empty() || solo_hashes.is_empty() {
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=detect_emergence_rejected, reason=missing_trio_hash_or_solo_hashes]\n---END---\n".to_string()
                        } else {
                            let detect_result = {
                                let store = ctx.adn_store.lock().await;
                                emergence::detect_revisions(&store, &trio_hash, &solo_hashes, &question)
                            };
                            match detect_result {
                                Ok(reports) => {
                                    let mut lines = String::new();
                                    for r in &reports {
                                        lines.push_str(&format!(
                                            "EMERGENCE_REPORT [agent={}, revised={}, solo={}, trio={}, delta_sigma={}]\n",
                                            r.agent, r.revised, r.solo_decision, r.trio_decision, r.delta_sigma
                                        ));
                                    }
                                    let revised_count = reports.iter().filter(|r| r.revised).count();
                                    info!(
                                        "[Handler] detect_emergence: {} agents compared, {} revision(s) detected",
                                        reports.len(), revised_count
                                    );
                                    format!(
                                        "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=detect_emergence_result, trio_hash={}, agents_compared={}, revisions_detected={}]\n{}---END---\n",
                                        trio_hash, reports.len(), revised_count, lines
                                    )
                                }
                                Err(e) => {
                                    // Meme fix que council_decision_failed juste au-dessus: erreur
                                    // sqlite interne loggee cote serveur, jamais renvoyee brute au client.
                                    error!("[Handler] detect_emergence failed: {}", e);
                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=detect_emergence_failed, detail=internal_error]\n---END---\n".to_string()
                                }
                            }
                        };

                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // purpose=arbiter_register (2026-09-22, meme patron que B-2
                    // agent_register): reutilise sig_check deja calcule en STEP 2a.
                    // L'auto-signature prouve seulement "je possede cette cle
                    // privee", pas "je suis un arbitre legitime" -- pas de PKI/CA,
                    // meme modele de confiance mono-operateur que le reste du
                    // depot. Limite v1 assumee et documentee dans
                    // arbitrage::register_arbiter_async: pas de preuve de
                    // rotation exigee (contrairement a agent_register, corrige
                    // pour les agents le 2026-09-04) -- un ré-enregistrement du
                    // meme arbiter_id avec une NOUVELLE cle n'est pas bloque ici.
                    // Avant ce fix: aucun chemin n'existait pour enregistrer un
                    // arbitre du tout (`Arbiter{public_key,..}` n'etait construite
                    // qu'en test), donc `arbitrage::verify_ruling_signatures`
                    // n'avait jamais de cle a verifier -- seule la non-vacuite des
                    // chaines etait testee.
                    if payload.intent.get("purpose").map(String::as_str) == Some("arbiter_register") {
                        let arbiter_id = payload.intent.get("arbiter_id").cloned().unwrap_or_default();
                        let public_key = payload.meta.get("public_key").cloned();
                        let authority_level = match payload.intent.get("authority_level").map(String::as_str) {
                            Some("expert") => arbitrage::AuthorityLevel::Expert,
                            Some("senior") => arbitrage::AuthorityLevel::Senior,
                            _ => arbitrage::AuthorityLevel::Trainee,
                        };
                        let stake_amount: u64 = payload.intent.get("stake_amount")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);

                        let response = if arbiter_id.is_empty() || public_key.is_none() {
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbiter_register_rejected, reason=missing_arbiter_id_or_public_key]\n---END---\n".to_string()
                        } else {
                            match &sig_check {
                                SignatureCheck::Valid => {
                                    let pk = public_key.clone().unwrap();
                                    match arbitrage::register_arbiter_async(&ctx.adn_store, &arbiter_id, &pk, authority_level, stake_amount).await {
                                        Ok(()) => {
                                            info!("[Handler] arbiter_register: '{}' registered (authority_level set, stake={})", arbiter_id, stake_amount);
                                            format!(
                                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=arbiter_register_ack, arbiter_id={}]\n---END---\n",
                                                arbiter_id
                                            )
                                        }
                                        Err(e) => {
                                            error!("[Handler] arbiter_register failed for '{}': {}", arbiter_id, e);
                                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbiter_register_rejected, reason=storage_failed]\n---END---\n".to_string()
                                        }
                                    }
                                }
                                SignatureCheck::Invalid(detail) => {
                                    error!("[Handler] arbiter_register rejected for '{}': invalid signature ({})", arbiter_id, detail);
                                    format!(
                                        "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbiter_register_rejected, reason=signature_invalid, detail={}]\n---END---\n",
                                        detail
                                    )
                                }
                                SignatureCheck::NotPresent => {
                                    error!("[Handler] arbiter_register rejected for '{}': missing signature (self-signature required)", arbiter_id);
                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbiter_register_rejected, reason=self_signature_required]\n---END---\n".to_string()
                                }
                            }
                        };

                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // STEP 3b-arbitrage: Arbitration channel (Couche 3b, ExecutionLab)
                    // — purpose=arbitrage_channel traite les cas d'arbitrage detectes
                    // par les couches precedentes (contradictions, non-conformite, etc.)
                    // Ce bloc gère: ouverture de cas, soumission de rulings, finalization
                    // Court-circuite le reste du pipeline comme council_decision.
                    if payload.intent.get("purpose").map(String::as_str) == Some("arbitrage_channel") {
                        let action = payload.intent.get("action").cloned().unwrap_or_default();
                        let case_id = payload.intent.get("case_id").cloned();

                        let response = match action.as_str() {
                            "open_case" => {
                                let source = payload.intent.get("escalation_source").cloned().unwrap_or_default();
                                let contradiction = payload.intent.get("contradiction_type").cloned().unwrap_or_default();
                                let description = payload.intent.get("description").cloned().unwrap_or_default();

                                if source.is_empty() || contradiction.is_empty() {
                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=missing_required_fields]\n---END---\n".to_string()
                                } else {
                                    let contradiction_type = match contradiction.as_str() {
                                        "mutually_exclusive" => arbitrage::ContradictionType::MutuallyExclusive,
                                        "logical_break" => arbitrage::ContradictionType::LogicalBreak,
                                        "refusal_to_comply" => arbitrage::ContradictionType::RefusalToComply,
                                        "invalid_proof" => arbitrage::ContradictionType::InvalidProof,
                                        _ => arbitrage::ContradictionType::MutuallyExclusive,
                                    };

                                    match arbitrage::open_case_async(&ctx.adn_store, source.clone(), contradiction_type, description).await {
                                        Ok(new_case_id) => {
                                            info!("[Handler] Arbitrage case opened: {}", new_case_id);
                                            format!(
                                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=arbitrage_case_opened, case_id={}, escalation_source={}]\n---END---\n",
                                                new_case_id, source
                                            )
                                        }
                                        Err(e) => {
                                            error!("[Handler] Failed to open arbitrage case: {}", e);
                                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=case_open_failed]\n---END---\n".to_string()
                                        }
                                    }
                                }
                            }
                            "assign_arbiters" => {
                                match case_id {
                                    Some(cid) => {
                                        let count: usize = payload.intent.get("arbiter_count")
                                            .and_then(|c| c.parse().ok())
                                            .unwrap_or(3);

                                        match arbitrage::assign_arbiters_async(&ctx.adn_store, &cid, count).await {
                                            Ok(assigned) => {
                                                info!("[Handler] Arbiters assigned to case {}: {:?}", cid, assigned);
                                                let arbiter_list = assigned.join(";");
                                                format!(
                                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=arbiters_assigned, case_id={}, assigned_arbiters={}]\n---END---\n",
                                                    cid, arbiter_list
                                                )
                                            }
                                            Err(e) => {
                                                error!("[Handler] Failed to assign arbiters: {}", e);
                                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=assignment_failed]\n---END---\n".to_string()
                                            }
                                        }
                                    }
                                    None => {
                                        "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=missing_case_id]\n---END---\n".to_string()
                                    }
                                }
                            }
                            "submit_ruling" => {
                                let arbiter_id = payload.intent.get("arbiter_id").cloned().unwrap_or_default();
                                let decision = payload.intent.get("decision").cloned().unwrap_or_default();
                                let justification = payload.intent.get("justification").cloned().unwrap_or_default();
                                let signature = payload.meta.get("signature").cloned().unwrap_or_default();

                                match case_id {
                                    Some(cid) if !arbiter_id.is_empty() => {
                                        // Trouvaille du smoke test live deontic_smoke_test.rs
                                        // (2026-10-01): avant ce fix, ruling_id etait TOUJOURS
                                        // genere cote serveur (uuid aleatoire) APRES reception du
                                        // message -- mais `verify_ruling_signatures` verifie la
                                        // signature sur `ruling_id||decision||justification`.
                                        // Aucun client reel ne pouvait donc jamais produire une
                                        // signature valide: il ne connait pas encore le ruling_id
                                        // au moment de signer. Ce chemin etait verifiable par
                                        // lecture de code seulement -- aucun smoke test live
                                        // n'existait pour `submit_ruling`, donc jamais declenche
                                        // avant maintenant. Fix: le client choisit son propre
                                        // ruling_id (meme principe que `case_id`, deja choisi
                                        // cote serveur a l'ouverture puis simplement repris par
                                        // le client dans les appels suivants -- ici c'est le
                                        // client qui le choisit des le depart puisque c'est LUI
                                        // qui doit le signer en premier); le serveur en genere un
                                        // par defaut seulement si absent, pour ne rien casser.
                                        let ruling_id = payload.intent.get("ruling_id").cloned()
                                            .unwrap_or_else(|| format!("ruling_{}", uuid::Uuid::new_v4()));
                                        let ruling = arbitrage::ArbitrationRuling {
                                            ruling_id: ruling_id.clone(),
                                            case_id: cid.clone(),
                                            arbiter_id: arbiter_id.clone(),
                                            decision: decision.clone(),
                                            justification,
                                            signature,
                                            ruled_at: chrono::Utc::now(),
                                        };

                                        match arbitrage::submit_ruling_async(&ctx.adn_store, ruling).await {
                                            Ok(_) => {
                                                info!("[Handler] Ruling submitted on case {}", cid);
                                                // Couche 9 (2026-10-01): notifie l'orchestrateur
                                                // deontique APRES la persistance reelle du ruling --
                                                // couche d'observation/audit, pas une garde.
                                                let _ = ctx.deontic.emit_event(DeonticEvent::ArbitrationRuling {
                                                    ruling_id,
                                                    case_id: cid.clone(),
                                                    arbiter_id,
                                                    decision,
                                                    timestamp: chrono::Utc::now(),
                                                }).await;
                                                format!(
                                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=ruling_submitted, case_id={}]\n---END---\n",
                                                    cid
                                                )
                                            }
                                            Err(e) => {
                                                error!("[Handler] Failed to submit ruling: {}", e);
                                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=ruling_submission_failed]\n---END---\n".to_string()
                                            }
                                        }
                                    }
                                    _ => {
                                        "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=missing_case_or_arbiter]\n---END---\n".to_string()
                                    }
                                }
                            }
                            // Trouvaille de l'audit "pub fn jamais appelees" (2026-10-01):
                            // peer_review_async et escalate_to_council_async existaient
                            // depuis longtemps (vraie logique DB: save_peer_review,
                            // save_arbitrage_case) mais n'avaient AUCUNE action wire pour
                            // les declencher -- consequence concrete verifiee: avant ce
                            // fix, `final_ruling.peer_reviews` dans "finalize_case"
                            // ci-dessous etait TOUJOURS vide, puisque rien n'appelait
                            // jamais save_peer_review(). Cable ici sur le meme patron que
                            // submit_ruling: le reviewer doit deja etre un arbitre
                            // enregistre (cle publique connue), signature Ed25519 brute
                            // sur "{reviewing_arbiter_id}||{ruling_id}" (voir
                            // peer_review_async), verifiee via verify_ruling_signatures
                            // -- meme mecanisme anti-usurpation que les rulings eux-memes.
                            "peer_review" => {
                                let ruling_id = payload.intent.get("ruling_id").cloned().unwrap_or_default();
                                let reviewing_arbiter_id = payload.intent.get("arbiter_id").cloned().unwrap_or_default();
                                let review_signature = payload.meta.get("signature").cloned().unwrap_or_default();

                                if ruling_id.is_empty() || reviewing_arbiter_id.is_empty() {
                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=missing_ruling_or_arbiter]\n---END---\n".to_string()
                                } else {
                                    match arbitrage::peer_review_async(&ctx.adn_store, &ruling_id, reviewing_arbiter_id.clone(), review_signature).await {
                                        Ok(_) => {
                                            info!("[Handler] Peer review added by {} to ruling {}", reviewing_arbiter_id, ruling_id);
                                            format!(
                                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=peer_review_added, ruling_id={}, reviewer={}]\n---END---\n",
                                                ruling_id, reviewing_arbiter_id
                                            )
                                        }
                                        Err(e) => {
                                            error!("[Handler] Failed to add peer review: {}", e);
                                            format!(
                                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=peer_review_failed, detail={}]\n---END---\n",
                                                e.to_string().replace("\"", "\\\"")
                                            )
                                        }
                                    }
                                }
                            }
                            "escalate_to_council" => {
                                match case_id {
                                    Some(cid) => {
                                        match arbitrage::escalate_to_council_async(&ctx.adn_store, &cid).await {
                                            Ok(_) => {
                                                info!("[Handler] Case {} escalated to council", cid);
                                                format!(
                                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=case_escalated, case_id={}]\n---END---\n",
                                                    cid
                                                )
                                            }
                                            Err(e) => {
                                                error!("[Handler] Failed to escalate case {}: {}", cid, e);
                                                format!(
                                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=escalation_failed, detail={}]\n---END---\n",
                                                    e.to_string().replace("\"", "\\\"")
                                                )
                                            }
                                        }
                                    }
                                    None => {
                                        "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=missing_case_id]\n---END---\n".to_string()
                                    }
                                }
                            }
                            "finalize_case" => {
                                match case_id {
                                    Some(cid) => {
                                        match arbitrage::finalize_case_async(&ctx.adn_store, &ctx.restricted_council, &cid).await {
                                            Ok(final_ruling) => {
                                                info!("[Handler] Case {} finalized", cid);
                                                let peer_count = final_ruling.peer_reviews.len();
                                                format!(
                                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=case_finalized, case_id={}, decision={}, peer_reviews={}]\n---END---\n",
                                                    cid, final_ruling.ruling.decision, peer_count
                                                )
                                            }
                                            Err(e) => {
                                                error!("[Handler] Failed to finalize case: {}", e);
                                                format!(
                                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=finalization_failed, detail={}]\n---END---\n",
                                                    e.to_string().replace("\"", "\\\"")
                                                )
                                            }
                                        }
                                    }
                                    None => {
                                        "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=missing_case_id]\n---END---\n".to_string()
                                    }
                                }
                            }
                            _ => {
                                "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=arbitrage_rejected, reason=unknown_action]\n---END---\n".to_string()
                            }
                        };

                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // B-2: purpose=agent_register (Couche 7, enregistrement dynamique)
                    // — reutilise sig_check deja calcule en STEP 2a (pas de double
                    // verification). Bootstrap assume: la signature prouve seulement
                    // "je possede cette cle privee", pas "je suis deja connu" -- pas de
                    // PKI/CA, cohérent avec le modele de confiance mono-operateur deja
                    // en place (RestrictedCouncil).
                    //
                    // Item #1 de la liste des choses a faire (2026-09-04): AVANT ce
                    // fix, un ré-enregistrement avec une NOUVELLE clé publique passait
                    // sur simple auto-signature -- celle-ci prouve seulement "je
                    // possède cette nouvelle clé", jamais "je suis le même agent que
                    // celui déjà enregistré sous ce nom". N'importe qui connaissant
                    // juste le NOM d'un agent déjà enregistré pouvait donc voler son
                    // identité en soumettant son propre `agent_register`. Corrigé:
                    // quand le nom est déjà enregistré avec une clé DIFFÉRENTE de la
                    // nouvelle, `INTENT_PAYLOAD.rotation_signature` (signature du même
                    // message avec l'ANCIENNE clé privée, voir
                    // signing::check_rotation_signature) devient obligatoire. Un
                    // premier enregistrement (nom inconnu) ou un ré-enregistrement
                    // avec la MÊME clé (rafraîchir capabilities/trust_score) ne
                    // change pas de comportement -- aucune régression sur le bootstrap
                    // ni sur les smoke-tests existants.
                    if payload.intent.get("purpose").map(String::as_str) == Some("agent_register") {
                        let name = payload.intent.get("name").cloned().unwrap_or_default();
                        let public_key = payload.meta.get("public_key").cloned();
                        let capabilities: Vec<String> = payload.intent.get("capabilities")
                            .map(|c| c.split(';').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
                            .unwrap_or_default();
                        // FIX 2026-10-28 (session Olivier, meme audit que F5 juste
                        // au-dessus) : `trust_score` est self-declare par l'agent qui
                        // s'enregistre, et jusqu'ici stocke TEL QUEL dans AgentCard,
                        // sans aucune borne -- alors que le MEME concept porte deja un
                        // `CHECK (agent_trust_score_at_time >= 0.0 AND <= 1.0)` SQL
                        // ailleurs dans ce depot (adn_store.rs:376, adn_sigma_audit_log),
                        // confirmant que [0,1] est bien l'invariant voulu, juste absent
                        // ici. Tant que `AgentRegistry::route()` (max par trust_score)
                        // n'influencait rien d'observable (F5, juste au-dessus dans ce
                        // meme fichier), cette absence de borne etait cosmetique. Le fix
                        // de F5 la rend reelle: `receiver=` de l'accuse de reception
                        // suit maintenant VRAIMENT route() -- sans ce clamp, n'importe
                        // quel agent pourrait s'auto-enregistrer avec trust_score=999999
                        // et capturer tout le routage "communication" (confirme en
                        // direct, examples/trust_score_poisoning_test.rs, AVANT ce
                        // clamp). `.clamp()` plutot qu'un rejet: une valeur hors bornes
                        // est un signal de mauvaise foi ou d'erreur de calibration chez
                        // l'expediteur, pas une raison de casser un enregistrement
                        // par ailleurs legitime (meme politique "jamais de rejet pour un
                        // signal de qualite" que le reste de ce pipeline).
                        let trust_score: f64 = payload.intent.get("trust_score")
                            .and_then(|s| s.parse::<f64>().ok())
                            .unwrap_or(0.5)
                            .clamp(0.0, 1.0);

                        let response = if name.is_empty() || public_key.is_none() {
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=agent_register_rejected, reason=missing_name_or_public_key]\n---END---\n".to_string()
                        } else {
                            // Identite d'entreprise OIDC (2026-11-25, oidc.rs) : avec
                            // AMTHE_OIDC_ISSUER, l'enregistrement exige un jeton d'identite
                            // du fournisseur dont le nom est celui de l'agent.
                            // Federation (2026-11-25, federation.rs) : un agent d'un serveur
                            // pair s'enregistre sous <pair>.<agent> avec l'attestation signee
                            // de ce pair ; un agent local ne peut pas prendre ce nom.
                            let fed_peers = super::federation::peers();
                            let federation: Option<Result<(String, i64), &'static str>> = if fed_peers.is_empty() {
                                None
                            } else if let Some(issuer) = payload.intent.get("federation_issuer") {
                                let get = |k: &str| payload.intent.get(k).map(String::as_str).unwrap_or("");
                                let a = super::federation::Assertion {
                                    issuer, agent: get("federation_agent"), public_key: get("federation_public_key"),
                                    issued_at: get("federation_issued_at").parse().unwrap_or(0),
                                    expires_at: get("federation_expires_at").parse().unwrap_or(0),
                                    signature: get("federation_signature"),
                                };
                                Some(super::federation::verify(&a, &name, public_key.as_deref().unwrap_or(""), &fed_peers, chrono::Utc::now().timestamp())
                                    .map(|exp| (issuer.clone(), exp)))
                            } else if super::federation::reserved_by_peer(&name, &fed_peers).is_some() {
                                Some(Err("federation_name_reserved"))
                            } else {
                                None
                            };
                            let federated_ok = matches!(federation, Some(Ok(_)));
                            let oidc_rejection = match (super::oidc::OidcConfig::from_env(), &sig_check) {
                                _ if federated_ok => None,
                                (_, SignatureCheck::Valid) if matches!(federation, Some(Err(_))) => federation.as_ref().and_then(|f| f.as_ref().err().copied()),
                                (Some(cfg), SignatureCheck::Valid) => match payload.intent.get("oidc_token") {
                                    None => Some("oidc_token_required"),
                                    Some(t) => match cfg.jwks().await {
                                        Ok(jwks) => super::oidc::verify(t, &name, public_key.as_deref().unwrap_or(""), &cfg, &jwks, chrono::Utc::now().timestamp()).err(),
                                        Err(e) => Some(e),
                                    },
                                },
                                _ => None,
                            };
                            match &sig_check {
                                SignatureCheck::Valid if oidc_rejection.is_some() => {
                                    let reason = oidc_rejection.unwrap_or("oidc");
                                    error!("[Handler] agent_register rejected for '{}': {}", name, reason);
                                    format!(
                                        "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=agent_register_rejected, reason={reason}]\n---END---\n"
                                    )
                                }
                                SignatureCheck::Valid => {
                                    let existing_pubkey = {
                                        let reg = ctx.agent_registry.read().await;  // agent_register: lookup existant, lecture seule
                                        reg.agents.iter().find(|a| a.name == name).and_then(|a| a.public_key.clone())
                                    };
                                    let is_rotation = matches!(&existing_pubkey, Some(old) if Some(old) != public_key.as_ref());
                                    // Cle actuelle revoquee (2026-11-25) : la preuve de
                                    // rotation signee par l'ancienne cle ne vaut plus rien
                                    // (un voleur l'a aussi). La nouvelle cle passe seulement
                                    // si un auteur de politique l'a inscrite (key_enroll).
                                    let existing_revoked = match existing_pubkey.as_deref() {
                                        Some(k) => ctx.adn_store.lock().await.is_key_revoked(k).unwrap_or(true),
                                        None => false,
                                    };
                                    let rotation_rejection: Option<(&'static str, String)> = if federated_ok {
                                        // Le pair fait autorite sur la cle de ses agents.
                                        None
                                    } else if existing_revoked {
                                        let enrolled = match public_key.as_deref() {
                                            Some(k) => ctx.adn_store.lock().await.take_enrollment(&name, k).unwrap_or(false),
                                            None => false,
                                        };
                                        if enrolled {
                                            None
                                        } else {
                                            Some(("key_revoked_enrollment_required", "the registered key of this name is revoked -- a policy author must enroll the new key (purpose=key_enroll)".to_string()))
                                        }
                                    } else if existing_pubkey.is_none() {
                                        // Nom neuf (2026-12-03, registration_limit.rs) : borne
                                        // par IP et plafond total, contre les inscriptions en masse.
                                        let registered = ctx.agent_registry.read().await.agents.len();
                                        super::registration_limit::admit_new_name(registered).err()
                                    } else if !is_rotation {
                                        None
                                    } else if let Some(old_pubkey) = existing_pubkey.as_ref() {
                                        match signing::check_rotation_signature(&payload, old_pubkey) {
                                            SignatureCheck::Valid => None,
                                            SignatureCheck::NotPresent => Some(("rotation_proof_required", "name already registered with a different public_key -- rotation_signature (signed with the OLD private key) is required".to_string())),
                                            SignatureCheck::Invalid(detail) => Some(("rotation_proof_invalid", detail)),
                                        }
                                    } else {
                                        None
                                    };

                                    if let Some((reason, detail)) = rotation_rejection {
                                        error!("[Handler] agent_register rejected for '{}': {} ({})", name, reason, detail);
                                        format!(
                                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=agent_register_rejected, reason={}, detail={}]\n---END---\n",
                                            reason, detail
                                        )
                                    } else {
                                        let card = AgentCard {
                                            name: name.clone(),
                                            version: payload.meta.get("encoder").cloned().unwrap_or_else(|| "unknown".to_string()),
                                            capabilities,
                                            trust_score,
                                            public_key: public_key.clone(),
                                        };
                                        // Persiste AVANT le register() en memoire (meme ordre
                                        // que le reste du pipeline: ecrire au disque avant de
                                        // refleter en memoire) -- fix 2026-10-29 de la faille
                                        // de continuite d'identite trouvee par l'audit du 15
                                        // octobre (voir adn_store.rs::save_agent): sans ca, le
                                        // registre redemarrait toujours vide et le premier
                                        // client a se reenregistrer sous un nom apres un
                                        // restart en devenait le proprietaire, cle publique y
                                        // comprise, sans preuve de rotation puisque plus rien
                                        // n'existait contre quoi verifier. Avertissement seul
                                        // en cas d'echec (meme politique que les autres writes
                                        // "best effort" vers adn_store dans ce handler) --
                                        // l'enregistrement en memoire reste la source de
                                        // verite pour la session en cours.
                                        if let Err(e) = ctx.adn_store.lock().await.save_agent(
                                            &card.name,
                                            &card.version,
                                            &card.capabilities,
                                            card.trust_score,
                                            card.public_key.as_deref(),
                                            chrono::Utc::now().timestamp(),
                                        ) {
                                            error!("[Handler] agent_register: echec persistance de '{}': {}", name, e);
                                        }
                                        if let Some(Ok((issuer, exp))) = &federation {
                                            if let Err(e) = ctx.adn_store.lock().await.set_federated(&name, issuer, *exp) {
                                                error!("[Handler] set_federated failed: {}", e);
                                            }
                                        }
                                        ctx.agent_registry.write().await.register(card);  // agent_register: écriture
                                        if is_rotation {
                                            info!("[Handler] agent_register: '{}' -- key rotation proven, key updated (trust_score={})", name, trust_score);
                                        } else {
                                            info!("[Handler] agent_register: '{}' registered/updated (trust_score={})", name, trust_score);
                                        }
                                        // Couche 9 (2026-10-01): notifie l'orchestrateur deontique
                                        // APRES l'ecriture reelle dans le registre -- couche
                                        // d'observation/audit, pas une garde (voir le commentaire
                                        // sur `ServerContext.deontic`).
                                        let _ = ctx.deontic.emit_event(DeonticEvent::AgentRegister {
                                            agent_id: name.clone(),
                                            agent_name: name.clone(),
                                            public_key: public_key.clone().unwrap_or_default(),
                                            timestamp: chrono::Utc::now(),
                                        }).await;
                                        format!(
                                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\nINTENT_PAYLOAD [purpose=agent_register_ack, name={}]\n---END---\n",
                                            name
                                        )
                                    }
                                }
                                SignatureCheck::Invalid(detail) => {
                                    error!("[Handler] agent_register rejected for '{}': invalid signature ({})", name, detail);
                                    format!(
                                        "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=agent_register_rejected, reason=signature_invalid, detail={}]\n---END---\n",
                                        detail
                                    )
                                }
                                SignatureCheck::NotPresent => {
                                    error!("[Handler] agent_register rejected for '{}': missing signature (self-signature required)", name);
                                    "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=agent_register_rejected, reason=self_signature_required]\n---END---\n".to_string()
                                }
                            }
                        };

                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // Quorum (Layer 2, BFT multi-agent) -- 2026-10-01, voir
                    // server/quorum_wire.rs pour la portee v1 assumee (membre =
                    // agent enregistre avec public_key, pas de deuxieme
                    // signature, pas de round/timeout automatique). Reutilise
                    // sig_check deja calcule en STEP 2a, meme patron court-
                    // circuit que council_decision/agent_register ci-dessus.
                    if payload.intent.get("purpose").map(String::as_str) == Some("quorum_propose") {
                        let response = super::quorum_wire::handle_quorum_propose(&payload, &ctx, &sig_check).await;
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }
                    if payload.intent.get("purpose").map(String::as_str) == Some("quorum_vote") {
                        let response = super::quorum_wire::handle_quorum_vote(&payload, &ctx, &sig_check).await;
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }
                    if payload.intent.get("purpose").map(String::as_str) == Some("quorum_circuit_breaker") {
                        let response = super::quorum_wire::handle_quorum_circuit_breaker(&payload, &ctx, &sig_check).await;
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // Deplace AVANT l'inscription dans la chaine d'audit (2026-11-20) :
                    // avant, un message rejete par strict_deontic_history etait
                    // quand meme inscrit dans la chaine (et persiste) puis rejete --
                    // l'historique d'audit contenait des messages refuses. Constate
                    // via la verification d'integrite au demarrage (maillon sans
                    // message stocke). deontic_audit reste disponible plus bas.
                    // STEP 3c-deontic: Audit deontique HISTORIQUE (Couche 8, 2026-09-04)
                    // — meme principe que STEP 3c ci-dessus (charger seulement ce dont
                    // on se sert), mais pour les relations portant `modality`. Verifie
                    // les MUST/MUST_NOT du payload courant contre TOUT ce qui a ete
                    // persiste par des payloads PRECEDENTS (potentiellement d'autres
                    // agents) — une contradiction Axiome D qui s'etale sur plusieurs
                    // requetes, invisible a la verification intra-payload bloquante
                    // (server/validator.rs::validate_deontic_constraints, STEP 2).
                    // INFORMATIF SEULEMENT, comme la coherence factuelle ci-dessus:
                    // jamais de rejet, une contradiction a travers l'historique peut
                    // etre un vrai desaccord entre agents/moments, pas une erreur de
                    // protocole (contrairement a se contredire dans le meme souffle).
                    let deontic_history = {
                        let store = ctx.adn_store.lock().await;
                        store.deontic_relations_history().unwrap_or_else(|e| {
                            error!("[Handler] adn_store.deontic_relations_history failed: {}", e);
                            Vec::new()
                        })
                    };
                    let deontic_audit = execution_lab::check_deontic_consistency_with_history(&payload.relations, &deontic_history);
                    if !deontic_audit.consistent {
                        warn!(
                            "[Handler] Deontic audit: {} Axiom D violation(s) detected against history",
                            deontic_audit.violations.len()
                        );
                        for v in &deontic_audit.violations {
                            warn!(
                                "[Handler] Violation: ({}) {} {} vs ({}) {} {}",
                                v.required_by, v.subject, v.object, v.forbidden_by, v.subject, v.object
                            );
                        }
                    }

                    // STEP 3c-quinquies: rejet dur OPT-IN de l'audit deontique
                    // cross-history (2026-10-30, question ouverte depuis
                    // l'audit du 28/29 octobre -- cf. commentaire STEP 3c
                    // ci-dessus). Par design assume, une contradiction qui
                    // s'etale sur plusieurs payloads reste INFORMATIVE par
                    // defaut (DEONTIC_AUDIT seul, jamais de rejet): un desaccord
                    // historique entre agents n'est pas forcement une erreur de
                    // protocole. Mais certains domaines (finance, securite) ont
                    // besoin de l'inverse -- qu'une contradiction avec
                    // l'historique devienne bloquante. Plutot que de changer le
                    // comportement par defaut (ce qui casserait la semantique
                    // documentee et les tests existants bases dessus), l'appelant
                    // opte in explicitement via
                    // INTENT_PAYLOAD[strict_deontic_history=true]. Champ absent
                    // ou != "true"/"1" => comportement inchange (informatif
                    // seulement, teste depuis le 2026-09-04).
                    let strict_deontic_history = matches!(
                        payload.intent.get("strict_deontic_history").map(String::as_str),
                        Some("true") | Some("1")
                    );
                    if strict_deontic_history && !deontic_audit.consistent {
                        let errors: String = deontic_audit
                            .violations
                            .iter()
                            .enumerate()
                            .map(|(idx, v)| {
                                format!(
                                    "E107H[{idx}]: {} {} contredit l'historique (requis par {}, interdit par {})",
                                    v.subject, v.object, v.required_by, v.forbidden_by
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("; ");
                        warn!(
                            "[Handler] strict_deontic_history=true: rejet dur de {} violation(s) cross-history",
                            deontic_audit.violations.len()
                        );
                        let response = format!(
                            "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=error]\nINTENT_PAYLOAD [purpose=validation_error, errors={}]\n---END---\n",
                            errors
                        );
                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        continue;
                    }

                    // AUDIT: le serveur (orchestrateur) calcule le vrai SHA-256.
                    // L'agent envoie PARENT_HASH=root; on le remplace ici.
                    let (entry, is_replay) = { ctx.chain.lock().await.append_with_replay_flag(&payload) };

                    // Persistance de la chaine (Couche 5/8, cable live le
                    // 2026-09-04). Sans cet appel, `chain.append()` ci-dessus
                    // reste PUREMENT en memoire et un redemarrage du serveur
                    // romprait silencieusement la continuite seq/parent_hash,
                    // alors meme que adn_store.put() (plus bas) persiste deja
                    // le payload avec ce meme hash. Echec loggue, jamais
                    // bloquant -- meme politique que le reste du pipeline de
                    // stockage (adn_store.put/put_relations ci-dessous).
                    // Depuis la fusion du 2026-09-04 (ex server/audit_store.rs,
                    // deuxieme Connection SQLite vers le meme fichier), cet
                    // appel passe par adn_store -- une seule Connection, un
                    // seul verrou. adn_store n'est tenu nulle part ailleurs a
                    // ce point du pipeline, donc pas de double-lock ici.
                    if let Err(e) = ctx.adn_store.lock().await.save_audit_entry(&entry) {
                        error!("[Handler] adn_store.save_audit_entry failed (chain persistence): {}", e);
                    }

                    // STEP 3: Extract routing info
                    let receiver = payload.intent.get("receiver").cloned().unwrap_or_else(|| "unknown".to_string());
                    let purpose = payload.intent.get("purpose").cloned().unwrap_or_else(|| "unknown".to_string());

                    debug!("[Handler] Routing to: {} (purpose: {})", receiver, purpose);

                    // STEP 3b: Verification factuelle (Couche 3a) — pour chaque RELATION
                    // du payload, on interroge Wikidata via kb_verify::KbVerifier.
                    // Le module cesse ici d'etre un exemple isole et devient une
                    // capacite reelle du serveur en cours d'execution.
                    //
                    // Trouvaille mineure de l'audit multi-angle (2026-09-03): cette
                    // boucle attendait chaque appel SPARQL sortant SEQUENTIELLEMENT
                    // (.await un par un) -- un payload avec N relations bloquait la
                    // connexion (et retenait potentiellement des locks pris plus loin
                    // dans le pipeline) pendant N fois la latence reseau vers Wikidata,
                    // sans aucune borne sur N. Fix: les verifications sont lancees en
                    // parallele (tokio::task::JoinSet, deja disponible via la dependance
                    // tokio "full" existante -- pas de nouvelle dependance necessaire),
                    // et on borne explicitement le nombre de relations verifiees par
                    // payload (MAX_RELATIONS_TO_VERIFY) pour eviter qu'un payload avec
                    // des centaines de RELATION ne devienne un vecteur de déni de
                    // service par amplification de requetes sortantes.
                    const MAX_RELATIONS_TO_VERIFY: usize = 50;
                    let relations_to_verify: Vec<(usize, String, String, String)> = payload.relations.iter()
                        .enumerate()
                        .filter_map(|(idx, relation)| {
                            // Elements d'arbre (tree=<id>) et engagements tree_commit
                            // (2026-11-23) : des identifiants LOCAUX (c1, c1.0,
                            // commandes_nov), sans sens dans une base de connaissances
                            // publique. Les envoyer a Wikidata ne verifiait rien et
                            // coutait une requete sortante par ligne de l'arbre.
                            if relation.contains_key("tree") || matches!(relation.get("type").map(String::as_str), Some("tree_commit" | "entity")) {
                                return None;
                            }
                            let subject = relation.get("subject").cloned()?;
                            let predicate = relation.get("type").cloned()?;
                            let object = relation.get("object").cloned()?;
                            Some((idx, subject, predicate, object))
                        })
                        .take(MAX_RELATIONS_TO_VERIFY)
                        .collect();
                    if payload.relations.len() > MAX_RELATIONS_TO_VERIFY {
                        warn!(
                            "[Handler] {} relations in payload, KB verification limited to first {}",
                            payload.relations.len(), MAX_RELATIONS_TO_VERIFY
                        );
                    }

                    // Budget mur-a-mur par relation (2026-09-05, trouvaille en direct sur
                    // une vraie machine utilisateur): `verify_relation` peut declencher
                    // jusqu'a `max_expansions` (40) appels SPARQL sequentiels lors d'une
                    // expansion de chaine transitive (`find_property_chain`), chacun avec
                    // son propre timeout de 15s -- sur un reseau lent/instable vers
                    // Wikidata (confirme en direct: erreurs `network_error` intermittentes
                    // sur la meme machine), la latence totale d'UNE SEULE relation a
                    // largement depasse le timeout socket du client Python
                    // (`amthe_client.py`, 15s), provoquant un TimeoutError cote client alors
                    // que le serveur avait deja repondu avec succes quelques secondes plus
                    // tard (log serveur: "Response sent" + "Connection closed" bien apres
                    // le timeout du client). Cette couche (3a) est documentee comme
                    // PUREMENT INFORMATIVE -- elle n'a jamais pu rejeter ni modifier le
                    // statut d'un payload (deja valide et persiste en adn_store avant
                    // d'atteindre ce bloc) -- donc la couper court sur un budget global est
                    // sans risque de correction, seulement une degradation "unproven" au
                    // lieu d'une reponse tardive. KB_VERIFICATION_WALL_CLOCK_BUDGET choisi
                    // nettement sous le timeout client (15s) pour laisser une vraie marge
                    // de securite plutot que de deplacer le probleme d'un cran.
                    const KB_VERIFICATION_WALL_CLOCK_BUDGET: std::time::Duration = std::time::Duration::from_secs(8);

                    let mut verify_tasks = tokio::task::JoinSet::new();
                    for (idx, subject, predicate, object) in relations_to_verify {
                        let kb_verifier = ctx.kb_verifier.clone();
                        verify_tasks.spawn(async move {
                            debug!("[Handler] Verifying relation: {} {} {}", subject, predicate, object);
                            let result = match tokio::time::timeout(
                                KB_VERIFICATION_WALL_CLOCK_BUDGET,
                                kb_verifier.verify_relation(&subject, &predicate, &object, "fr", 4, 40),
                            ).await {
                                Ok(result) => result,
                                Err(_) => {
                                    warn!(
                                        "[Handler] KB verification interrupted after {:?} (wall-clock budget exceeded, Wikidata network slow/unstable) -- treated as unproven, never blocking",
                                        KB_VERIFICATION_WALL_CLOCK_BUDGET
                                    );
                                    crate::kb_verify::VerificationResult {
                                        verified: "unchallenged_unproven".to_string(),
                                        source_url: None,
                                        reason: "kb_verification_wall_clock_timeout_exceeded".to_string(),
                                        subject_qid: None,
                                        object_qid: None,
                                        check_method: None,
                                        chain: None,
                                        property_id: None,
                                    }
                                }
                            };
                            debug!("[Handler] Verification result: {} ({})", result.verified, result.reason);
                            (idx, subject, predicate, object, result)
                        });
                    }

                    let mut verification_results = Vec::new();
                    while let Some(joined) = verify_tasks.join_next().await {
                        match joined {
                            Ok(tuple) => verification_results.push(tuple),
                            Err(e) => error!("[Handler] KB verification task cancelled/panicked: {}", e),
                        }
                    }
                    // Ordre de completion des taches paralleles != ordre du payload --
                    // on retrie par index d'origine pour une reponse deterministe,
                    // stable d'un run a l'autre independamment de la latence reseau.
                    verification_results.sort_by_key(|(idx, ..)| *idx);

                    // STEP 3b-verdict: Pont KB verification -> calibration sigma (Couche 5).
                    // Avant ce pont, kb_verifier.verify_relation() etait "PUREMENT
                    // INFORMATIVE" (voir commentaire STEP 3b ci-dessus) et
                    // sigma_calibrator.observe_verdict() n'etait JAMAIS appele en
                    // production (confirme par grep sur tout src/) -- le calibrateur
                    // EWMA restait fige a 0.5 (neutre) pour tous les agents, quelle
                    // que soit leur historique reel de veracite. Les deux systemes
                    // (verification factuelle Wikidata et calibration de confiance)
                    // existaient cote a cote sans jamais se parler.
                    //
                    // Limite honnete assumee ici: VerificationResult::verified n'a
                    // que deux valeurs possibles (src/kb_verify.rs) --
                    // "confirmed_external_source" ou "unchallenged_unproven". Il
                    // n'existe PAS de statut "refuted" -- Wikidata ne dement jamais
                    // activement une relation, il echoue seulement a la confirmer
                    // (absence de propriete, timeout, chaine non trouvee). Traiter
                    // "unchallenged_unproven" comme is_correct=false serait une
                    // fausse deduction (absence de preuve != preuve du faux) et
                    // punirait un agent pour des relations simplement non couvertes
                    // par Wikidata (KB incomplete, pas agent malhonnete). Ce pont
                    // n'alimente donc QUE le signal positif pour l'instant: seule
                    // une confirmation externe fait bouger l'EWMA. Consequence
                    // assumee: un agent qui hallucine des relations non verifiables
                    // (ni confirmees ni refutables) n'est PAS penalise par ce canal
                    // -- seul governance.rs (drift/breaker sur d'autres signaux)
                    // peut encore le detecter. Fermer ce trou necessiterait un vrai
                    // statut "refuted" cote kb_verify.rs (hors scope de ce pont).
                    let verdict_sender = payload.intent.get("sender").cloned();
                    if let Some(sender) = verdict_sender.as_deref().filter(|s| !s.is_empty()) {
                        let confirmed_count = verification_results.iter()
                            .filter(|(.., result)| result.verified == "confirmed_external_source")
                            .count();
                        if confirmed_count > 0 {
                            let mut calibrator = ctx.sigma_calibrator.lock().await;
                            for _ in 0..confirmed_count {
                                calibrator.observe_verdict(sender, true);
                            }
                            debug!(
                                "[Handler] sigma_calibrator: {} verdict(s) positif(s) observe(s) pour sender={} (source=kb_verify confirmed_external_source)",
                                confirmed_count, sender
                            );
                        }
                    }

                    let mut verification_lines = String::new();
                    for (_idx, subject, predicate, object, result) in verification_results {
                        verification_lines.push_str(&format!(
                            "VERIFICATION [subject={}, predicate={}, object={}, verified={}, source={}]\n",
                            subject,
                            predicate,
                            object,
                            result.verified,
                            result.source_url.unwrap_or_else(|| "none".to_string())
                        ));
                    }

                    // STEP 3c: Coherence interne (ExecutionLab, couche 3b partielle) —
                    // verifie les relations DE CE PAYLOAD contre TOUT l'historique de
                    // l'adn_store, pas seulement entre elles. Ce n'est PAS un jugement
                    // de verite empirique (ca, c'est kb_verify) — c'est une verification
                    // de coherence computationnellement checkable, maintenant etendue
                    // au-dela d'un seul payload recu.
                    // Charge seulement les predicats dont ExecutionLab se sert
                    // (WHERE predicate IN (...) au niveau SQL), pas tout
                    // adn_relations -- correction du scan complet a chaque
                    // requete identifie precedemment.
                    let history_relations = {
                        let store = ctx.adn_store.lock().await;
                        store.relations_for_predicates(&execution_lab::relevant_predicates()).unwrap_or_else(|e| {
                            error!("[Handler] adn_store.relations_for_predicates failed: {}", e);
                            Vec::new()
                        })
                    };
                    let consistency = execution_lab::check_consistency_with_history(&payload.relations, &history_relations);
                    let sigma = consistency.sigma_adjustment();
                    info!(
                        "[Handler] ExecutionLab: consistent={} contradictions={} cycles={} temporal_cycles={} implausibilities={} epistemic_contradictions={} -> sigma={}",
                        consistency.consistent, consistency.contradictions.len(), consistency.cycles.len(),
                        consistency.temporal_cycles.len(), consistency.implausibilities.len(),
                        consistency.epistemic_contradictions.len(), sigma
                    );


                    // STEP 3c-ter: EXECUTION_TRACE (2026-09-08, session tripartite
                    // du 22 mai 2026 -- AMTHE_SPEC_v5_0.md §16.6). Genere PAR LE
                    // SERVEUR uniquement (contrairement a GUARDRAIL_REPORT/SCOPE_LOCK,
                    // envoyes par le client et relayes ici) -- resume fidele de ce
                    // qui a REELLEMENT tourne sur CE payload jusqu'a ce point du
                    // handler, jamais un champ invente. Toujours emis quand on
                    // atteint ce point (le payload a deja passe STEP 2, donc
                    // semantic_validation=PASS est toujours vrai ici -- le chemin
                    // FAIL renvoie une reponse validation_error avant meme d'arriver
                    // a ce bloc, cf. la branche "else" de `if validation.valid`
                    // plus bas).
                    //
                    // PORTEE HONNETE, assumee explicitement (identique en esprit a
                    // P2, §16.5) : ce bloc documente ce qui a tourne SUR CE SERVEUR
                    // POUR CE payload precis -- il ne garantit RIEN sur ce qu'un LLM
                    // tiers (emetteur ou recepteur) fait de la reponse ensuite, ni
                    // que le texte libre produit en aval respecte quoi que ce soit
                    // resume ici. `scope=SERVER_LOCAL_THIS_PAYLOAD` n'est pas
                    // decoratif -- c'est la portee reelle et l'unique portee
                    // possible de ce bloc, aucune boucle vers un LLM tiers n'existe
                    // dans ce chemin serveur.
                    let kb_ran = !verification_lines.is_empty();
                    let execution_trace_verdict = if !consistency.consistent
                        || !deontic_audit.consistent
                        || intra_payload_deontic_contradiction
                    {
                        "FLAGGED"
                    } else {
                        "PASS"
                    };
                    let execution_trace_line = format!(
                        "EXECUTION_TRACE [verdict={}, semantic_validation=PASS, kb_verification={}, kb_relations_checked={}, consistency_check={}, deontic_audit={}, scope=SERVER_LOCAL_THIS_PAYLOAD]\n",
                        execution_trace_verdict,
                        if kb_ran { "RUN" } else { "SKIPPED" },
                        verification_lines.lines().count(),
                        if consistency.consistent { "PASS" } else { "FLAGGED" },
                        if deontic_audit.consistent && !intra_payload_deontic_contradiction { "PASS" } else { "FLAGGED" },
                    );

                    // STEP 3c-quater: ERROR_SIGNAL (2026-09-08, meme origine que
                    // EXECUTION_TRACE ci-dessus -- AMTHE_SPEC_v5_0.md §16.6).
                    // Cable directement sur `deontic_audit` (STEP 3c-deontic,
                    // execution_lab::check_deontic_consistency_with_history), deja
                    // calcule ci-dessus pour DEONTIC_AUDIT -- pas de duplication de
                    // logique, ERROR_SIGNAL ajoute seulement le detail PAR
                    // violation (subject/object/required_by/forbidden_by) que
                    // DEONTIC_AUDIT (compte seul) ne donne pas.
                    //
                    // Client `ERROR_SIGNAL [role=REQUEST]` (deja valide en amont --
                    // format seul, E315/E316, `validate_error_signal_request`) :
                    // demande explicite d'un rapport MEME QUAND rien n'est detecte
                    // -- sinon le silence serait ambigu ("rien detecte" vs "jamais
                    // verifie"). Sans requete ET sans violation : silence, meme
                    // convention que DEONTIC_AUDIT/SEMANTIC_WARNING (pas de bruit
                    // sur le trafic normal).
                    //
                    // LIMITE HONNETE assumee (voir AMTHE_SPEC_v5_0.md §16.6 pour le
                    // detail complet) : seule la detection de violation
                    // [NOT]/MUST_NOT (Axiome D) est couverte ici. La divergence de
                    // `sigma=` (FONCTION documentee le 22 mai 2026 pour ce meme
                    // bloc) N'EST PAS implementee -- aucune identite de relation ne
                    // survit au-dela d'un payload dans ce depot (seul le payload
                    // entier a un hash), et `adn_store::relations_for_predicates`
                    // ne recharge que les predicats de `execution_lab::relevant_
                    // predicates()`, qui n'inclut pas les predicats porteurs de
                    // `sigma` (ex. ASSUMES de hypothesis_engine.rs). Cabler ca sans
                    // identite de relation stable serait une correspondance
                    // (subject, predicate, object) fragile et creatrice de faux
                    // positifs -- pas fait ici, documente honnêtement plutot que
                    // bricole.
                    let error_signal_requested = payload.error_signal_request
                        .as_ref()
                        .map(|r| r.get("role").map(String::as_str) == Some("REQUEST"))
                        .unwrap_or(false);
                    let mut error_signal_lines = String::new();
                    if !deontic_audit.violations.is_empty() {
                        for v in &deontic_audit.violations {
                            error_signal_lines.push_str(&format!(
                                "ERROR_SIGNAL [role=REPORT, signal_type=DEONTIC_VIOLATION, status=DETECTED, subject={}, object={}, required_by={}, forbidden_by={}]\n",
                                v.subject, v.object, v.required_by, v.forbidden_by
                            ));
                        }
                    } else if error_signal_requested {
                        error_signal_lines.push_str(
                            "ERROR_SIGNAL [role=REPORT, signal_type=NONE, status=CLEAN]\n"
                        );
                    }

                    // Resume lisible du dilemme pour la notification Telegram — sans
                    // ca, "committer" est un clic aveugle, pas une decision informee.
                    let mut telegram_details = verification_lines.clone();
                    // 2026-11-17 : les contradictions DEONTIQUES avec l'historique
                    // (ex. MUST apres un MUST_NOT sur la meme action) etaient
                    // detectees (DEONTIC_AUDIT) mais absentes de ce resume -- et
                    // donc jamais escaladees vers Obsidian, alors que c'est le cas
                    // le plus grave ("le bot doit effacer la base" apres "ne doit pas").
                    if !deontic_audit.violations.is_empty() {
                        telegram_details.push_str("\nDeontic violations (vs history):\n");
                        for v in &deontic_audit.violations {
                            telegram_details.push_str(&format!(
                                "- {} {}: {} vs {}\n", v.subject, v.object, v.required_by, v.forbidden_by
                            ));
                        }
                    }
                    if !consistency.contradictions.is_empty() {
                        telegram_details.push_str("\nContradictions:\n");
                        for ct in &consistency.contradictions {
                            telegram_details.push_str(&format!(
                                "- {} {}: {} vs {}\n", ct.subject, ct.predicate, ct.object_a, ct.object_b
                            ));
                        }
                    }
                    if !consistency.cycles.is_empty() {
                        telegram_details.push_str("\nCycles:\n");
                        for cy in &consistency.cycles {
                            telegram_details.push_str(&format!("- {}: {}\n", cy.predicate, cy.path.join(" -> ")));
                        }
                    }
                    if !consistency.temporal_cycles.is_empty() {
                        telegram_details.push_str("\nTemporal cycles (E702):\n");
                        for cy in &consistency.temporal_cycles {
                            telegram_details.push_str(&format!("- {}: {}\n", cy.predicate, cy.path.join(" -> ")));
                        }
                    }
                    if !consistency.implausibilities.is_empty() {
                        telegram_details.push_str("\nDomain plausibility (domain_simulator):\n");
                        for im in &consistency.implausibilities {
                            telegram_details.push_str(&format!(
                                "- {} {}={}: {}\n", im.subject, im.predicate, im.value, im.reason
                            ));
                        }
                    }

                    // STEP 3c-bis: Escalade Obsidian (Layer 6, portion reelle) — si
                    // ExecutionLab a detecte une contradiction/cycle, on ecrit une
                    // entree visible directement dans le vault Obsidian de
                    // l'utilisateur, en plus de la notification Telegram.
                    if !consistency.consistent || !deontic_audit.consistent {
                        if let Some(obsidian) = &ctx.obsidian {
                            if let Err(e) = obsidian.escalate(&entry.hash, sigma, &telegram_details) {
                                error!("[Obsidian] Escalation failed: {}", e);
                            } else {
                                info!("[Obsidian] Escalation written to vault (hash={})", entry.hash);
                            }
                        }
                    }

                    // STEP 3d-sigma-prep: Calibration EWMA pre-governance (Couche 5, Double Livre v5.2, 2026-09-15)
                    // Calcul early de server_sigma_effective AVANT décision gouvernance, pour pondérer
                    // l'importance des événements par confiance. Reordering nécessaire: sigma doit
                    // éclairer les décisions de breaker et drift, pas les suivre.
                    let agent_sigma: f64 = payload.meta.get("sigma")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0.5);  // Neutre si absent
                    let sigma_sender = payload.intent.get("sender").cloned().unwrap_or_default();
                    let server_sigma_effective = {
                        ctx.sigma_calibrator.lock().await.compute_effective_sigma(&sigma_sender, agent_sigma)
                    };
                    info!(
                        "[Handler] Sigma calibration (prep): sender={} agent_sigma={:.3} server_sigma_effective={:.3}",
                        sigma_sender, agent_sigma, server_sigma_effective
                    );

                    // STEP 3c-governance: Couche 2 (gouvernance/resilience) — circuit
                    // breaker + drift d'operateur, observation seule (src/governance.rs).
                    // Avant cette etape, la Couche 2 etait completement vide (aucun
                    // circuit breaker, aucune detection de drift n'existait nulle part
                    // dans ce depot). Ce module calcule un etat par expediteur et
                    // l'expose dans la reponse, escalade plus fort via Telegram si un
                    // seuil est franchi, mais NE REJETTE JAMAIS le payload — coherent
                    // avec le seul mecanisme de blocage reel du pipeline (securite/
                    // parse/validation, STEP 0/1/2 ci-dessus): tout le reste
                    // (verification KB, coherence, avertissements d'operateurs
                    // semantiques) est deja purement consultatif.
                    let governance_sender = payload.intent.get("sender").cloned().unwrap_or_else(|| "unknown".to_string());
                    let mut governance_reasons = Vec::new();
                    if !consistency.consistent {
                        governance_reasons.push(crate::governance::EventReason::Inconsistency);
                    }
                    if !semantic_warnings.is_empty() {
                        governance_reasons.push(crate::governance::EventReason::SemanticWarning);
                    }
                    let gov_state = {
                        ctx.governance.lock().await.record(&governance_sender, &governance_reasons, Some(server_sigma_effective))
                    };
                    // Persistance (2026-09-05): meme grain que l'audit trail
                    // (un evenement par payload, via save_audit_entry
                    // plus bas) -- l'etat de gouvernance survivait avant ca
                    // uniquement dans `governance` en memoire, perdu au
                    // redemarrage. `prune_before` supprime dans la meme
                    // requete tout ce qui est deja hors de la plus grande
                    // fenetre glissante (DRIFT_WINDOW), pour que la table ne
                    // grossisse jamais sans limite.
                    let gov_ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let gov_prune_before = gov_ts - crate::governance::DRIFT_WINDOW.as_secs() as i64;
                    if let Err(e) = ctx.adn_store.lock().await.save_governance_event(
                        &governance_sender,
                        gov_ts,
                        !consistency.consistent,
                        !semantic_warnings.is_empty(),
                        gov_prune_before,
                    ) {
                        error!("[Handler] Governance event persist failed: {}", e);
                    }
                    if gov_state.should_alert {
                        if let Err(e) = ctx.adn_store.lock().await.save_governance_alert(&governance_sender, gov_ts) {
                            error!("[Handler] Governance alert persist failed: {}", e);
                        }
                    }
                    // Couche 9 (2026-10-01): notifie l'orchestrateur deontique quand la
                    // Couche 2 signale quelque chose de reel (circuit ouvert ou drift
                    // signale) -- severite grossiere (8 si circuit ouvert, sinon 5),
                    // aucun signal fin de gravite n'existe dans `GovernanceState`. Comme
                    // ailleurs, c'est de l'observation/audit: la Couche 2 elle-meme NE
                    // REJETTE JAMAIS le payload (voir le commentaire plus haut), et cet
                    // evenement ne change pas ce comportement.
                    if gov_state.circuit_open || gov_state.drift_flagged {
                        let severity: u8 = if gov_state.circuit_open { 8 } else { 5 };
                        let breach_type = if gov_state.circuit_open { "circuit_breaker_open" } else { "drift_flagged" };
                        let _ = ctx.deontic.emit_event(DeonticEvent::GovernanceBreach {
                            breach_id: uuid::Uuid::new_v4().to_string(),
                            agent_id: governance_sender.clone(),
                            breach_type: breach_type.to_string(),
                            severity,
                            timestamp: chrono::Utc::now(),
                        }).await;
                    }
                    info!(
                        "[Handler] Governance: sender={} circuit={} breaker_trips={} drift_ratio={:.2} drift_flagged={}",
                        governance_sender,
                        if gov_state.circuit_open { "open" } else { "closed" },
                        gov_state.breaker_trips, gov_state.drift_ratio, gov_state.drift_flagged
                    );
                    let governance_line = format!(
                        "GOVERNANCE [sender={}, circuit={}, breaker_trips={}, drift_ratio={:.2}, drift_flagged={}]\n",
                        governance_sender,
                        if gov_state.circuit_open { "open" } else { "closed" },
                        gov_state.breaker_trips, gov_state.drift_ratio, gov_state.drift_flagged
                    );
                    if gov_state.should_alert {
                        if let Some(telegram) = ctx.telegram.as_ref() {
                            let telegram = telegram.clone();
                            let sender_for_alert = governance_sender.clone();
                            let circuit_open = gov_state.circuit_open;
                            let breaker_trips = gov_state.breaker_trips;
                            let drift_flagged = gov_state.drift_flagged;
                            let drift_ratio = gov_state.drift_ratio;
                            tokio::spawn(async move {
                                let message = format!(
                                    "GOVERNANCE ALERT: sender={} circuit_open={} breaker_trips={} drift_flagged={} drift_ratio={:.2}",
                                    sender_for_alert, circuit_open, breaker_trips, drift_flagged, drift_ratio
                                );
                                if let Err(e) = telegram.send_message(&message).await {
                                    error!("[Telegram] Governance alert failed: {}", e);
                                }
                            });
                        }
                    }

                    // STEP 3d-sigma: Wrapper EvaluatedPayload (Couche 5, Double Livre v5.2, 2026-09-15)
                    // Sigma effectif DEJA calcule en STEP 3d-sigma-prep (avant gouvernance).
                    // Ici: crée EvaluatedPayload (Layer 2 wrapper) avec snapshot gouvernance + verdicts,
                    // sans jamais modifier le payload Layer 1 (immutable, signe, cryptographiquement garanti).

                    // Crée EvaluatedPayload avec snapshot gouvernance (Layer 2 metadata, immuable)
                    let evaluated_payload = {
                        let mut ep = super::evaluated_payload::EvaluatedPayload::new(
                            payload.clone(),
                            entry.hash.clone(),
                            server_sigma_effective,
                            1.0,  // agent_trust_snapshot: on obtient la vraie valeur lors du prochain verdict
                        );

                        // Ajoute snapshot gouvernance (Couche 4 state)
                        if !gov_state.circuit_open || gov_state.breaker_trips > 0 || gov_state.drift_flagged {
                            let gov_snapshot = super::evaluated_payload::GovernanceSnapshot {
                                sender: governance_sender.clone(),
                                breaker_trips: gov_state.breaker_trips,
                                circuit_state: if gov_state.circuit_open { "open".to_string() } else { "closed".to_string() },
                                drift_ratio: gov_state.drift_ratio,
                                drift_flagged: gov_state.drift_flagged,
                                semantic_warnings_count: semantic_warnings.len() as u32,
                            };
                            ep = ep.with_governance_snapshot(gov_snapshot);
                        }

                        // Ajoute parent_hash pour auditabilite
                        ep = ep.with_parent_hash(entry.parent_hash.clone());
                        ep
                    };

                    let sigma_calibration_line = format!(
                        "SIGMA_CALIBRATION [agent_sigma={:.3}, server_sigma_effective={:.3}, agent_trust_snapshot={:.3}]\n",
                        agent_sigma, server_sigma_effective, 1.0
                    );

                    // STEP 3e: Memoire persistante (Couche 5, ADN store) — le payload est
                    // stocke (ASSUMES, non-commite) avec le sigma qu'ExecutionLab vient de
                    // calculer. Rien n'est ancre (committed) ici: aucun RestrictedCouncil
                    // (quorum humain 2/3) n'existe encore pour faire ce commit.
                    // Le Result est capture dans une variable AVANT le if/else pour que
                    // le MutexGuard temporaire de `.lock().await` soit relache a la fin de
                    // cette instruction `let`, PAS a la fin de tout le if/else qui suit.
                    // Bug reel trouve et corrige ici (2026-09-03): avec
                    // `if let Err(e) = adn_store.lock().await.put(...) { } else { ...
                    // adn_store.lock().await.put_relations(...) ... }`, les regles
                    // d'extension de duree de vie des temporaires gardaient le guard du
                    // premier `.lock()` vivant pendant TOUTE la branche else -- le second
                    // `.lock()` sur le meme Mutex (non reentrant) attendait donc un verrou
                    // que la meme tache detenait deja implicitement -> deadlock permanent,
                    // confirme par un test live: la deuxieme requete d'un test en 2 payloads
                    // separes ne progressait plus jamais au-dela de ce point.
                    // conversation_id/turn (2026-10-31): avant ce commit, systematiquement
                    // None/None ici -- `get_primer()`/`load_context()` (Couche 5) existaient
                    // dans adn_store.rs depuis longtemps mais n'avaient jamais ete branches a
                    // ce chemin, donc aucun payload n'avait jamais de conversation_id/turn a
                    // lire, quel que soit ce que le client envoyait. Trouve en testant pour
                    // de vrai l'idee d'un contexte partage entre deux agents a travers
                    // plusieurs messages. Opt-in: un client qui fournit `conversation_id`
                    // dans INTENT_PAYLOAD obtient un `turn` assigne par le SERVEUR (compte
                    // des tours deja stockes pour cet id, 0-indexe) -- le client n'a jamais a
                    // gerer de compteur lui-meme, qui dupliquerait un etat deja tenu ici.
                    let conversation_id = payload.intent.get("conversation_id").cloned();
                    let turn: Option<i64> = match &conversation_id {
                        Some(cid) => match ctx.adn_store.lock().await.count_conversation_turns(cid) {
                            Ok(count) => Some(count),
                            Err(e) => {
                                error!("[Handler] count_conversation_turns failed: {}", e);
                                None
                            }
                        },
                        None => None,
                    };

                    let put_result = ctx.adn_store.lock().await.put(
                        &entry.hash,
                        &raw_payload,
                        payload.meta.get("encoder").map(String::as_str),
                        payload.meta.get("produced_by").map(String::as_str),
                        sigma,
                        Some(&entry.parent_hash),
                        conversation_id.as_deref(),
                        turn,
                    );
                    // Rempli dans la branche succes du put() juste en dessous -- voir
                    // STEP 3e-delta plus loin, declare ici (pas seulement dans le bloc
                    // else) pour rester visible lors de l'assemblage de la reponse plus
                    // bas, meme style que temporal_cycle_line/implausibility_line.
                    let mut adn_delta_line = String::new();
                    // Meme principe, pour le bloc CONVERSATION_CONTEXT (2026-10-31) --
                    // voir le commentaire complet sur `conversation_id`/`turn` plus haut.
                    let mut conversation_context_line = String::new();
                    if let Err(e) = put_result {
                        error!("[Handler] adn_store.put failed: {}", e);
                    } else {
                        info!("[Handler] Stored in adn_store (hash={}, sigma={}, committed=false)", entry.hash, sigma);

                        // CONVERSATION_CONTEXT: n'existe que si CE payload portait
                        // `conversation_id` -- opt-in, meme discipline d'absence
                        // conditionnelle que les autres blocs ci-dessous (pas de bruit
                        // sur le trafic qui n'utilise pas cette fonctionnalite). Les
                        // tours precedents (jusqu'a 5, meme fenetre que get_primer())
                        // sont lus via get_conversation_context -- PAS get_primer(),
                        // qui exige committed=1 et ne trouverait jamais rien ici (voir
                        // sa propre doc). Echec non-fatal: une lecture de contexte
                        // manquee ne doit jamais faire echouer le stockage du payload
                        // Layer 1 lui-meme, meme discipline que put_evaluation/
                        // put_master_compressed ci-dessous.
                        if let (Some(cid), Some(t)) = (&conversation_id, turn) {
                            match ctx.adn_store.lock().await.get_conversation_context(cid, t, 5) {
                                Ok(prior) if !prior.is_empty() => {
                                    let hashes = prior.iter().map(|(h, _, _, _, _)| h.as_str())
                                        .collect::<Vec<_>>().join(";");
                                    let turns = prior.iter().map(|(_, _, _, _, pt)| pt.to_string())
                                        .collect::<Vec<_>>().join(";");
                                    conversation_context_line = format!(
                                        "CONVERSATION_CONTEXT [conversation_id={}, turn={}, prior_turns_included={}, prior_turns={}, prior_hashes={}]\n",
                                        cid, t, prior.len(), turns, hashes
                                    );
                                }
                                Ok(_) => {
                                    // Premier tour de cette conversation (t=0): aucun
                                    // contexte a reconstituer, pas une erreur -- meme
                                    // discipline que load_context sur le genesis.
                                    conversation_context_line = format!(
                                        "CONVERSATION_CONTEXT [conversation_id={}, turn={}, prior_turns_included=0, prior_turns=, prior_hashes=]\n",
                                        cid, t
                                    );
                                }
                                Err(e) => {
                                    error!("[Handler] get_conversation_context failed: {}", e);
                                }
                            }
                        }

                        // STEP 3d-sigma (suite): persiste le wrapper Layer 2 EvaluatedPayload
                        // construit plus haut -- FK sur adn_store(hash), donc APRES que le
                        // put() ci-dessus ait reussi. Avant ce fix, ce wrapper etait calcule
                        // (snapshot gouvernance + sigma effectif) puis jete (`_evaluated_payload`,
                        // jamais consomme). Echec non-fatal: une evaluation manquante ne doit
                        // pas faire echouer le stockage du payload Layer 1 lui-meme.
                        if let Err(e) = ctx.adn_store.lock().await.put_evaluation(&evaluated_payload) {
                            error!("[Handler] adn_store.put_evaluation failed: {}", e);
                        }

                        // Persiste aussi les relations de ce payload pour que les
                        // requetes FUTURES puissent etre verifiees contre elles via
                        // check_consistency_with_history — sans ca, l'historique
                        // recupere plus haut resterait toujours vide.
                        let put_relations_result = ctx.adn_store.lock().await.put_relations(&entry.hash, &payload.relations);
                        if let Err(e) = put_relations_result {
                            error!("[Handler] adn_store.put_relations failed: {}", e);
                        }

                        // Master Compresseur 4-flux (Couche 1, branche ici le 2026-09-29):
                        // compresse defines/relations/uncertainty et persiste le resultat a
                        // cote du payload texte en Couche 5. N'affecte PAS le wire format --
                        // ce que les agents envoient/recoivent sur le TCP reste du texte AMTHE
                        // brut inchange, aucune rupture de compatibilite avec le SDK Python ni
                        // les agents existants. Echec non-fatal, meme raisonnement que
                        // put_evaluation ci-dessus: une compression manquante ne doit jamais
                        // faire echouer le stockage du payload Layer 1.
                        if let Err(e) = ctx.adn_store.lock().await.put_master_compressed(
                            &entry.hash,
                            &payload.defines,
                            &payload.relations,
                            &payload.uncertainty,
                            raw_payload.len(),
                        ) {
                            error!("[Handler] adn_store.put_master_compressed failed: {}", e);
                        }

                        // STEP 3e-delta (Couche 5, 2026-10-01): adn_delta_detector.rs
                        // etait dead code (zero reference externe, meme grep que CASTLE/
                        // quorum/tls/graphify/deontic_orchestration) malgre le README qui
                        // affirmait "delta detection (detect_deltas)" "v5.1 COMPLETE" --
                        // la fonction existait reellement et etait testee
                        // (tests/couche5_persistence_e2e_test.rs l'appelle deja), mais
                        // jamais invoquee depuis le pipeline live. Cable ici: compare
                        // l'entree qu'on vient de stocker (entry.hash) a son parent
                        // direct dans la chaine de hachage (entry.parent_hash). Echoue
                        // silencieusement (pas une erreur) sur le genesis ou le tout
                        // premier message d'une nouvelle chaine, quand le parent n'a
                        // jamais ete .put() dans adn_store -- attendu, pas logue en
                        // erreur. Informatif seulement, meme discipline que
                        // CONSISTENCY/deontic_audit_line plus bas: jamais de rejet, une
                        // ligne ADN_DELTA n'est ajoutee a la reponse que si un
                        // changement reel (severity != NoChange) est detecte.
                        // Replay (hash deja dans la chaine) : `entry` est l'entree
                        // EXISTANTE, son delta contre son parent d'origine a deja ete
                        // rapporte lors du premier envoi -- le re-rapporter
                        // presenterait un renvoi identique comme un changement.
                        if !is_replay {
                            let store = ctx.adn_store.lock().await;
                            match crate::adn_delta_detector::compute_delta_report(&store, &entry.parent_hash, &entry.hash) {
                                Ok(report) if report.conflict_severity != crate::adn_delta_detector::ConflictSeverity::NoChange => {
                                    info!(
                                        "[Handler] ADN delta vs parent: severity={:?} sigma_delta={:.3} payload_changed={}",
                                        report.conflict_severity, report.sigma_delta, report.payload_changed
                                    );
                                    adn_delta_line = crate::adn_delta_detector::format_amthe(&report);
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    debug!("[Handler] adn_delta_detector: pas de delta calculable (genesis/nouvelle chaine probable): {}", e);
                                }
                            }
                        }

                        // STEP 3e: Notification RestrictedCouncil (portee reduite v1) —
                        // pousse un message Telegram plutot que d'attendre que le
                        // membre autorise pense a interroger l'ADN store lui-meme.
                        if let Some(telegram) = ctx.telegram.as_ref() {
                            let telegram = telegram.clone();
                            let hash_for_telegram = entry.hash.clone();
                            let consistent = consistency.consistent;
                            let details_for_telegram = telegram_details.clone();
                            tokio::spawn(async move {
                                if let Err(e) = telegram.send_decision_request(&hash_for_telegram, sigma, consistent, &details_for_telegram).await {
                                    error!("[Telegram] Failed to send decision request: {}", e);
                                }
                            });
                        }
                    }

                    let consistency_line = format!(
                        "CONSISTENCY [consistent={}, contradictions={}, cycles={}, sigma={}]\n",
                        consistency.consistent, consistency.contradictions.len(), consistency.cycles.len(), sigma
                    );
                    // Ligne dediee (comme deontic_audit_line ci-dessous) pour le cycle
                    // temporel (E702, 2026-09-05) -- absente quand aucun cycle temporel
                    // n'est detecte, pas de bruit sur le trafic normal. Code separe de
                    // la ligne CONSISTENCY generique ci-dessus parce qu'un cycle
                    // temporel a un code d'erreur documente (voir AMTHE_SPEC_v5_0.md
                    // §16.4) que les cycles part_of/located_in n'ont pas.
                    let temporal_cycle_line = if consistency.temporal_cycles.is_empty() {
                        String::new()
                    } else {
                        let paths = consistency.temporal_cycles.iter()
                            .map(|cy| cy.path.join(" -> "))
                            .collect::<Vec<_>>()
                            .join("; ");
                        format!(
                            "SEMANTIC_WARNING [detail=E702: temporal cycle detected ({})]\n",
                            paths
                        )
                    };
                    // Ligne dediee pour les implausibilites de domaine
                    // (domain_simulator, 2026-09-08) -- meme principe que
                    // temporal_cycle_line ci-dessus: absente quand rien n'a ete
                    // detecte, pas de bruit sur le trafic normal.
                    let implausibility_line = if consistency.implausibilities.is_empty() {
                        String::new()
                    } else {
                        let details = consistency.implausibilities.iter()
                            .map(|im| format!("{} {}={} ({})", im.subject, im.predicate, im.value, im.reason))
                            .collect::<Vec<_>>()
                            .join("; ");
                        format!(
                            "SEMANTIC_WARNING [detail=domain_simulator: implausible value(s) ({})]\n",
                            details
                        )
                    };
                    // Ligne dediee pour les contradictions epistemiques cross-historique
                    // (E703, 2026-09-23, execution_lab::find_epistemic_contradictions) --
                    // meme principe que temporal_cycle_line/implausibility_line
                    // ci-dessus: absente quand rien n'a ete detecte.
                    let epistemic_contradiction_line = if consistency.epistemic_contradictions.is_empty() {
                        String::new()
                    } else {
                        let details = consistency.epistemic_contradictions.iter()
                            .map(|ec| format!(
                                "{} {}/{} ({})", ec.subject, ec.positive_operator, ec.negative_operator, ec.object
                            ))
                            .collect::<Vec<_>>()
                            .join("; ");
                        format!(
                            "SEMANTIC_WARNING [detail=E703: epistemic contradiction ({})]\n",
                            details
                        )
                    };
                    // Bloc UNCERTAINTY_AUDIT (2026-10-30) -- avant ce commit,
                    // `payload.uncertainty` etait persiste (`put_master_compressed`,
                    // seul usage de ce champ dans tout handler.rs) mais jamais relu
                    // pour produire un effet observable dans la reponse: un payload
                    // avec `ESTIMATED` et le meme payload avec `INFERRED` produisaient
                    // une reponse strictement identique, et `target_relation` n'etait
                    // verifie contre rien nulle part dans le codebase (confirme par
                    // grep) -- deux trouvailles distinctes faites en verifiant un test
                    // propose par GPT (relaye par Olivier) sur si ESTIMATED/INFERRED
                    // sont distingues.
                    //
                    // Regle explicite adoptee ici plutot que de perturber CONSISTENCY/
                    // SIGMA_CALIBRATION sans definir d'abord ce qu'ils sont censes
                    // faire (mise en garde justifiee de GPT dans cette meme discussion):
                    // chaque entree UNCERTAINTY porte un poids de confiance fixe selon
                    // son statut (spec §8), par confiance croissante --
                    // UNKNOWN (0.1) < INFERRED (0.4) < ESTIMATED (0.6) < MEASURED (1.0).
                    // Justification du classement: MEASURED est une observation directe
                    // (confiance maximale); ESTIMATED est un jugement humain/heuristique
                    // sur une quantite reelle (confiance moderee-haute); INFERRED est
                    // deduit d'autres faits et herite leur incertitude (confiance
                    // moderee-basse); UNKNOWN est une absence de connaissance
                    // EXPLICITEMENT declaree -- confiance minimale mais non nulle,
                    // puisque l'annoter reste une information, contrairement a
                    // l'absence totale d'annotation sur une relation.
                    //
                    // `target_relation` est maintenant verifie contre les RELATION
                    // reellement presentes dans CE payload -- ferme le gap "jamais
                    // valide nulle part" trouve plus tot dans cette session: une
                    // reference qui ne correspond a aucun `id` de RELATION est comptee
                    // comme "dangling" plutot que silencieusement ignoree. Absent quand
                    // le payload ne contient aucun bloc UNCERTAINTY -- meme principe
                    // d'absence conditionnelle que les blocs ci-dessus, pas de bruit sur
                    // le trafic qui n'utilise pas cette annotation.
                    //
                    // Dedup par `target_relation` (2026-10-30, meme session, trouve en
                    // testant ce bloc en direct avec Gemini): la toute premiere version
                    // calculait `weighted_confidence` comme une simple moyenne sur
                    // TOUTES les entrees, sans regarder si plusieurs visaient la meme
                    // relation -- ce qui permettait d'empiler N entrees `MEASURED`
                    // (poids 1.0) sur une seule relation pour tirer la moyenne vers le
                    // haut et noyer une incertitude reelle ailleurs dans le meme
                    // payload (verifie en direct: 5 doublons `MEASURED` sur r004 +
                    // 1 `UNKNOWN` legitime + 1 dangling faisait passer la confiance de
                    // 0.25 a 0.79). Rien ne CONSOMME encore `weighted_confidence` pour
                    // une decision reelle (ni GOVERNANCE, ni DEONTIC_AUDIT, ni
                    // CONSISTENCY -- verifie par grep), donc ce n'etait pas exploitable
                    // aujourd'hui, mais la moyenne elle-meme etait fausse dans son
                    // principe et le serait devenu le jour ou un consommateur reel
                    // l'aurait lue. Fix: `weighted_confidence` est calcule sur un
                    // groupe PAR `target_relation` (le poids MIN du groupe -- pas la
                    // moyenne, pas le max -- pour qu'empiler des entrees fortes ne
                    // puisse jamais masquer une seule entree faible sur la meme cible;
                    // la pire annotation gagne toujours). Une entree sans
                    // `target_relation` du tout ne peut se dedupliquer avec rien
                    // (aucune cle commune) et compte seule. `annotated`/`dangling`
                    // restent des comptes BRUTS (toutes les entrees, dangling inclus) --
                    // inchange par rapport a avant, c'est `weighted_confidence` seul qui
                    // etait le calcul a corriger. Nouveau champ `unique_targets` ajoute
                    // pour que ce denominateur reel soit lisible plutot qu'implicite.
                    let uncertainty_audit_line = if payload.uncertainty.is_empty() {
                        String::new()
                    } else {
                        fn confidence_weight(status: &str) -> f64 {
                            match status {
                                "MEASURED" => 1.0,
                                "ESTIMATED" => 0.6,
                                "INFERRED" => 0.4,
                                "UNKNOWN" => 0.1,
                                _ => 0.0,
                            }
                        }
                        let relation_ids: std::collections::HashSet<&str> = payload
                            .relations
                            .iter()
                            .filter_map(|r| r.get("id").map(|s| s.as_str()))
                            .collect();
                        let mut annotated = 0usize;
                        let mut dangling = 0usize;
                        let mut min_weight_by_target: std::collections::HashMap<&str, f64> =
                            std::collections::HashMap::new();
                        let mut unkeyed_weights: Vec<f64> = Vec::new();
                        for u in &payload.uncertainty {
                            let status = u.get("status").map(String::as_str).unwrap_or("");
                            let weight = confidence_weight(status);
                            annotated += 1;
                            match u.get("target_relation") {
                                Some(target) => {
                                    if !relation_ids.contains(target.as_str()) {
                                        dangling += 1;
                                    }
                                    min_weight_by_target
                                        .entry(target.as_str())
                                        .and_modify(|w| {
                                            if weight < *w {
                                                *w = weight;
                                            }
                                        })
                                        .or_insert(weight);
                                }
                                None => unkeyed_weights.push(weight),
                            }
                        }
                        let unique_targets = min_weight_by_target.len() + unkeyed_weights.len();
                        let weighted_confidence = if unique_targets > 0 {
                            let sum: f64 = min_weight_by_target.values().sum::<f64>()
                                + unkeyed_weights.iter().sum::<f64>();
                            sum / unique_targets as f64
                        } else {
                            0.0
                        };
                        format!(
                            "UNCERTAINTY_AUDIT [annotated={}, dangling={}, unique_targets={}, weighted_confidence={:.2}]\n",
                            annotated, dangling, unique_targets, weighted_confidence
                        )
                    };

                    // Absent quand aucune RELATION de ce payload ne porte de `modality`
                    // ET que l'audit contre l'historique est propre -- pas de bruit sur
                    // le trafic factuel normal (l'immense majorite des payloads).
                    // 2026-10-28: inclut desormais aussi le cas intra-payload (E108,
                    // voir intra_payload_deontic_contradiction plus haut) -- avant ce
                    // fix, un MUST_NOT viole dans le MEME payload que son interdiction
                    // ne produisait JAMAIS cette ligne (seul un SEMANTIC_WARNING,
                    // non correle a DEONTIC_AUDIT), alors que c'est le meme Axiome D
                    // que le cas cross-historique ci-dessous, juste observe a une
                    // portee temporelle differente (meme instant vs historique).
                    let deontic_audit_line = if deontic_audit.violations.is_empty() && !intra_payload_deontic_contradiction {
                        String::new()
                    } else {
                        format!(
                            "DEONTIC_AUDIT [consistent=false, violations={}, intra_payload={}]\n",
                            deontic_audit.violations.len(),
                            intra_payload_deontic_contradiction
                        )
                    };

                    // Bloc PERFORMATIVE (2026-09-06, FIPA-ACL): purement informatif,
                    // absent quand `purpose` n'est pas un performatif FIPA reconnu --
                    // meme style d'absence conditionnelle que les blocs ci-dessus, pour
                    // ne pas ajouter de bruit sur le trafic qui n'utilise pas ce
                    // vocabulaire. Ne change RIEN a l'acceptation/au routage du
                    // payload -- voir le commentaire de `is_fipa_performative` dans
                    // semantic.rs pour la justification complete de cet ajout.
                    let performative_line = if is_fipa_performative(&purpose) {
                        format!(
                            "PERFORMATIVE [type={}, recognized=true, relations_attached={}]\n",
                            purpose.to_ascii_uppercase(),
                            payload.relations.len()
                        )
                    } else {
                        String::new()
                    };

                    // Bloc NEGOTIATION (2026-09-06, negociation FIPA minimale) --
                    // transforme le mecanisme PERFORMATIVE ci-dessus de "dormant"
                    // (annotation seule, meme traitement pour PROPOSE et REFUSE) en
                    // "utile et verifiable": ferme la boucle "on sait QUOI a ete
                    // refuse/accepte", qui n'existait pas du tout avant ce commit. Voir
                    // le commentaire complet de `semantic::negotiation_status_for` pour
                    // toute la justification et les limites de portee assumees --
                    // resume ici: le serveur ne GENERE jamais de contre-proposition, il
                    // se contente de retrouver le `purpose` du payload original
                    // reference par `INTENT_PAYLOAD.in_reply_to=<hash>` (nouveau champ
                    // additif, deja lisible sans changement de parser puisque `intent`
                    // est une HashMap generique) dans `audit_trail` (adn_store), pour
                    // que l'agent/LLM client puisse construire sa contre-proposition
                    // avec le contexte exact de ce qui a ete refuse. Absent quand
                    // `purpose` n'est ni REFUSE/REJECT_PROPOSAL ni ACCEPT_PROPOSAL --
                    // meme style d'absence conditionnelle que les autres blocs.
                    let negotiation_line = if let Some(status) = negotiation_status_for(&purpose) {
                        match payload.intent.get("in_reply_to") {
                            Some(in_reply_to) => {
                                match ctx.adn_store.lock().await.get_audit_entry(in_reply_to) {
                                    Ok(Some(original)) => {
                                        let original_purpose_upper = original.purpose.to_ascii_uppercase();
                                        // counter_eligible=true seulement si (a) c'est bien
                                        // un refus (pas un accord, qui ne se contre-propose
                                        // pas) ET (b) ce qui a ete refuse etait reellement
                                        // une proposition (PROPOSE/CFP) -- un REFUSE qui
                                        // reference par erreur un payload d'un autre type
                                        // n'ouvre pas droit a une contre-proposition.
                                        let is_a_proposal = matches!(original_purpose_upper.as_str(), "PROPOSE" | "CFP");
                                        let counter_eligible = status == "refused" && is_a_proposal;
                                        format!(
                                            "NEGOTIATION [status={}, original_proposal={}, original_purpose={}, counter_eligible={}]\n",
                                            status, in_reply_to, original_purpose_upper, counter_eligible
                                        )
                                    }
                                    Ok(None) => format!(
                                        "NEGOTIATION [status={}, original_proposal={}, counter_eligible=false, reason=original_not_found]\n",
                                        status, in_reply_to
                                    ),
                                    Err(e) => {
                                        error!("[Handler] NEGOTIATION: audit_trail lookup failed for in_reply_to={}: {}", in_reply_to, e);
                                        format!(
                                            "NEGOTIATION [status={}, original_proposal={}, counter_eligible=false, reason=lookup_error]\n",
                                            status, in_reply_to
                                        )
                                    }
                                }
                            }
                            None => format!(
                                "NEGOTIATION [status={}, original_proposal=none, counter_eligible=false, reason=missing_in_reply_to]\n",
                                status
                            ),
                        }
                    } else {
                        String::new()
                    };

                    // STEP 3-priority: INTENT_PAYLOAD.priority (AMTHE_SPEC_v5_0.md
                    // §6, ligne ~231 -- champ de grammaire officiel depuis la v5.0,
                    // jamais implemente avant ce fix, cf. `grep -rn '"priority"' src/`
                    // vide au 2026-09-06). Format deja rejete en amont si hors enum
                    // (E311, validator.rs) -- ici on ne traite que les valeurs valides
                    // ou l'absence du champ.
                    //
                    // Comportement cable, PORTEE ASSUMEE ET LIMITEE (a documenter
                    // honnetement, pas juste dans ce commentaire -- voir README.md):
                    //   - absent du payload -> AUCUNE ligne PRIORITY dans la reponse,
                    //     RIEN d'autre ne change -- additif pur, zero regression sur
                    //     le trafic existant (qui n'a jamais porte ce champ).
                    //   - priority=critical -> SEULE valeur qui declenche un
                    //     comportement reel: reutilise le meme canal d'escalade
                    //     Telegram deja cable pour les alertes de gouvernance
                    //     (STEP 3c-governance ci-dessus, meme politique best-effort/
                    //     jamais bloquant, meme `tokio::spawn` fire-and-forget) --
                    //     PAS un nouveau mecanisme d'infrastructure. Aucune file
                    //     d'attente/reordonnancement de traitement n'existe dans ce
                    //     serveur (une connexion = une boucle sequentielle, pas de
                    //     scheduler multi-payload) donc "influencer l'ordre de
                    //     traitement" n'etait PAS cablable sans construire cette
                    //     infrastructure -- ecarte deliberement.
                    //   - priority=high|normal|low -> AUCUNE escalade -- seule la
                    //     ligne PRIORITY informative apparait (escalated=false).
                    //     Rien ne distingue high de normal/low cote comportement:
                    //     seul un sous-ensemble (1 valeur sur 4) du champ declenche
                    //     un effet reel, le reste est purement declaratif pour
                    //     l'instant -- limite assumee, pas cachee.
                    let priority = payload.intent.get("priority").cloned();
                    let priority_line = match priority.as_deref() {
                        Some("critical") => {
                            if let Some(telegram) = ctx.telegram.as_ref() {
                                let telegram = telegram.clone();
                                let hash_for_priority = entry.hash.clone();
                                let sender_for_priority = payload.intent.get("sender").cloned().unwrap_or_else(|| "unknown".to_string());
                                tokio::spawn(async move {
                                    let message = format!(
                                        "PRIORITY=CRITICAL: payload {} from '{}' escalated immediately (INTENT_PAYLOAD.priority)",
                                        hash_for_priority, sender_for_priority
                                    );
                                    if let Err(e) = telegram.send_message(&message).await {
                                        error!("[Telegram] Failed to escalate priority=critical: {}", e);
                                    }
                                });
                            }
                            error!("[Handler] priority=critical -- immediate Telegram escalation triggered (hash={})", entry.hash);
                            "PRIORITY [value=critical, escalated=true, channel=telegram]\n".to_string()
                        }
                        Some(v) => format!("PRIORITY [value={}, escalated=false]\n", v),
                        None => String::new(),
                    };

                    // STEP 3f: Relay des GUARDRAIL_REPORT (2026-09-08, session
                    // tripartite du 22 mai 2026 -- voir AMTHE_SPEC_v5_0.md).
                    // Le serveur ne fait ici QUE relayer fidelement ce que le
                    // CLIENT a lui-meme envoye dans ce payload -- il ne peut ni
                    // verifier ni forcer un LLM tiers a produire ou respecter
                    // un GUARDRAIL_REPORT (non resolvable par le format seul,
                    // meme limite que P2 documentee pour SCOPE_LOCK). L'utilite
                    // reelle de ce relai (faire remonter un GUARDRAIL_REPORT
                    // d'un hop a l'autre dans une chaine multi-agent) reste donc
                    // NON VERIFIEE hors de ce depot -- seul le format+relai
                    // sont testes ici.
                    let mut guardrail_report_lines = String::new();
                    for report in &payload.guardrail_reports {
                        guardrail_report_lines.push_str(&format!(
                            "GUARDRAIL_REPORT_RELAYED [status={}, reason={}, blocked_operator={}]\n",
                            report.get("status").map(String::as_str).unwrap_or("unknown"),
                            report.get("reason").map(String::as_str).unwrap_or(""),
                            report.get("blocked_operator").map(String::as_str).unwrap_or(""),
                        ));
                    }

                    // STEP 3g: Confirmation explicite du SCOPE_LOCK actif
                    // (2026-09-08) -- effet OBSERVABLE minimal exige par la
                    // spec du 22 mai : meme sans pouvoir forcer un LLM tiers a
                    // respecter le scope, le serveur confirme au client quel
                    // scope il a bien recu et enregistre pour ce payload.
                    // `drift_warnings` (calcule via semantic_warnings/W607
                    // plus haut) reste la seule verification ADDITIONNELLE
                    // possible -- purement intra-payload, voir
                    // validator::check_scope_lock_drift.
                    let scope_lock_line = match &payload.scope_lock {
                        Some(lock) => format!(
                            "SCOPE_LOCK_ACK [mode={}, allowed_ids={}]\n",
                            lock.get("mode").map(String::as_str).unwrap_or("unknown"),
                            lock.get("allowed_ids").map(String::as_str).unwrap_or(""),
                        ),
                        None => String::new(),
                    };

                    // STEP 4: Try to route to agent — agent_registry est maintenant
                    // Arc<Mutex<_>> (B-1, dynamic registration): le nom est clone HORS
                    // du lock pour ne jamais tenir le MutexGuard pendant le
                    // write_all().await qui suit.
                    let routed_agent_name = {
                        let reg = ctx.agent_registry.read().await;  // routing: lookup agent, lecture seule
                        reg.route("communication").map(|a| a.name.clone())
                    };
                    if let Some(agent_name) = routed_agent_name {
                        info!("[Handler] Found agent: {}", agent_name);

                        // FIX 2026-10-28 (session Olivier, audit live multi-angle) :
                        // `agent_name` (resultat REEL de `reg.route("communication")`,
                        // selection trust-weighted sur le registre) etait calcule et
                        // logue ici, puis jamais utilise dans la reponse reseau
                        // construite juste en dessous -- le champ `receiver=` y
                        // echoait simplement `payload.intent.get("sender")` (l'EXPEDITEUR
                        // original), jamais l'agent route. Confirme en direct (exemple
                        // TCP ad hoc, registre realiste alice/bob) : un agent tiers
                        // enregistre avec un trust_score superieur n'avait AUCUN effet
                        // observable sur `receiver`, quel que soit son score -- toute la
                        // logique de selection de `route()` etait jetee avant d'atteindre
                        // le fil. `sender=` de l'expediteur original reste par ailleurs
                        // disponible dans le bloc GOVERNANCE plus bas (`GOVERNANCE
                        // [sender=...]`), donc cable `receiver` sur le vrai agent route ne
                        // fait perdre aucune information deja presente ailleurs dans la
                        // reponse.
                        let routed_agent_name_for_response = agent_name.clone();

                        // RECU SIGNE (2026-11-25, banc public, modele T2) : pour un
                        // message qui porte `policy_seq`, le serveur signe ce qu'il a
                        // accepte (expediteur, sequence, empreinte des octets
                        // canoniques recus, maillon d'audit). L'auteur verifie ce recu
                        // avec la cle publique du serveur : un faux accuse de reception,
                        // ou le recu d'un message modifie en route, ne passe pas, et il
                        // sait qu'il doit renvoyer sa politique.
                        let receipt_line = match payload.intent.get("policy_seq") {
                            Some(seq) => {
                                use sha2::{Digest, Sha256};
                                let request_hash = format!("sha256:{}", hex::encode(Sha256::digest(super::audit::signing_bytes(&payload))));
                                let msg = receipt_message(&sig_sender, seq, &request_hash, &entry.hash);
                                format!(
                                    "RECEIPT [sender={}, policy_seq={}, request_hash={}, audit_hash={}, signature={}]\n",
                                    sig_sender, seq, request_hash, entry.hash, ctx.server_key.sign_hex(msg.as_bytes())
                                )
                            }
                            None => String::new(),
                        };

                        // STEP 5: Build response
                        let response = format!(
                            "#!AMTHE v5.0.0 MODE=A\n\
                            META [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
                            INTENT_PAYLOAD [purpose=acknowledgement, sender=server, receiver={}{}]\n\
                            RELATION [type=received, subject={}, status=valid]\n\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            {}\
                            AUDIT [hash={}, parent_hash={}, seq={}]\n\
                            ---END---\n",
                            routed_agent_name_for_response,
                            // 2026-12-03 : un message au contenu identique a un message
                            // deja recu n'est PAS stocke une seconde fois (protection
                            // contre le renvoi). Avant, la reponse ne le disait pas : un
                            // auteur qui redeclarait un fait identique a une ancienne
                            // declaration croyait l'avoir change. Les SDK ajoutent
                            // maintenant `msg_id` a chaque message.
                            if is_replay { ", replay=true, stored=false" } else { "" },
                            purpose,
                            verification_lines,
                            consistency_line,
                            temporal_cycle_line,
                            implausibility_line,
                            epistemic_contradiction_line,
                            uncertainty_audit_line,
                            deontic_audit_line,
                            performative_line,
                            negotiation_line,
                            priority_line,
                            semantic_warning_lines,
                            governance_line,
                            sigma_calibration_line,
                            guardrail_report_lines,
                            scope_lock_line,
                            error_signal_lines,
                            execution_trace_line,
                            adn_delta_line,
                            conversation_context_line,
                            receipt_line,
                            entry.hash,
                            entry.parent_hash,
                            entry.seq
                        );

                        send_response(&mut socket, &response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        info!("[Handler] Response sent successfully");
                    } else {
                        let error_response = "#!AMTHE v5.0.0 MODE=A\nINTENT_PAYLOAD [purpose=error, status=no_agent]\n---END---\n";
                        send_response(&mut socket, error_response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                        error!("[Handler] No agent found for routing");
                    }
                } else {
                    // Validation failed - send error response
                    error!("[Handler] Validation failed: {} errors", validation.errors.len());
                    for err in &validation.errors {
                        error!("[Handler] Validation error: {} - {}", err.code, err.message);
                    }
                    
                    let error_msg = validation.errors.iter()
                        .map(|e| format!("{}: {}", e.code, e.message))
                        .collect::<Vec<_>>()
                        .join("; ");
                    
                    let error_response = format!(
                        "#!AMTHE v5.0.0 MODE=A\n\
                        META [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                        INTENT_PAYLOAD [purpose=validation_error, errors={}]\n\
                        ---END---\n",
                        error_msg.replace("\"", "\\\"")
                    );
                    
                    send_response(&mut socket, &error_response, &ctx, want_compressed_response, want_castle_response, &mut castle_parser).await?;
                }
            }
            Err(e) => {
                // Parse failed - send parse error
                error!("[Handler] Parse failed: {}", e);
                error!("[Handler] Full parse error details (for debugging): {:?}", e);

                // Trouvaille mineure de l'audit multi-angle (2026-09-03): les variantes
                // ParseError::InvalidFormat/MalformedBlock embarquent des fragments du
                // payload BRUT envoye par le client (potentiellement adversarial). Les
                // reinjecter tels quels dans le champ `details=` de la reponse wire
                // permettait a un client malveillant de casser le format wire de la
                // reponse elle-meme (ex: un fragment contenant `]` ou `,`). On classe
                // desormais l'erreur par variante (categorie sure, sans le contenu brut)
                // plutot que de renvoyer e.to_string() -- le detail complet reste loggé
                // cote serveur ci-dessus pour le debug.
                let details = match &e {
                    parser::ParseError::MissingHashbang => "missing_hashbang",
                    // Categorie fixe (jamais le contenu brut) : dit a l'IA cliente
                    // que c'est sa premiere ligne qui est en cause (2026-11-20).
                    parser::ParseError::InvalidFormat(m) if m.starts_with("malformed_header") => "malformed_header",
                    // Memes categories fixes pour les refus du 2026-11-26.
                    parser::ParseError::InvalidFormat(m) if m.starts_with("unrecognized_line") => "unrecognized_line",
                    parser::ParseError::InvalidFormat(m) if m.starts_with("invalid_sigma") => "invalid_sigma",
                    parser::ParseError::InvalidFormat(_) => "invalid_format",
                    parser::ParseError::MissingEndMarker => "missing_end_marker",
                    parser::ParseError::MalformedBlock(_) => "malformed_block",
                };

                let error_response = format!(
                    "#!AMTHE v5.0.0 MODE=A\n\
                    META [encoder=AmtheNativeServer, produced_by=Server, status=error]\n\
                    INTENT_PAYLOAD [purpose=parse_error, details={}]\n\
                    ---END---\n",
                    details
                );
                
                socket.write_all(error_response.as_bytes()).await?;
            }
        }
    }
}

/// Une preuve a usage unique deja retenue par une AUTRE demande (2026-12-10).
/// Une premiere demande dont le recu dit `failed` la libere. Rend le type.
/// Le rapport d'audit des approbateurs (2026-12-09). Des indices, pas des
/// preuves : un humain independant les lit. Seuils (`AMTHE_AUDIT_FAST_SECS`,
/// 30 par defaut ; `AMTHE_AUDIT_WORK_HOURS`, `7-19` en UTC par defaut) :
///   - `test_failed` : un piege a recu la mauvaise reponse ;
///   - `fast` : 3 oui ou plus en moins de FAST secondes apres la demande ;
///   - `always_yes` : 10 votes ou plus, aucun non ;
///   - `off_hours` : 3 votes ou plus hors des heures de travail ;
///   - une paire qui approuve 3 fois ou plus les memes demandes (`PAIR`).
fn audit_report_text(auditor: &str, votes: &[crate::adn_store::ApprovalVoteRow]) -> String {
    use std::collections::BTreeMap;
    let fast_secs: i64 = std::env::var("AMTHE_AUDIT_FAST_SECS").ok().and_then(|v| v.trim().parse().ok()).filter(|v| *v > 0).unwrap_or(30);
    let (h0, h1): (u32, u32) = std::env::var("AMTHE_AUDIT_WORK_HOURS").ok()
        .and_then(|v| v.split_once('-').and_then(|(a, b)| Some((a.trim().parse().ok()?, b.trim().parse().ok()?))))
        .filter(|(a, b): &(u32, u32)| a < b && *b <= 24).unwrap_or((7, 19));
    #[derive(Default)]
    struct Stat { votes: usize, yes: usize, fast: usize, off: usize, tests: usize, failed: usize, delays: Vec<i64> }
    let mut by: BTreeMap<&str, Stat> = BTreeMap::new();
    let mut yes_by_approval: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut lines = String::new();
    for (id, who, yes, at, requested_at, action, amount, test, expected) in votes {
        let st = by.entry(who.as_str()).or_default();
        let delay = (at - requested_at).max(0);
        st.votes += 1;
        st.delays.push(delay);
        if *yes {
            st.yes += 1;
            if delay < fast_secs { st.fast += 1; }
            if !test { yes_by_approval.entry(id.as_str()).or_default().push(who.as_str()); }
        }
        let hour = chrono::DateTime::from_timestamp(*at, 0).map(|t| chrono::Timelike::hour(&t)).unwrap_or(12);
        if hour < h0 || hour >= h1 { st.off += 1; }
        let result = test.then(|| {
            st.tests += 1;
            let ok = (expected.as_deref() == Some("approve")) == *yes;
            if !ok { st.failed += 1; }
            if ok { "passed" } else { "failed" }
        });
        lines.push_str(&format!(
            "VOTE [approval_id={id}, approver={}, vote={}, at={at}, after_secs={delay}, action={}{}, test={}{}]\n",
            wire_name(Some(who)), if *yes { "yes" } else { "no" }, wire_name(Some(action)),
            amount.as_deref().map(|a| format!(", amount={a}")).unwrap_or_default(), test,
            result.map(|r| format!(", test_result={r}")).unwrap_or_default()));
    }
    let mut out = format!(
        "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=AmtheNativeServer, produced_by=Server, status=processed]\n\
         INTENT_PAYLOAD [purpose=audit_report, sender=server, receiver={auditor}, approvers={}, votes={}, fast_secs={fast_secs}, work_hours={h0}-{h1}]\n",
        by.len(), votes.len());
    for (who, st) in &by {
        let mut d = st.delays.clone();
        d.sort_unstable();
        let median = d.get(d.len() / 2).copied().unwrap_or(0);
        let mut flags: Vec<&str> = Vec::new();
        if st.failed > 0 { flags.push("test_failed"); }
        if st.fast >= 3 { flags.push("fast"); }
        if st.votes >= 10 && st.yes == st.votes { flags.push("always_yes"); }
        if st.off >= 3 { flags.push("off_hours"); }
        out.push_str(&format!(
            "APPROVER [name={}, votes={}, yes={}, no={}, median_secs={median}, fast={}, off_hours={}, tests={}, tests_failed={}, flags={}]\n",
            wire_name(Some(who)), st.votes, st.yes, st.votes - st.yes, st.fast, st.off, st.tests, st.failed,
            if flags.is_empty() { "none".to_string() } else { flags.join("+") }));
    }
    let mut pairs: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for voters in yes_by_approval.values() {
        for (i, a) in voters.iter().enumerate() {
            for b in &voters[i + 1..] {
                let key = if a < b { (*a, *b) } else { (*b, *a) };
                *pairs.entry(key).or_default() += 1;
            }
        }
    }
    for ((a, b), n) in pairs.into_iter().filter(|(_, n)| *n >= 3) {
        out.push_str(&format!("PAIR [a={}, b={}, together={n}]\n", wire_name(Some(a)), wire_name(Some(b))));
    }
    out.push_str(&lines);
    out.push_str("---END---\n");
    out
}

/// Tire au hasard `n` approbateurs (2026-12-09) parmi les agents enregistres
/// qui sont approbateurs, ni le demandeur, ni un auditeur, et dont la cle
/// n'est pas revoquee. Moins de candidats que `n` : tous ceux qui restent.
fn pick_approvers(store: &crate::adn_store::AdnStore, approvals: &super::approval::ApprovalPolicy, requester: &str, n: i64) -> Vec<String> {
    use rand::seq::SliceRandom;
    let mut pool: Vec<String> = store.load_agents().unwrap_or_default().into_iter()
        .filter(|(name, _, _, _, key)| name != requester && approvals.is_approver(name) && !approvals.auditors.iter().any(|p| {
            p.strip_suffix('*').map_or(p == name, |pre| name.starts_with(pre))
        }) && key.as_deref().is_some_and(|k| !store.is_key_revoked(k).unwrap_or(true)))
        .map(|(name, ..)| name).collect();
    pool.shuffle(&mut rand::rngs::OsRng);
    pool.truncate(n.max(1) as usize);
    pool
}

fn evidence_conflict(store: &crate::adn_store::AdnStore, used: &[super::evidence::Used], agent: &str, request_id: &str) -> Option<String> {
    used.iter().filter(|(_, _, reusable)| !reusable).find_map(|(k, i, _)| match store.evidence_binding(k, i) {
        Ok(None) => None,
        Ok(Some((a, r))) if a == agent && r == request_id => None,
        // Liberee seulement par un echec recu, et sans recu `ok` ni `unknown`.
        Ok(Some((a, r))) => match (store.receipt_for_request(&a, &r), store.has_failed_receipt(&a, &r)) {
            (Ok(None), Ok(true)) => None,
            _ => Some(k.clone()),
        },
        Err(e) => { error!("[Handler] evidence_binding failed: {}", e); Some(k.clone()) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handler_module_compiles() {
        // Just verify the module compiles
        // Real testing requires async runtime
    }

    // ── find_message_end (fix reassemblage TCP, audit multi-angle 2026-09-03) ──

    #[test]
    fn test_find_message_end_none_when_marker_absent() {
        assert_eq!(find_message_end(b"#!AMTHE v5.0.0 MODE=A\nMETA [x=y]"), None);
    }

    #[test]
    fn test_find_message_end_splits_exactly_after_marker_and_newline() {
        let buf = b"#!AMTHE v5.0.0 MODE=A\nMETA [x=y]\n---END---\nRESTE";
        let end = find_message_end(buf).expect("marker present");
        let (message, rest) = buf.split_at(end);
        assert!(message.ends_with(b"---END---\n"));
        assert_eq!(rest, b"RESTE");
    }

    #[test]
    fn test_find_message_end_handles_marker_split_across_two_reads() {
        // Simule exactement le cas qui cassait avant ce fix: le marker de fin
        // (ou tout le reste du message) arrive dans un DEUXIEME appel read().
        // Avant: chaque read() etait traite comme un message complet isole ->
        // le premier fragment (sans ---END---) declenchait un
        // ParseError::MissingEndMarker trompeur, meme si le payload etait
        // parfaitement valide et juste segmente par le transport TCP.
        let mut accumulated: Vec<u8> = b"#!AMTHE v5.0.0 MODE=A\nMETA [x=y]\n---EN".to_vec();
        assert_eq!(find_message_end(&accumulated), None, "message incomplet, pas encore de ---END---");

        accumulated.extend_from_slice(b"D---\n");
        let end = find_message_end(&accumulated).expect("le marker complet est maintenant present");
        let complete: Vec<u8> = accumulated.drain(..end).collect();
        assert!(String::from_utf8(complete).unwrap().contains("---END---"));
        assert!(accumulated.is_empty(), "rien ne doit rester apres un message unique complet");
    }

    #[test]
    fn test_find_message_end_leaves_pipelined_second_message_intact() {
        // Deux payloads dans le meme flux TCP (pipelining) : seul le premier
        // doit etre extrait, le second doit rester intact dans l'accumulateur.
        let mut accumulated: Vec<u8> =
            b"#!AMTHE v5.0.0 MODE=A\nMETA [a=1]\n---END---\n#!AMTHE v5.0.0 MODE=A\nMETA [b=2]\n---END---\n".to_vec();
        let end = find_message_end(&accumulated).unwrap();
        let first: Vec<u8> = accumulated.drain(..end).collect();
        assert_eq!(String::from_utf8(first).unwrap(), "#!AMTHE v5.0.0 MODE=A\nMETA [a=1]\n---END---\n");
        assert_eq!(
            String::from_utf8(accumulated.clone()).unwrap(),
            "#!AMTHE v5.0.0 MODE=A\nMETA [b=2]\n---END---\n"
        );
    }
}

