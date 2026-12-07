//! Couche 5c: REST API Server for Audit Trail Access
//! Provides HTTP endpoints for ADN store audit trail querying via axum
//! Runs alongside TCP server on separate port (default 8000)

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Router, Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Mutex;
use crate::adn_store::AdnStore;
use std::collections::HashMap;
use crate::server::audit;
use crate::server::graphify_server::GraphifyExporter;
use crate::server::deontic_orchestration::DeonticOrchestrator;
use crate::server::wai::DictionaryRegistry;
use crate::calibration::SigmaCalibrator;

/// Audit entry for API response
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ApiAuditEntry {
    pub seq: u64,
    pub hash: String,
    pub parent_hash: String,
    pub sender: String,
    pub receiver: String,
    pub purpose: String,
}

/// Case information for API response
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ApiCaseInfo {
    pub case_id: String,
    pub initiator: String,
    pub subject: String,
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Council log entry for API response
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ApiCouncilLogEntry {
    pub id: i64,
    pub hash: String,
    pub action: String,
    pub by_whom: String,
    pub note: Option<String>,
    pub timestamp: i64,
}

/// Ruling information for API response
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ApiRulingInfo {
    pub ruling_id: String,
    pub ruling_text: String,
    pub decided_by: String,
    pub status: String,
    pub created_at: i64,
}

/// Complete audit trail response for a case
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AuditTrailResponse {
    pub case_info: Option<ApiCaseInfo>,
    pub audit_entries: Vec<ApiAuditEntry>,
    pub council_logs: Vec<ApiCouncilLogEntry>,
    pub ruling_info: Option<ApiRulingInfo>,
    pub total_entries: usize,
}

/// Query filter parameters
///
/// `hash` ajoute le 2026-10-30 avec l'implementation reelle de cette route
/// (voir `AdnStore::query_audit_trail`) -- c'est le champ qui manquait pour
/// retrouver un message ordinaire par le hash qu'il recoit dans son propre
/// bloc `AUDIT [hash=...]`, le besoin precis qui a expose que cette route
/// etait un stub. `action` reste accepte dans la requete (retro-
/// compatibilite du contrat d'URL) mais n'a pas de colonne correspondante
/// dans `audit_trail` -- aucune donnee reelle ne le remplit, voir le
/// commentaire au-dessus de `query_audit_trail`.
#[derive(Debug, Deserialize)]
pub struct AuditQueryParams {
    pub hash: Option<String>,
    pub start_date: Option<i64>,
    pub end_date: Option<i64>,
    pub entity: Option<String>,
    pub action: Option<String>,
    pub purpose: Option<String>,
    pub limit: Option<usize>,
}

/// Audit query response
#[derive(Debug, Serialize, Deserialize)]
pub struct AuditQueryResponse {
    pub results: Vec<serde_json::Value>,
    pub total_count: usize,
    pub query_params: serde_json::Value,
}

/// Health check response
#[derive(Debug, Serialize, Deserialize)]
pub struct HealthCheckResponse {
    pub status: String,
    pub timestamp: String,
    pub database: HealthCheckDatabaseInfo,
}

/// Database info for health check
#[derive(Debug, Serialize, Deserialize)]
pub struct HealthCheckDatabaseInfo {
    pub connected: bool,
    pub audit_trail_entries: u64,
}

/// Statistics response
#[derive(Debug, Serialize, Deserialize)]
pub struct StatsResponse {
    pub total_entries: u64,
    pub total_cases: u64,
    pub timestamp: String,
}

/// API state containing shared ADN store
///
/// `chain` ajoute le 2026-10-01: route `/graphify/*` (Couche 6, voir
/// `graphify_server.rs`), trouve dead-code par le meme grep que CASTLE/
/// quorum/tls -- a la difference de tls.rs, c'etait un module REEL
/// (construit un graphe de noeuds/arcs depuis la chaine d'audit, deja
/// teste en isolation) simplement jamais appele: `pub mod graphify_server;`
/// seul, aucune route REST, malgre le README qui affirmait depuis un
/// certain temps "GET /graphify/export" "v5.1 COMPLETE" -- affirmation
/// fausse avant ce commit, corrigee ici (voir README).
/// `deontic` ajoute le 2026-10-01: route `/deontic/*` (Couche 9, voir
/// `deontic_orchestration.rs`) -- meme histoire que `chain`/graphify
/// ci-dessus: module reel (15 tests d'integration passent), trouve dead
/// code, jamais construit nulle part avant ce commit, malgre le README qui
/// affirmait "v5.1 COMPLETE". Expose ici en lecture seule (executions +
/// nombre de regles) pour verification live -- `DeonticOrchestrator` est
/// deja `Clone`-free (methodes `&self` async derriere des `Mutex`
/// internes), donc un seul `Arc` partage suffit, pas de `Mutex` externe
/// necessaire ici contrairement a `chain`/`adn_store`.
/// `wai_registry`/`sigma_calibrator` ajoutes le 2026-10-01: routes
/// `/wai/*` et `/calibration/*`, meme histoire que `chain`/`deontic`
/// ci-dessus -- trouvailles de l'audit "pub fn jamais appelees": les deux
/// etaient deja construits et partages sur `ServerContext` (voir
/// `server/mod.rs`), mais rien ne les lisait jamais apres construction.
/// `wai_registry` est deja un `Arc<DictionaryRegistry>` sans `Mutex`
/// interne (lecture seule une fois demarre, un seul writer a l'init) --
/// partage direct. `sigma_calibrator` est deja `Arc<Mutex<...>>` sur le
/// contexte, reutilise tel quel.
#[derive(Clone)]
pub struct ApiState {
    pub adn_store: Arc<Mutex<AdnStore>>,
    pub chain: Arc<Mutex<audit::HashChain>>,
    pub deontic: Arc<DeonticOrchestrator>,
    pub wai_registry: Arc<DictionaryRegistry>,
    pub sigma_calibrator: Arc<Mutex<SigmaCalibrator>>,
}

/// Health check endpoint
async fn health_check(State(state): State<ApiState>) -> impl IntoResponse {
    let adn_store = state.adn_store.lock().await;
    match adn_store.stats() {
        Ok(stats) => {
            let response = json!({
                "status": "healthy",
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "database": {
                    "connected": true,
                    "audit_trail_entries": stats.total
                }
            });
            (StatusCode::OK, Json(response))
        }
        Err(e) => {
            let response = json!({
                "status": "error",
                "error": format!("Database error: {}", e)
            });
            (StatusCode::SERVICE_UNAVAILABLE, Json(response))
        }
    }
}

/// Get audit trail for a specific case
async fn get_audit_trail(
    State(state): State<ApiState>,
    Path(case_id): Path<String>,
) -> impl IntoResponse {
    let adn_store = state.adn_store.lock().await;

    // Query arbitrage case
    match adn_store.get_arbitrage_case(&case_id) {
        Ok(Some(case)) => {
            let case_info = ApiCaseInfo {
                case_id: case.case_id.clone(),
                initiator: case.initiator.clone(),
                subject: case.subject.clone(),
                status: case.status.clone(),
                created_at: case.created_at,
                updated_at: case.updated_at,
            };

            // Query council logs for this case
            let council_logs = match adn_store.council_log_for(&case_id) {
                Ok(logs) => logs
                    .iter()
                    .map(|log| ApiCouncilLogEntry {
                        id: log.id,
                        hash: log.hash.clone(),
                        action: log.action.clone(),
                        by_whom: log.by_whom.clone(),
                        note: log.note.clone(),
                        timestamp: log.timestamp,
                    })
                    .collect(),
                Err(_) => Vec::new(),
            };

            let response = json!({
                "case_info": case_info,
                "audit_entries": [],
                "council_logs": council_logs,
                "ruling_info": null,
                "total_entries": council_logs.len()
            });

            (StatusCode::OK, Json(response))
        }
        Ok(None) => {
            let response = json!({
                "error": format!("Case {} not found", case_id)
            });
            (StatusCode::NOT_FOUND, Json(response))
        }
        Err(e) => {
            let response = json!({
                "error": format!("Database error: {}", e)
            });
            (StatusCode::INTERNAL_SERVER_ERROR, Json(response))
        }
    }
}

/// Query audit trail with filters
///
/// Avant le 2026-10-30 cette route retournait `results: [], total_count: 0`
/// codes en dur peu importe les parametres -- trouve en cherchant comment
/// retrouver un message ordinaire par son hash AUDIT (voir
/// `AdnStore::query_audit_trail` pour le detail de l'implementation et
/// pourquoi `/audit/{case_id}` ne pouvait pas repondre a ce besoin).
async fn query_audit_trail(
    State(state): State<ApiState>,
    Query(params): Query<AuditQueryParams>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(100).min(1000);
    let adn_store = state.adn_store.lock().await;

    match adn_store.query_audit_trail(
        params.hash.as_deref(),
        params.start_date,
        params.end_date,
        params.entity.as_deref(),
        params.purpose.as_deref(),
        limit as i64,
    ) {
        Ok(entries) => {
            let results: Vec<ApiAuditEntry> = entries
                .into_iter()
                .map(|e| ApiAuditEntry {
                    seq: e.seq,
                    hash: e.hash,
                    parent_hash: e.parent_hash,
                    sender: e.sender,
                    receiver: e.receiver,
                    purpose: e.purpose,
                })
                .collect();
            let total_count = results.len();
            let response = json!({
                "results": results,
                "total_count": total_count,
                "query_params": {
                    "hash": params.hash,
                    "start_date": params.start_date,
                    "end_date": params.end_date,
                    "entity": params.entity,
                    "action": params.action,
                    "purpose": params.purpose,
                    "limit": limit
                }
            });
            (StatusCode::OK, Json(response))
        }
        Err(e) => {
            let response = json!({
                "error": format!("Database error: {}", e)
            });
            (StatusCode::INTERNAL_SERVER_ERROR, Json(response))
        }
    }
}

/// Get audit statistics
async fn get_stats(State(state): State<ApiState>) -> impl IntoResponse {
    let adn_store = state.adn_store.lock().await;

    match adn_store.stats() {
        Ok(stats) => {
            let response = json!({
                "total_entries": stats.total,
                "committed_entries": stats.committed,
                "pending_entries": stats.pending,
                "timestamp": chrono::Utc::now().to_rfc3339()
            });
            (StatusCode::OK, Json(response))
        }
        Err(e) => {
            let response = json!({
                "error": format!("Database error: {}", e)
            });
            (StatusCode::INTERNAL_SERVER_ERROR, Json(response))
        }
    }
}

/// Relations persistees + date de leur message, pour `build_with_content`
/// (2026-11-17). Erreur de lecture -> graphe sans contenu plutot qu'une 500 :
/// la partie "qui parle a qui" reste servie.
async fn graph_rows(state: &ApiState) -> Vec<crate::adn_store::GraphRelationRow> {
    state.adn_store.lock().await.graph_relations().unwrap_or_else(|e| {
        eprintln!("[REST] graph_relations failed: {}", e);
        Vec::new()
    })
}

/// Entrees de `build_with_crypto` (2026-11-20) : relations, provenance
/// cryptographique revérifiee et cles enregistrees des agents. Erreur de
/// lecture -> partie vide plutot qu'une 500.
async fn graph_inputs(state: &ApiState) -> (
    Vec<crate::adn_store::GraphRelationRow>,
    HashMap<String, (String, Option<String>)>,
    HashMap<String, String>,
) {
    let rows = graph_rows(state).await;
    let store = state.adn_store.lock().await;
    let prov = store.crypto_provenance().unwrap_or_else(|e| {
        eprintln!("[REST] crypto_provenance failed: {}", e);
        HashMap::new()
    });
    let keys = store.load_agents().map(|agents| {
        agents.into_iter().filter_map(|(name, _, _, _, key)| key.map(|k| (name, k))).collect()
    }).unwrap_or_default();
    (rows, prov, keys)
}

/// `GET /graphify/export` -- construit et retourne le graphe complet
/// (noeuds agents + entrees d'audit, arcs sends_to/responds_to) depuis la
/// chaine d'audit COURANTE. Clone la chaine (`HashChain: Clone`, voir
/// `audit.rs`) pendant la duree du verrou plutot que de retenir le lock
/// pendant toute la construction du `GraphifyPayload` -- cette derniere
/// n'a besoin d'aucun etat partage apres le snapshot.
async fn graphify_export(State(state): State<ApiState>) -> impl IntoResponse {
    let chain_snapshot = { state.chain.lock().await.clone() };
    let exporter = GraphifyExporter::new(chain_snapshot);
    let payload = { let (rows, prov, keys) = graph_inputs(&state).await; exporter.build_with_crypto(&rows, &prov, &keys) };
    Json(payload)
}

/// `GET /graphify/stats` -- complement naturel de `/graphify/export`
/// (comptes de noeuds/arcs par type) -- construit le meme graphe puis
/// delegue a `GraphifyExporter::get_graph_stats`, deja teste en isolation
/// mais jusqu'ici jamais appele depuis une route reelle.
async fn graphify_stats(State(state): State<ApiState>) -> impl IntoResponse {
    let chain_snapshot = { state.chain.lock().await.clone() };
    let exporter = GraphifyExporter::new(chain_snapshot);
    let payload = { let (rows, prov, keys) = graph_inputs(&state).await; exporter.build_with_crypto(&rows, &prov, &keys) };
    let stats = exporter.get_graph_stats(&payload);
    Json(stats)
}

/// `GET /deontic/executions` -- historique des executions de regles
/// deontiques (Couche 9) accumulees depuis le demarrage du serveur (en
/// memoire seulement, voir `DeonticOrchestrator` -- aucune persistance
/// SQLite pour l'instant, limite honnete a documenter comme pour le reste
/// de cette couche).
async fn deontic_executions(State(state): State<ApiState>) -> impl IntoResponse {
    let executions = state.deontic.get_executions().await;
    let rules_count = state.deontic.rules_count().await;
    Json(json!({
        "rules_count": rules_count,
        "execution_count": executions.len(),
        "executions": executions,
    }))
}

/// Query params partages par les routes de requete Graphify.
#[derive(Debug, Deserialize)]
pub struct GraphifyQueryParams {
    pub node_type: Option<String>,
    pub edge_type: Option<String>,
    pub q: Option<String>,
    pub start: Option<String>,
    pub depth: Option<usize>,
}

/// `GET /graphify/filter?node_type=...&edge_type=...` -- filtre le graphe
/// courant par type de noeud et/ou d'arc. Trouvaille de l'audit "pub fn
/// jamais appelees" (2026-10-01): `filter_nodes_by_type`/
/// `filter_edges_by_type` existaient depuis la creation de ce module mais
/// n'avaient aucune route -- seuls `/export` et `/stats` l'etaient.
async fn graphify_filter(State(state): State<ApiState>, Query(params): Query<GraphifyQueryParams>) -> impl IntoResponse {
    let chain_snapshot = { state.chain.lock().await.clone() };
    let exporter = GraphifyExporter::new(chain_snapshot);
    let payload = { let (rows, prov, keys) = graph_inputs(&state).await; exporter.build_with_crypto(&rows, &prov, &keys) };

    let nodes = params.node_type.as_deref().map(|t| exporter.filter_nodes_by_type(&payload, t));
    let edges = params.edge_type.as_deref().map(|t| exporter.filter_edges_by_type(&payload, t));

    Json(json!({
        "nodes": nodes.unwrap_or_default(),
        "edges": edges.unwrap_or_default(),
    }))
}

/// `GET /graphify/search?q=...` -- recherche texte sur label/id/metadata
/// des noeuds. Meme trouvaille: `search_nodes` jamais appelee avant ce
/// commit.
async fn graphify_search(State(state): State<ApiState>, Query(params): Query<GraphifyQueryParams>) -> impl IntoResponse {
    let chain_snapshot = { state.chain.lock().await.clone() };
    let exporter = GraphifyExporter::new(chain_snapshot);
    let payload = { let (rows, prov, keys) = graph_inputs(&state).await; exporter.build_with_crypto(&rows, &prov, &keys) };

    match params.q {
        Some(q) => Json(json!({ "nodes": exporter.search_nodes(&payload, &q) })).into_response(),
        None => (StatusCode::BAD_REQUEST, Json(json!({ "error": "missing query param 'q'" }))).into_response(),
    }
}

/// `GET /graphify/traverse?start=<node_id>&depth=<n>` -- sous-graphe
/// atteignable depuis `start` en au plus `depth` sauts (BFS). Meme
/// trouvaille: `traverse_graph` jamais appelee avant ce commit.
async fn graphify_traverse(State(state): State<ApiState>, Query(params): Query<GraphifyQueryParams>) -> impl IntoResponse {
    let chain_snapshot = { state.chain.lock().await.clone() };
    let exporter = GraphifyExporter::new(chain_snapshot);
    let payload = { let (rows, prov, keys) = graph_inputs(&state).await; exporter.build_with_crypto(&rows, &prov, &keys) };

    match params.start {
        Some(start) => {
            let depth = params.depth.unwrap_or(2);
            Json(exporter.traverse_graph(&payload, &start, depth)).into_response()
        }
        None => (StatusCode::BAD_REQUEST, Json(json!({ "error": "missing query param 'start'" }))).into_response(),
    }
}

/// `GET /wai/dictionaries` -- liste les versions de dictionnaire WAI
/// enregistrees (resume: hash, timestamp, nb symboles, taille). Trouvaille
/// de l'audit "pub fn jamais appelees" (2026-10-01): `wai_registry` est
/// construit au demarrage et une version y est enregistree
/// (`server/mod.rs`), mais rien ne le relisait jamais avant ce commit --
/// `list_versions`/`get_latest`/`stats` existaient sans aucune route.
async fn wai_list_dictionaries(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.wai_registry.list_versions())
}

/// `GET /wai/dictionaries/latest` -- derniere version enregistree
/// (dictionnaire complet, pas seulement le resume).
async fn wai_latest_dictionary(State(state): State<ApiState>) -> impl IntoResponse {
    match state.wai_registry.get_latest() {
        Some(dict) => Json(dict.clone()).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "no dictionary version registered" }))).into_response(),
    }
}

/// `GET /wai/stats` -- statistiques du registre (nb versions, nb symboles
/// total, taille totale).
async fn wai_stats(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.wai_registry.stats())
}

/// `GET /calibration/agents` -- snapshot de toutes les calibrations EWMA
/// par agent (monitoring/debug). Trouvaille de l'audit "pub fn jamais
/// appelees" (2026-10-01): `sigma_calibrator` est deja partage sur
/// `ServerContext` et alimente en continu par le pipeline de validation,
/// mais `get_all_calibrations`/`get_calibration` n'avaient aucune route
/// pour inspecter l'etat accumule depuis l'exterieur.
async fn calibration_all(State(state): State<ApiState>) -> impl IntoResponse {
    let calibrator = state.sigma_calibrator.lock().await;
    Json(calibrator.get_all_calibrations())
}

/// `GET /calibration/agents/:agent_name` -- calibration EWMA d'un agent
/// specifique.
async fn calibration_for_agent(State(state): State<ApiState>, Path(agent_name): Path<String>) -> impl IntoResponse {
    let calibrator = state.sigma_calibrator.lock().await;
    match calibrator.get_calibration(&agent_name) {
        Some(c) => Json(c.clone()).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": format!("no calibration recorded for agent '{}'", agent_name) }))).into_response(),
    }
}

/// Root endpoint
async fn root() -> impl IntoResponse {
    let response = json!({
        "service": "VOIDGUARD Audit Trail Server (Rust)",
        "version": "5.1.0",
        "endpoints": {
            "health": "GET /health",
            "audit_trail": "GET /audit/{case_id}",
            "query_audit": "POST /audit/query",
            "stats": "GET /audit/stats",
            "graphify_export": "GET /graphify/export",
            "graphify_stats": "GET /graphify/stats",
            "graphify_filter": "GET /graphify/filter?node_type=...&edge_type=...",
            "graphify_search": "GET /graphify/search?q=...",
            "graphify_traverse": "GET /graphify/traverse?start=...&depth=...",
            "deontic_executions": "GET /deontic/executions",
            "wai_dictionaries": "GET /wai/dictionaries",
            "wai_latest_dictionary": "GET /wai/dictionaries/latest",
            "wai_stats": "GET /wai/stats",
            "calibration_all": "GET /calibration/agents",
            "calibration_for_agent": "GET /calibration/agents/{agent_name}"
        }
    });

    Json(response)
}

/// `POST /v1/message` (2026-11-25) : entree JSON du serveur, voir
/// `json_gateway.rs`. Le message passe par le listener TCP, donc par le meme
/// traitement que tout message VOIDGUARD (signature, politique, audit).
/// Tableau de bord (2026-11-25, voir dashboard.rs), lecture seule.
async fn dashboard_state(state: &ApiState) -> serde_json::Value {
    let key = std::env::var("VOIDGUARD_SERVER_KEY_PATH").unwrap_or_else(|_| "voidguard_adn.db.server_key".to_string());
    let file = crate::server::emergency::stop_file(Some(std::path::Path::new(&key)));
    let operator = crate::server::emergency::operator_stop(file.as_deref());
    let store = state.adn_store.lock().await;
    crate::server::dashboard::snapshot(&store, operator)
}

async fn dashboard_json(State(state): State<ApiState>) -> impl IntoResponse {
    (StatusCode::OK, Json(dashboard_state(&state).await))
}

async fn dashboard_html(State(state): State<ApiState>) -> impl IntoResponse {
    let v = dashboard_state(&state).await;
    ([(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")], crate::server::dashboard::render_html(&v))
}

/// Copie coherente pour une replique de secours (2026-12-05,
/// `server/replica.rs`). Sous le verrou de la base : la base (`VACUUM INTO`),
/// puis le marqueur signe de la chaine (mis a jour a chaque maillon, sous ce
/// meme verrou) et les passages de relais de cle. Corps : la base ; en-tetes
/// `X-VOIDGUARD-Audit-Marker` et `X-VOIDGUARD-Key-Rotations` (base64). Jeton REST
/// requis, comme toute lecture : la copie contient tout l'historique.
async fn replica_snapshot(State(state): State<ApiState>) -> axum::response::Response {
    use base64::Engine;
    let key = std::env::var("VOIDGUARD_SERVER_KEY_PATH").unwrap_or_else(|_| "voidguard_adn.db.server_key".to_string());
    let key = std::path::PathBuf::from(key);
    let mut name = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut name);
    let tmp = std::env::temp_dir().join(format!("voidguard_snapshot_{}.db", hex::encode(name)));
    let read = |p: std::path::PathBuf| std::fs::read(p).ok();
    let taken = {
        let store = state.adn_store.lock().await;
        store.snapshot_to(&tmp).map(|_| (
            read(crate::server::server_key::audit_since_path(&key)),
            read(crate::server::server_key::rotations_path(&key)),
        ))
    };
    let body = taken.map_err(|e| e.to_string()).and_then(|m| std::fs::read(&tmp).map(|b| (b, m)).map_err(|e| e.to_string()));
    let _ = std::fs::remove_file(&tmp);
    match body {
        Ok((db, (marker, rotations))) => {
            let b64 = |v: Option<Vec<u8>>| v.map(|b| base64::engine::general_purpose::STANDARD.encode(b)).unwrap_or_default();
            let mut resp = (StatusCode::OK, db).into_response();
            let h = resp.headers_mut();
            h.insert(axum::http::header::CONTENT_TYPE, "application/vnd.sqlite3".parse().unwrap());
            h.insert(axum::http::header::CACHE_CONTROL, "no-store".parse().unwrap());
            if let Ok(v) = b64(marker).parse() { h.insert("x-voidguard-audit-marker", v); }
            if let Ok(v) = b64(rotations).parse() { h.insert("x-voidguard-key-rotations", v); }
            resp
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "copie_impossible", "detail": e}))).into_response(),
    }
}

async fn json_message(Json(msg): Json<serde_json::Value>) -> impl IntoResponse {
    use crate::server::json_gateway;
    let wire = match json_gateway::json_to_wire(&msg) {
        Ok(w) => w,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({"error": "message_refuse", "detail": e}))),
    };
    let port = std::env::var("VOIDGUARD_PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(5050u16);
    match json_gateway::relay(&wire, port).await {
        Ok(text) => (StatusCode::OK, Json(json_gateway::wire_to_json(&text))),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({"error": "relais_impossible", "detail": e}))),
    }
}

/// Create and return the REST API router
pub fn create_router(
    adn_store: Arc<Mutex<AdnStore>>,
    chain: Arc<Mutex<audit::HashChain>>,
    deontic: Arc<DeonticOrchestrator>,
    wai_registry: Arc<DictionaryRegistry>,
    sigma_calibrator: Arc<Mutex<SigmaCalibrator>>,
) -> Router {
    let state = ApiState { adn_store, chain, deontic, wai_registry, sigma_calibrator };

    Router::new()
        .route("/", get(root))
        .route("/health", get(health_check))
        .route("/audit/:case_id", get(get_audit_trail))
        .route("/audit/query", post(query_audit_trail))
        .route("/audit/stats", get(get_stats))
        .route("/graphify/export", get(graphify_export))
        .route("/graphify/stats", get(graphify_stats))
        .route("/graphify/filter", get(graphify_filter))
        .route("/graphify/search", get(graphify_search))
        .route("/graphify/traverse", get(graphify_traverse))
        .route("/deontic/executions", get(deontic_executions))
        .route("/wai/dictionaries", get(wai_list_dictionaries))
        .route("/wai/dictionaries/latest", get(wai_latest_dictionary))
        .route("/wai/stats", get(wai_stats))
        .route("/calibration/agents", get(calibration_all))
        .route("/calibration/agents/:agent_name", get(calibration_for_agent))
        .route("/v1/message", post(json_message))
        .route("/v1/dashboard", get(dashboard_html))
        .route("/v1/dashboard.json", get(dashboard_json))
        .route("/v1/replica/snapshot", get(replica_snapshot))
        // Cle publique du serveur en JWKS (2026-12-06, oauth.rs) : pour les API
        // qui verifient le JWT d'acces VOIDGUARD. Publique, comme toute cle publique.
        .route("/.well-known/jwks.json", get(|| async {
            ([(axum::http::header::CACHE_CONTROL, "max-age=300")], Json(super::oauth::jwks()))
        }))
        .with_state(state)
}

/// Jeton d'acces aux routes REST de lecture (2026-12-02, revue d'attaque).
/// Avant, le tableau de bord, le graphe, l'audit et la calibration etaient
/// lisibles sans authentification par tout processus local -- y compris
/// l'agent s'il tourne sur la meme machine. Source : `VOIDGUARD_REST_TOKEN` (32
/// caracteres au moins), sinon le fichier `VOIDGUARD_REST_TOKEN_PATH` (defaut
/// `voidguard_adn.db.rest_token`, a cote de la base), cree au premier demarrage
/// avec 32 octets aleatoires, en mode 0600.
pub fn rest_token() -> Result<String, String> {
    if let Ok(t) = std::env::var("VOIDGUARD_REST_TOKEN") {
        if t.len() < 32 {
            return Err("VOIDGUARD_REST_TOKEN doit faire 32 caracteres au moins".into());
        }
        return Ok(t);
    }
    let path = std::env::var("VOIDGUARD_REST_TOKEN_PATH").unwrap_or_else(|_| "voidguard_adn.db.rest_token".to_string());
    if let Ok(t) = std::fs::read_to_string(&path) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            return Ok(t);
        }
    }
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    let tmp = format!("{path}.tmp");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| format!("{tmp} : {e}"))?;
        f.write_all(token.as_bytes()).map_err(|e| format!("{tmp} : {e}"))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("{path} : {e}"))?;
    Ok(token)
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Valeur du cookie du tableau de bord : derivee du jeton, jamais le jeton
/// lui-meme (un cookie vole ne donne pas acces aux autres routes).
fn dashboard_cookie_value(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(format!("voidguard-dashboard-v1\n{token}").as_bytes()))
}

const DASHBOARD_COOKIE: &str = "voidguard_dashboard";

/// Page servie sans jeton : lit le jeton dans le FRAGMENT de l'URL
/// (`/v1/dashboard#token=...`), que le navigateur n'envoie jamais au serveur
/// ni aux proxys, l'efface de la barre d'adresse et de l'historique, puis
/// l'echange contre un cookie HttpOnly (POST /v1/dashboard/session, Bearer).
const DASHBOARD_LOGIN: &str = r#"<!doctype html><meta charset=utf-8><title>VOIDGUARD</title>
<meta name=referrer content=no-referrer>
<p id=m>Ouvrez <code>/v1/dashboard#token=&lt;jeton&gt;</code> (fichier voidguard_adn.db.rest_token).</p>
<script>
const t = new URLSearchParams(location.hash.slice(1)).get("token");
history.replaceState(null, "", location.pathname);
if (t) fetch("/v1/dashboard/session", {method: "POST", headers: {Authorization: "Bearer " + t}})
  .then(r => r.ok ? location.replace("/v1/dashboard") : (document.getElementById("m").textContent = "Jeton refuse."));
</script>"#;

/// Routes ouvertes : `/v1/message` (chaque message est deja signe et verifie
/// comme sur le port TCP), `/health` et `/`. Toutes les autres demandent le
/// jeton dans `Authorization: Bearer <jeton>`.
///
/// Le tableau de bord, dans un navigateur (2026-12-03) : le jeton n'est plus
/// accepte dans la requete (`?token=`), ou il finissait dans l'historique, les
/// journaux d'un proxy et l'en-tete Referer. Voir `DASHBOARD_LOGIN`.
pub fn require_token(router: Router, token: String) -> Router {
    let token = Arc::new(token);
    let cookie = Arc::new(dashboard_cookie_value(&token));
    router.layer(axum::middleware::from_fn(move |req: axum::extract::Request, next: axum::middleware::Next| {
        let token = token.clone();
        let cookie = cookie.clone();
        async move {
            let path = req.uri().path().to_string();
            if matches!(path.as_str(), "/v1/message" | "/health" | "/" | "/.well-known/jwks.json") {
                return next.run(req).await;
            }
            let bearer = req.headers().get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_string);
            let bearer_ok = bearer.as_deref().is_some_and(|t| same(t.as_bytes(), token.as_bytes()));
            let no_store = [(axum::http::header::CACHE_CONTROL, "no-store"),
                            (axum::http::header::REFERRER_POLICY, "no-referrer")];
            if path == "/v1/dashboard/session" {
                if req.method() != axum::http::Method::POST || !bearer_ok {
                    return (StatusCode::UNAUTHORIZED, Json(json!({"error": "jeton_requis"}))).into_response();
                }
                let set = format!("{DASHBOARD_COOKIE}={}; HttpOnly; SameSite=Strict; Path=/v1/dashboard", cookie);
                return (StatusCode::NO_CONTENT, [(axum::http::header::SET_COOKIE, set)], no_store).into_response();
            }
            if path == "/v1/dashboard" && !bearer_ok {
                let has_cookie = req.headers().get_all(axum::http::header::COOKIE).iter()
                    .filter_map(|v| v.to_str().ok())
                    .flat_map(|v| v.split(';'))
                    .filter_map(|kv| kv.trim().strip_prefix(&format!("{DASHBOARD_COOKIE}=")).map(str::to_string))
                    .any(|v| same(v.as_bytes(), cookie.as_bytes()));
                if !has_cookie {
                    return (StatusCode::OK, [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                            no_store, DASHBOARD_LOGIN).into_response();
                }
                let mut resp = next.run(req).await;
                resp.headers_mut().insert(axum::http::header::CACHE_CONTROL, "no-store".parse().unwrap());
                resp.headers_mut().insert(axum::http::header::REFERRER_POLICY, "no-referrer".parse().unwrap());
                return resp;
            }
            if bearer_ok {
                next.run(req).await
            } else {
                (StatusCode::UNAUTHORIZED, Json(json!({
                    "error": "jeton_requis",
                    "detail": "Authorization: Bearer <jeton> (fichier voidguard_adn.db.rest_token ou VOIDGUARD_REST_TOKEN) ; navigateur : /v1/dashboard#token=<jeton>"
                }))).into_response()
            }
        }
    }))
}

/// Start REST API server on specified port
pub async fn start_rest_api(
    adn_store: Arc<Mutex<AdnStore>>,
    chain: Arc<Mutex<audit::HashChain>>,
    deontic: Arc<DeonticOrchestrator>,
    wai_registry: Arc<DictionaryRegistry>,
    sigma_calibrator: Arc<Mutex<SigmaCalibrator>>,
    host: &str,
    port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let token = rest_token()?;
    let router = require_token(create_router(adn_store, chain, deontic, wai_registry, sigma_calibrator), token);
    let addr_str = format!("{}:{}", host, port);
    let addr: std::net::SocketAddr = addr_str.parse()?;

    eprintln!("✅ REST API server listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        router.into_make_service(),
    )
    .await?;

    Ok(())
}
