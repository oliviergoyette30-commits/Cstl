//! AMTHE-Native Server
//! Agent-to-agent communication natively in AMTHE
//!
//! Architecture:
//! 1. TCP Listener (incoming AMTHE payloads)
//! 2. Parser (validates AMTHE format)
//! 3. Validator (semantic checking)
//! 4. Router (finds destination agent)
//! 5. Audit Trail (immutable SHA-256 record)

pub mod listener;
pub mod connection_limits;
pub mod registration_limit;
pub mod handler;
pub mod quorum;
pub mod quorum_wire;
pub mod action_authorization;
pub mod server_key;
pub mod guard;
pub mod external_decider;
pub mod receipt;
pub mod oauth;
pub mod vault_signer;
pub mod signed_config;
pub mod schema;
pub mod tree_check;
pub mod emergency;
pub mod approval;
pub mod evidence;
pub mod mandate;
pub mod policy_verify;
pub mod policy_expr;
pub mod policy_check;
pub mod dashboard;
pub mod workload_identity;
pub mod oidc;
pub mod federation;
pub mod witness;
pub mod replica;
pub mod embedded;
pub mod otel;
pub mod arbitrage;
pub mod castle;
pub mod castle_wire;
pub mod wai;
pub mod parser;
pub mod validator;
pub mod audit;
pub mod tls;
pub mod rest_api;
pub mod json_gateway;
pub mod deontic_orchestration;
pub mod graphify_server;
pub mod evaluated_payload;
pub mod response_compression;

use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use serde_json;

use crate::agent_discovery::{AgentCard, AgentRegistry};
use crate::kb_verify::KbVerifier;
use crate::adn_store::AdnStore;
use crate::restricted_council::RestrictedCouncil;
use crate::telegram_council::TelegramNotifier;
use crate::obsidian_escalation::ObsidianEscalation;
use crate::governance::GovernanceTracker;
use crate::calibration::SigmaCalibrator;

/// Contexte serveur partagé — regroupe tous les sous-systèmes accessibles
/// par une connexion (registre, chaîne d'audit, ADN store, conseil, etc.)
/// en un seul Arc<ServerContext> plutôt que 9 paramètres séparés.
/// Allége la signature de handle_connection (Couche 7, 2026-09-04).
pub struct ServerContext {
    pub agent_registry: Arc<RwLock<AgentRegistry>>,
    pub chain: Arc<Mutex<audit::HashChain>>,
    pub kb_verifier: Arc<KbVerifier>,
    pub adn_store: Arc<Mutex<AdnStore>>,
    pub restricted_council: Arc<RestrictedCouncil>,
    pub telegram: Option<Arc<TelegramNotifier>>,
    pub obsidian: Option<Arc<ObsidianEscalation>>,
    pub governance: Arc<Mutex<GovernanceTracker>>,
    /// Couche 5 (calibration sigma, Double Livre v5.2) -- EWMA per-agent
    /// pour standardiser sigma entre les backends LLM (Claude/Gemini/Hermes).
    /// Alpha = 0.2 pour adaptation rapide (~50 message effective window).
    pub sigma_calibrator: Arc<Mutex<SigmaCalibrator>>,
    /// Couche 9 (deontic orchestration, 2026-10-01) -- moteur d'evenements +
    /// regles MUST/MUST_NOT/MAY (voir `deontic_orchestration.rs`). Trouve
    /// dead code par le meme grep que CASTLE/quorum/tls/graphify: module
    /// reel (15 tests d'integration passent, `tests/
    /// deontic_orchestration_integration_test.rs`) mais jamais construit ni
    /// appele nulle part avant ce commit, malgre le README qui affirmait
    /// "v5.1 COMPLETE". Cable ici en couche D'OBSERVATION/AUDIT sur le
    /// pipeline d'arbitrage deja reel (`arbitrage.rs`) et de gouvernance
    /// (`governance.rs`) -- PAS en couche de blocage: `emit_event` est
    /// appele APRES que l'action sous-jacente (enregistrement d'agent,
    /// ruling d'arbitrage) a deja ete commise, et `execute_must_rule`/
    /// `execute_must_not_rule` dans `deontic_orchestration.rs` ne font que
    /// logger (`eprintln!`) -- ils ne rejettent/bloquent rien reellement.
    /// Honnete: c'est un journal de regles deontiques appliquees apres
    /// coup, pas une garde preventive. Voir README pour le detail.
    pub deontic: Arc<deontic_orchestration::DeonticOrchestrator>,
    /// Corpus de collecte des reponses plain-text (2026-10-01, voir
    /// `adn_store::record_response_corpus_entry`) -- opt-in explicite via
    /// la variable d'environnement AMTHE_COLLECT_RESPONSE_CORPUS, lue UNE
    /// fois au demarrage (voir `AmtheNativeServer::start`), jamais active
    /// par defaut. Objectif: accumuler du vrai vocabulaire de reponse pour
    /// pouvoir un jour reentrainer text_dictionary/stable_dictionary --
    /// jusqu'ici bloque par l'absence de ce genre de donnees (voir
    /// README, section Response-side compression).
    pub collect_response_corpus: bool,
    /// Mode strict (2026-11-20, `AMTHE_REQUIRE_SIGNATURES=true`) : TOUT
    /// expediteur doit etre enregistre avec une cle Ed25519 et signer chaque
    /// message (hors agent_register/arbiter_register, qui portent leur propre
    /// auto-signature). Par defaut, seuls les agents DEJA enregistres avec
    /// une cle sont tenus de signer -- n'importe qui peut sinon envoyer des
    /// messages non signes sous un nom libre. A activer des que le serveur
    /// est expose sur un reseau.
    pub require_signatures: bool,
    /// Cle Ed25519 du serveur (2026-11-20) : signe les jetons d'autorisation
    /// de la couche 9 (voir `server_key.rs`).
    pub server_key: Arc<server_key::ServerKey>,
}

/// Mode developpement (`AMTHE_DEV_MODE=1`, 2026-11-21). SEUL cas ou le serveur
/// accepte des messages non signes par defaut et cree les agents de
/// demonstration `alice`/`bob` sans cle. Refuse hors ecoute locale.
pub fn dev_mode() -> bool {
    std::env::var("AMTHE_DEV_MODE").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false)
}

/// Signatures obligatoires : la valeur explicite de `AMTHE_REQUIRE_SIGNATURES`
/// si elle est donnee, sinon OUI hors mode developpement. Avant le
/// 2026-11-21, le defaut etait NON : n'importe quel processus pouvait parler
/// sous un nom libre sans rien prouver.
pub fn require_signatures_from_env() -> bool {
    match std::env::var("AMTHE_REQUIRE_SIGNATURES") {
        Ok(v) if !v.trim().is_empty() => v == "1" || v.eq_ignore_ascii_case("true"),
        _ => !dev_mode(),
    }
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]") || host.starts_with("127.")
}

pub struct AmtheNativeServer {
    pub port: u16,
    /// Mutable derriere un verrou depuis l'ajout de purpose=agent_register
    /// (2026-09-04) -- avant ca, le registre etait fige a la compilation
    /// (alice/bob en dur dans main.rs), aucun agent ne pouvait s'inscrire
    /// au runtime. Upgrade 2026-09-14: RwLock au lieu de Mutex pour
    /// concurrence lecture massale (STEP 2a verifies la signature sur CHAQUE
    /// message, jamais en écriture -- RwLock permet N lectures simultanees).
    pub agent_registry: Arc<RwLock<AgentRegistry>>,
    /// Seede depuis `adn_store` au demarrage (voir `with_data_path`) --
    /// avant le 2026-09-04, toujours vide a la construction (HashChain::new()),
    /// meme quand la base SQLite avait deja de l'historique sur disque.
    /// Reste vrai que chaque `append()` en cours de session est PUREMENT en
    /// memoire tant que `handler.rs` n'a pas aussi appele
    /// `adn_store.save_audit_entry(&entry)` juste apres -- c'est ce deuxieme
    /// appel qui rend la seed du PROCHAIN demarrage possible.
    pub chain: Arc<Mutex<audit::HashChain>>,
    /// Fusion 2026-09-04 (item #1 de la liste des choses a faire, apres
    /// fix19): la chaine d'audit (table `audit_trail`, ex-module
    /// `server/audit_store.rs`) et l'historique ADN (`adn_store`/
    /// `adn_relations`) vivaient sur le MEME fichier SQLite via DEUX
    /// `Connection` distinctes, chacune derriere son propre `Mutex` en
    /// memoire -- un vrai risque de coordination (deux verrous logiques pour
    /// un seul fichier physique), pas seulement de la dette cosmetique.
    /// `AdnStore` porte maintenant les deux schemas (une seule `Connection`,
    /// un seul `Arc<Mutex<..>>`) -- voir `adn_store.rs::save_audit_entry`/
    /// `load_chain`/`audit_count`.
    pub kb_verifier: Arc<KbVerifier>,
    pub adn_store: Arc<Mutex<AdnStore>>,
    pub restricted_council: Arc<RestrictedCouncil>,
    pub telegram: Option<Arc<TelegramNotifier>>,
    pub obsidian: Option<Arc<ObsidianEscalation>>,
    /// Couche 2 (gouvernance/resilience) -- circuit breaker + drift
    /// d'operateur, observation seule (voir src/governance.rs). Seede
    /// depuis `adn_store` au demarrage (voir `try_with_data_path`, meme
    /// patron que `chain` juste au-dessus) depuis le 2026-09-05 -- avant
    /// ca, toujours reconstruit vide (`with_defaults()`), meme quand la
    /// base SQLite avait deja de l'historique de breaker/drift sur disque.
    pub governance: Arc<Mutex<GovernanceTracker>>,
    /// Couche 5 (calibration sigma, Double Livre v5.2) -- EWMA per-agent
    /// pour standardiser sigma entre les backends LLM (Claude/Gemini/Hermes).
    /// Alpha = 0.2 pour adaptation rapide (~50 message effective window).
    pub sigma_calibrator: Arc<Mutex<SigmaCalibrator>>,
    /// Couche 9 -- voir le champ identique sur `ServerContext` ci-dessus
    /// pour le detail; `start()` clone cet `Arc` dans le `ServerContext`
    /// comme pour tous les autres sous-systemes partages.
    pub deontic: Arc<deontic_orchestration::DeonticOrchestrator>,
    /// Couche 10 (WAI) -- Registre de dictionnaires pour compression reseau
    /// statique. Le dictionnaire v5.0.0 est charge au demarrage et partage
    /// par tous les agents sur le meme serveur.
    pub wai_registry: Arc<wai::DictionaryRegistry>,
    /// TLS 1.3 (optionnel, mutuellement authentifie ou non) -- `None` par
    /// defaut (`try_with_data_path`), comportement inchange: TCP brut, meme
    /// qu'avant ce cablage. `start()` construit cette valeur depuis
    /// `AMTHE_TLS_*` (voir plus bas) si `None` et que les variables
    /// d'environnement sont presentes; un test/smoke-test peut aussi
    /// l'assigner directement avant d'appeler `start()` (meme patron que
    /// `agent_registry`/`restricted_council`, voir les smoke-tests
    /// existants) pour utiliser des certificats generes en memoire sans
    /// passer par le disque.
    pub tls: Option<Arc<tls::TlsServer>>,
    /// Cle Ed25519 propre au serveur (`server_key.rs`).
    pub server_key: Arc<server_key::ServerKey>,
}

impl AmtheNativeServer {
    /// Temoin externe (`AMTHE_WITNESS_URL`, voir `witness.rs`) : refuse de
    /// demarrer sur un historique plus ancien que celui que le temoin a vu,
    /// puis lui envoie chaque nouveau maillon. Sans temoin configure : rien.
    /// `AMTHE_ACCEPT_BROKEN_CHAIN=1` laisse demarrer malgre une alerte, comme
    /// pour la verification d'integrite locale.
    /// Aucune preuve ne se valide elle-meme (2026-12-10). Refuse de demarrer
    /// si un paiement n'exige que des preuves signees par le fournisseur (celui
    /// qui recoit l'argent), et previent quand des paiements sont proteges
    /// sans temoin externe : le serveur ne verifierait alors que son propre
    /// journal.
    pub fn check_payment_safety() -> Result<(), String> {
        let evidence = evidence::EvidencePolicy::from_env();
        let only = evidence.supplier_only_rules();
        if !only.is_empty() {
            return Err(format!(
                "AMTHE_EVIDENCE_REQUIRED : {} n'exige que des preuves du fournisseur (^) -- celui qui recoit \
                 l'argent ne peut pas etre la seule preuve ; ajoutez une preuve interne (receipt, po...) -- demarrage refuse",
                only.join(" ; ")
            ));
        }
        let approvals = approval::ApprovalPolicy::from_env();
        if approvals.separate_authors {
            if std::env::var("AMTHE_APPROVERS").map(|v| v.trim().is_empty()).unwrap_or(true) {
                eprintln!("[Paiements] ⚠️  AMTHE_APPROVERS absent : les auteurs de politique ne sont plus approbateurs \
                           par defaut, aucune approbation n'est possible");
            }
            if std::env::var("AMTHE_WITNESS_URL").map(|v| v.trim().is_empty()).unwrap_or(true) {
                eprintln!("[Paiements] ⚠️  des paiements sont proteges sans temoin externe (AMTHE_WITNESS_URL) : \
                           le serveur ne verifie que son propre journal ; un retour a une ancienne copie \
                           de la base ne serait pas detecte");
            }
        }
        Ok(())
    }

    pub async fn check_with_witness(&self) -> Result<(), String> {
        let Some(client) = witness::WitnessClient::from_env() else { return Ok(()) };
        let accept_broken = std::env::var("AMTHE_ACCEPT_BROKEN_CHAIN").map(|v| v == "1").unwrap_or(false);
        let entries = self.chain.lock().await.entries.clone();
        // Temoin configure mais injoignable : refus aussi. Demarrer sans lui
        // reviendrait a ne plus rien verifier, en silence.
        // Apres une rotation de cle, le temoin ne connait encore que
        // l'ANCIENNE : on lui demande aussi, sinon la protection contre le
        // retour en arriere sauterait a chaque changement de cle.
        let mut lookup = client.fetch(&self.server_key.public_hex()).await;
        for past in self.server_key.past_keys() {
            if !matches!(lookup, Ok(None)) {
                break;
            }
            lookup = client.fetch(&past.public_hex).await;
        }
        let witnessed = match lookup {
            Ok(w) => w,
            Err(e) if accept_broken => {
                eprintln!("[Temoin] ⚠️  {e} -- demarrage FORCE (AMTHE_ACCEPT_BROKEN_CHAIN=1)");
                None
            }
            Err(e) => return Err(format!("{e} -- demarrage refuse (temoin configure par AMTHE_WITNESS_URL)")),
        };
        match witnessed {
            Some(cp) => match witness::check_against_witness(&self.server_key, &entries, &cp) {
                Ok(()) => eprintln!("[Temoin] {} : dernier maillon vu seq={}, chaine locale a jour", client.base(), cp.seq),
                Err(e) if accept_broken => eprintln!("[Temoin] ⚠️  {e} -- demarrage FORCE (AMTHE_ACCEPT_BROKEN_CHAIN=1)"),
                Err(e) => return Err(format!("{e} -- demarrage refuse")),
            },
            None => eprintln!("[Temoin] {} : aucun maillon connu pour cette cle (premier contact)", client.base()),
        }
        let (tx, rx) = tokio::sync::watch::channel(None);
        {
            let mut store = self.adn_store.lock().await;
            if let Ok(Some(cp)) = store.last_signed_checkpoint() {
                tx.send_replace(Some(cp));
            }
            store.set_checkpoint_sink(tx);
        }
        client.spawn_pusher(rx);
        Ok(())
    }

    pub fn new(port: u16) -> Self {
        Self::with_data_path(port, "amthe_adn.db")
    }

    /// Comme `new`, mais avec le chemin de la base SQLite explicite --
    /// utilisee par `new` (avec "amthe_adn.db", chemin qui etait fige en dur
    /// avant ce refactor) et par les smoke-tests/tests qui veulent une base
    /// isolee (":memory:") sans passer par une reconstruction manuelle de
    /// chaque champ apres coup. Une seule `Connection` SQLite vers
    /// `data_path` depuis la fusion du 2026-09-04 (voir le commentaire de
    /// `adn_store` ci-dessus).
    /// Panique si l'ouverture/le chargement echoue -- pratique pour les tests et
    /// smoke-tests (base ":memory:" ou fichiers de test jetables, ou un echec
    /// DOIT arreter le test immediatement). Pour un vrai processus serveur
    /// (main.rs), preferer `try_with_data_path` et gerer l'erreur proprement:
    /// un `.expect()` ici produisait un panic Rust brut (backtrace, pas de
    /// message actionnable) sur un fichier SQLite corrompu/verrouille au
    /// demarrage -- trouvaille de l'audit du repo du 2026-09-04. Le
    /// comportement fail-fast (refuser de demarrer avec une base illisible)
    /// est correct et conserve ici; ce qui change, c'est que l'appelant peut
    /// maintenant choisir COMMENT il echoue.
    pub fn with_data_path(port: u16, data_path: &str) -> Self {
        match Self::try_with_data_path(port, data_path) {
            Ok(server) => server,
            Err(msg) => panic!("{msg}"),
        }
    }

    /// Meme construction que `with_data_path`, mais retourne un `Result` au
    /// lieu de paniquer -- permet a `main.rs` d'afficher un message clair et
    /// de sortir proprement (`std::process::exit`) plutot que de crasher avec
    /// un panic Rust brut sur une base SQLite corrompue/verrouillee.
    pub fn try_with_data_path(port: u16, data_path: &str) -> Result<Self, String> {
        let mut adn_store = AdnStore::open(data_path)
            .map_err(|e| format!("impossible d'ouvrir la base ADN '{data_path}': {e}"))?;
        // Seed la chaine en memoire depuis ce qui est deja persiste --
        // AVANT le 2026-09-04, ce chargement n'existait pas du tout:
        // `chain` demarrait toujours vide, meme quand cette meme base SQLite
        // contenait deja des payloads avec leur propre lignee de parent_hash.
        // Un redemarrage rompait donc silencieusement la continuite de la
        // chaine de hachage.
        let chain = adn_store
            .load_chain()
            .map_err(|e| format!("impossible de charger la chaine d'audit persistee depuis '{data_path}': {e}"))?;

        // Cle du serveur (server_key.rs) : signe les jetons d'autorisation ET,
        // depuis le 2026-11-20, chaque maillon de la chaine d'audit. Chargee
        // AVANT la verification d'integrite, qui en a besoin.
        let server_key = server_key::ServerKey::for_data_path(data_path)?;
        if let Ok(pinned) = std::env::var("AMTHE_SERVER_PUBLIC_KEY") {
            if !pinned.trim().is_empty() && !pinned.trim().eq_ignore_ascii_case(&server_key.public_hex()) {
                return Err(format!(
                    "la cle du serveur ({}) n'est pas celle attendue par AMTHE_SERVER_PUBLIC_KEY ({}) -- cle remplacee ? demarrage refuse",
                    server_key.public_hex(), pinned.trim()
                ));
            }
        }
        oauth::set_public_key(&server_key.public_hex());
        let server_key = Arc::new(server_key);
        let has_signed = adn_store
            .has_signed_audit_entries()
            .map_err(|e| format!("lecture des signatures d'audit impossible sur '{data_path}': {e}"))?;
        let last = chain.entries.last().map(|e| (e.seq, e.hash.clone()));
        let marker = server_key.init_audit_marker(chain.entries.len() as u64, last, has_signed)?;
        adn_store.set_audit_signer(server_key.clone(), marker);

        // Verification d'integrite au demarrage (2026-11-20) -- avant, une base
        // falsifiee etait rechargee sans aucune alerte. Echec SUR par defaut :
        // un historique d'audit qui ne se verifie pas ne doit pas servir de
        // base aux decisions suivantes. AMTHE_ACCEPT_BROKEN_CHAIN=1 permet de
        // demarrer quand meme, en connaissance de cause (alerte maintenue).
        let integrity = adn_store
            .verify_integrity(&chain)
            .map_err(|e| format!("verification d'integrite impossible sur '{data_path}': {e}"))?;
        eprintln!(
            "[AdnStore] Integrite : {} maillon(s), {} contenu(s) verifie(s) par recalcul du hash, {} non verifiable(s) (message non stocke), {} signature(s) du serveur verifiee(s), {} maillon(s) anterieur(s) a la signature, {} probleme(s)",
            integrity.entries, integrity.content_verified, integrity.content_unverifiable,
            integrity.signature_verified, integrity.signature_legacy, integrity.problems.len()
        );
        if !integrity.problems.is_empty() {
            for p in &integrity.problems {
                eprintln!("[AdnStore] INTEGRITE COMPROMISE : {p}");
            }
            let accepted = std::env::var("AMTHE_ACCEPT_BROKEN_CHAIN").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false);
            if !accepted {
                return Err(format!(
                    "historique d'audit compromis dans '{data_path}' ({} probleme(s), detail ci-dessus) -- demarrage refuse. \
                     Restaurer une sauvegarde saine, ou demarrer en connaissance de cause avec AMTHE_ACCEPT_BROKEN_CHAIN=1.",
                    integrity.problems.len()
                ));
            }
            eprintln!("[AdnStore] AMTHE_ACCEPT_BROKEN_CHAIN=1 : demarrage malgre un historique compromis");
        }

        // Seed la Couche 2 (gouvernance) depuis ce qui est deja persiste --
        // meme logique que `chain` juste au-dessus. `since` ne rapatrie que
        // ce qui tombe encore dans la plus grande des deux fenetres
        // glissantes (DRIFT_WINDOW, 1h > BREAKER_WINDOW, 10 min) -- un
        // evenement plus vieux que ca n'aurait de toute facon plus aucun
        // effet sur `record()` (retire des le premier appel).
        let governance_since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
            - crate::governance::DRIFT_WINDOW.as_secs() as i64;
        let governance_events = adn_store
            .load_governance_events(governance_since)
            .map_err(|e| format!("impossible de charger les evenements de gouvernance persistes depuis '{data_path}': {e}"))?;
        let governance_alerts = adn_store
            .load_governance_alerts()
            .map_err(|e| format!("impossible de charger les alertes de gouvernance persistees depuis '{data_path}': {e}"))?;
        let governance = GovernanceTracker::with_defaults_restored(&governance_events, &governance_alerts);

        // Initialise SigmaCalibrator pour standardisation EWMA inter-LLM
        // (Couche 5, Double Livre v5.2). Alpha = 0.2 pour adaptation rapide.
        let sigma_calibrator = SigmaCalibrator::new(0.2);

        // Initialise le registre WAI avec le dictionnaire statique v5.0.0
        let mut wai_registry = wai::DictionaryRegistry::new("amthe-v5.0.0".to_string());
        let standard_dict = wai::DictionaryVersion::new_standard_amthe_v5_0_0();
        let dict_hash = standard_dict.version_hash.clone();
        let dict_timestamp = standard_dict.timestamp;
        let dict_symbols_json = serde_json::to_string(&standard_dict.symbols)
            .unwrap_or_default();
        let dict_size = standard_dict.size_bytes;

        // Enregistre le dictionnaire dans la memoire du serveur
        wai_registry.register_version(standard_dict.clone());

        // Persiste le dictionnaire dans la base ADN pour les demarrages futurs
        adn_store
            .save_wai_dictionary(&dict_hash, dict_timestamp, &dict_symbols_json, dict_size)
            .map_err(|e| format!("impossible de sauvegarder le dictionnaire WAI v5.0.0: {e}"))?;

        // Seed AgentRegistry depuis ce qui est deja persiste -- fix
        // 2026-10-29 de la faille de continuite d'identite trouvee par
        // l'audit du 15 octobre (voir le commentaire de `save_agent` dans
        // adn_store.rs): avant ce chargement, le registre demarrait
        // TOUJOURS vide, meme quand cette meme base SQLite contenait deja
        // des agents enregistres avec leur cle publique -- un redemarrage
        // laissait donc n'importe qui reprendre un nom deja pris sans
        // prouver la possession de l'ancienne cle. Meme logique que
        // `chain`/`governance_events` juste au-dessus dans cette fonction.
        let loaded_agents = adn_store
            .load_agents()
            .map_err(|e| format!("impossible de charger les agents persistes depuis '{data_path}': {e}"))?;
        let mut agent_registry = AgentRegistry::new();
        for (name, version, capabilities, trust_score, public_key) in loaded_agents {
            agent_registry.register(AgentCard { name, version, capabilities, trust_score, public_key });
        }

        let adn_store_arc = Arc::new(Mutex::new(adn_store));
        // Portee reduite v1, decision explicite de l'utilisateur: un seul membre
        // autorise pour bootstrap le systeme, pas le quorum 2/3 multi-personnes
        // decrit dans le README.
        // Config production (2026-09-04): AMTHE_COUNCIL_MEMBERS (noms
        // separes par des virgules) permet un vrai conseil multi-membres;
        // absent -> single_member("Olivier"), comportement identique a
        // avant ce changement. Voir restricted_council.rs::from_env()
        // pour le detail, et handler.rs (bloc council_decision) pour la
        // verification de signature qui rend ce quorum reellement
        // infalsifiable (pas seulement arithmetiquement correct).
        let restricted_council_arc = Arc::new(RestrictedCouncil::from_env());
        let governance_arc = Arc::new(Mutex::new(governance));
        // Couche 9 (2026-10-01) -- construit ici (pas dans `start()`) pour
        // que meme un appelant qui ne lance jamais `start()` (tests,
        // smoke-tests qui construisent `ServerContext` a la main) ait un
        // orchestrateur fonctionnel; les regles par defaut, elles, sont
        // enregistrees dans `start()` (operation async, voir plus bas).
        let deontic_arc = Arc::new(deontic_orchestration::DeonticOrchestrator::new(
            256,
            adn_store_arc.clone(),
            governance_arc.clone(),
            restricted_council_arc.clone(),
        ));
        match &server_key.path {
            Some(p) => eprintln!(
                "[AMTHE-Native Server] Cle serveur : {} (publique : {}, a distribuer aux systemes qui verifient les autorisations)",
                server_key.public_hex(), server_key::public_key_path(p).display()
            ),
            None => eprintln!("[AMTHE-Native Server] Cle serveur EPHEMERE (base en memoire) : {}", server_key.public_hex()),
        }
        Ok(AmtheNativeServer {
            port,
            agent_registry: Arc::new(RwLock::new(agent_registry)),
            chain: Arc::new(Mutex::new(chain)),
            kb_verifier: Arc::new(KbVerifier::new()),
            adn_store: adn_store_arc,
            restricted_council: restricted_council_arc,
            // None si TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID absents de l'environnement -
            // degradation propre, le serveur marche pareil sans notification.
            telegram: TelegramNotifier::from_env().map(Arc::new),
            // None si OBSIDIAN_VAULT_PATH absent de l'environnement - degradation
            // propre, le serveur marche pareil sans escalade Obsidian.
            obsidian: ObsidianEscalation::from_env().map(Arc::new),
            governance: governance_arc,
            sigma_calibrator: Arc::new(Mutex::new(sigma_calibrator)),
            deontic: deontic_arc,
            wai_registry: Arc::new(wai_registry),
            tls: None,
            server_key,
        })
    }

    pub async fn start(&self) -> Result<(), Box<dyn std::error::Error>> {
        eprintln!("[AMTHE-Native Server] Starting on port {}", self.port);
        Self::check_payment_safety()?;
        self.check_with_witness().await?;
        otel::init_from_env()?;

        // Couche 9 -- regles par defaut, enregistrees une seule fois au
        // demarrage (register_rule est async, donc pas possible depuis le
        // constructeur sync `try_with_data_path`). Toutes MUST/MAY -- aucune
        // MUST_NOT par defaut: le but ici est d'avoir un journal observable
        // des agent_register/rulings/breaches reels des la premiere requete,
        // pas de bloquer quoi que ce soit (voir le commentaire sur le champ
        // `deontic` de `ServerContext` pour la limite honnete de ce
        // cablage: observation/audit, pas garde preventive).
        self.deontic.register_rule(deontic_orchestration::DeonticRule::new_must(
            "agent_register", "all_agents", "log_agent_registration",
        )).await;
        self.deontic.register_rule(deontic_orchestration::DeonticRule::new_must(
            "arbitration_ruling", "all_rulings", "log_ruling_applied",
        )).await;
        self.deontic.register_rule(deontic_orchestration::DeonticRule::new_may(
            "governance_breach", "all_breaches", "log_governance_breach",
        )).await;
        eprintln!("[AMTHE-Native Server] Deontic orchestrator actif ({} regles par defaut)", self.deontic.rules_count().await);

        if let Some(telegram) = &self.telegram {
            eprintln!("[AMTHE-Native Server] Telegram poller actif");
            let telegram = telegram.clone();
            let adn_store = self.adn_store.clone();
            let restricted_council = self.restricted_council.clone();
            tokio::spawn(async move {
                crate::telegram_council::run_telegram_poller(telegram, adn_store, restricted_council).await;
            });
        } else {
            eprintln!("[AMTHE-Native Server] Telegram desactive (TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID absents)");
        }

        // Hote d'ecoute configurable (`AMTHE_BIND_HOST`). DEFAUT CHANGE le
        // 2026-11-20 : "127.0.0.1" au lieu de "0.0.0.0". Avec 0.0.0.0, toute
        // machine du reseau pouvait envoyer des messages -- et, signatures
        // optionnelles par defaut, sous un nom libre. Exposer le serveur est
        // maintenant un choix explicite : AMTHE_BIND_HOST=0.0.0.0 (a combiner
        // avec AMTHE_REQUIRE_SIGNATURES=true et TLS).
        let bind_host = std::env::var("AMTHE_BIND_HOST")
            .ok()
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        if dev_mode() && !is_loopback(&bind_host) {
            return Err(format!(
                "AMTHE_DEV_MODE n'est autorise qu'en ecoute locale (AMTHE_BIND_HOST={bind_host}) : il accepte des messages non signes -- demarrage refuse"
            ).into());
        }
        if !is_loopback(&bind_host) && !require_signatures_from_env() {
            eprintln!("[AMTHE-Native Server] ATTENTION: ecoute sur {bind_host} avec AMTHE_REQUIRE_SIGNATURES=false -- n'importe quelle machine du reseau peut envoyer des messages non signes");
        }
        let addr = format!("{}:{}", bind_host, self.port);
        let listener = listener::create_listener(&addr).await?;

        eprintln!("[AMTHE-Native Server] Listening on {}", addr);

        // TLS 1.3 (optionnel, mutuellement authentifie ou non) -- 2026-10-01,
        // voir server/tls.rs. Priorite: `self.tls` (deja construit, ex. par
        // un smoke-test avec des certificats generes en memoire) > variables
        // d'environnement `AMTHE_TLS_*` (chargees UNE SEULE FOIS ici, meme
        // discipline que AMTHE_COLLECT_RESPONSE_CORPUS juste plus bas) > rien
        // (TCP brut, comportement inchange -- c'est l'etat par defaut tant
        // qu'aucune des deux sources n'est fournie).
        let tls_server: Option<Arc<tls::TlsServer>> = if let Some(tls) = &self.tls {
            eprintln!("[AMTHE-Native Server] TLS 1.3 actif (configure directement sur AmtheNativeServer.tls)");
            Some(tls.clone())
        } else {
            match (std::env::var("AMTHE_TLS_CERT_PATH"), std::env::var("AMTHE_TLS_KEY_PATH")) {
                (Ok(cert_path), Ok(key_path)) => {
                    let cert_chain_pem = std::fs::read(&cert_path)
                        .map_err(|e| format!("lecture de AMTHE_TLS_CERT_PATH='{}' echouee: {}", cert_path, e))?;
                    let private_key_pem = std::fs::read(&key_path)
                        .map_err(|e| format!("lecture de AMTHE_TLS_KEY_PATH='{}' echouee: {}", key_path, e))?;
                    let require_mutual_auth = std::env::var("AMTHE_TLS_REQUIRE_MUTUAL_AUTH")
                        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                        .unwrap_or(false);
                    let client_ca_pem = match std::env::var("AMTHE_TLS_CLIENT_CA_PATH") {
                        Ok(ca_path) => Some(
                            std::fs::read(&ca_path)
                                .map_err(|e| format!("lecture de AMTHE_TLS_CLIENT_CA_PATH='{}' echouee: {}", ca_path, e))?,
                        ),
                        Err(_) => None,
                    };
                    let tls_config = tls::TlsConfig {
                        cert_chain_pem,
                        private_key_pem,
                        client_ca_pem,
                        require_mutual_auth,
                    };
                    let tls_server = tls::TlsServer::new(tls_config)
                        .map_err(|e| format!("configuration TLS invalide (AMTHE_TLS_*): {}", e))?;
                    eprintln!(
                        "[AMTHE-Native Server] TLS 1.3 actif (AMTHE_TLS_CERT_PATH/AMTHE_TLS_KEY_PATH, mutual_auth={})",
                        require_mutual_auth
                    );
                    Some(Arc::new(tls_server))
                }
                _ => {
                    // TLS par defaut hors de la machine locale (2026-12-02).
                    // `AMTHE_ALLOW_PLAINTEXT=1` garde le TCP brut, explicitement ;
                    // `AMTHE_TLS_AUTO=1` active aussi le certificat automatique en local.
                    let plaintext_ok = std::env::var("AMTHE_ALLOW_PLAINTEXT").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false);
                    let auto = std::env::var("AMTHE_TLS_AUTO").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false);
                    if (!is_loopback(&bind_host) && !plaintext_ok) || auto {
                        let (cert_chain_pem, private_key_pem, ca_path) =
                            tls::auto_server_tls("amthe_adn.db", tls::auto_server_names(&bind_host))
                                .map_err(|e| format!("TLS automatique impossible : {e}"))?;
                        let tls_server = tls::TlsServer::new(tls::TlsConfig {
                            cert_chain_pem, private_key_pem, client_ca_pem: None, require_mutual_auth: false,
                        }).map_err(|e| format!("TLS automatique invalide : {e}"))?;
                        eprintln!("[AMTHE-Native Server] TLS 1.3 actif (certificat automatique). Donnez {ca_path} aux clients \
                                   (AMTHE_TLS_CA_PATH), hors bande. Noms : {:?}", tls::auto_server_names(&bind_host));
                        Some(Arc::new(tls_server))
                    } else {
                        if is_loopback(&bind_host) {
                            eprintln!("[AMTHE-Native Server] TLS desactive en ecoute locale ({bind_host}) -- TCP brut");
                        } else {
                            eprintln!("[AMTHE-Native Server] ⚠️  TCP BRUT sur {bind_host} (AMTHE_ALLOW_PLAINTEXT=1) : le reseau peut lire et bloquer les messages");
                        }
                        None
                    }
                }
            }
        };
        let tls_acceptor = tls_server.map(|s| Arc::new(s.acceptor()));

        // Protections anti-DoS (2026-10-02, point 3 de l'audit multi-angle)
        // -- voir connection_limits.rs pour le detail. Construit une seule
        // fois ici, meme discipline que tls_acceptor juste au-dessus.
        let connection_limits = Arc::new(connection_limits::ConnectionLimits::from_env());

        let ctx = ServerContext {
            agent_registry: self.agent_registry.clone(),
            chain: self.chain.clone(),
            kb_verifier: self.kb_verifier.clone(),
            adn_store: self.adn_store.clone(),
            restricted_council: self.restricted_council.clone(),
            telegram: self.telegram.clone(),
            obsidian: self.obsidian.clone(),
            governance: self.governance.clone(),
            sigma_calibrator: self.sigma_calibrator.clone(),
            deontic: self.deontic.clone(),
            // Lu UNE fois ici (pas a chaque requete): la collecte est une
            // decision de deploiement, pas quelque chose qui doit changer
            // en cours de route sans redemarrer le serveur.
            collect_response_corpus: std::env::var("AMTHE_COLLECT_RESPONSE_CORPUS")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            require_signatures: require_signatures_from_env(),
            server_key: self.server_key.clone(),
        };
        if ctx.require_signatures {
            eprintln!("[AMTHE-Native Server] Signatures OBLIGATOIRES -- tout message doit etre signe par un agent enregistre (AMTHE_DEV_MODE=1 pour un essai local sans signature)");
        } else {
            eprintln!("[AMTHE-Native Server] ⚠️  Signatures FACULTATIVES ({}) -- n'importe quel processus local peut parler sous un nom libre. A reserver aux essais.",
                if dev_mode() { "AMTHE_DEV_MODE" } else { "AMTHE_REQUIRE_SIGNATURES=false" });
        }
        if !dev_mode() && matches!(action_authorization::PolicyAuthors::from_env(), action_authorization::PolicyAuthors::Anyone) {
            eprintln!("[AMTHE-Native Server] ⚠️  AMTHE_POLICY_AUTHORS non defini -- les regles de TOUT agent enregistre comptent pour la couche 9, et une interdiction ne peut pas etre levee");
        }

        if ctx.collect_response_corpus {
            eprintln!("[AMTHE-Native Server] Collecte du corpus de reponses ACTIVE (AMTHE_COLLECT_RESPONSE_CORPUS) -- chaque reponse plain-text sera persistee dans response_corpus");
        }

        listener::accept_connections(listener, Arc::new(ctx), tls_acceptor, connection_limits).await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_creation() {
        let server = AmtheNativeServer::new(5000);
        assert_eq!(server.port, 5000);
    }
}
