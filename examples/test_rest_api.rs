//! Test example for REST API server integration
//! This tests compilation of the REST API module independently

use std::sync::Arc;
use tokio::sync::Mutex;
use amthe_parser::adn_store::AdnStore;
use amthe_parser::server::audit::HashChain;
use amthe_parser::server::deontic_orchestration::DeonticOrchestrator;
use amthe_parser::server::rest_api;
use amthe_parser::governance::GovernanceTracker;
use amthe_parser::restricted_council::RestrictedCouncil;
use amthe_parser::server::wai::DictionaryRegistry;
use amthe_parser::calibration::SigmaCalibrator;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create in-memory database
    eprintln!("Creating in-memory ADN store...");
    let adn_store = AdnStore::open(":memory:")?;
    let adn_store = Arc::new(Mutex::new(adn_store));
    let chain = Arc::new(Mutex::new(HashChain::new()));
    let deontic = Arc::new(DeonticOrchestrator::new(
        256,
        adn_store.clone(),
        Arc::new(Mutex::new(GovernanceTracker::with_defaults())),
        Arc::new(RestrictedCouncil::single_member("olivier")),
    ));
    let wai_registry = Arc::new(DictionaryRegistry::new("amthe-test".to_string()));
    let sigma_calibrator = Arc::new(Mutex::new(SigmaCalibrator::new(0.2)));

    // Test that router can be created
    eprintln!("Creating REST API router...");
    let _router = rest_api::create_router(adn_store.clone(), chain.clone(), deontic.clone(), wai_registry.clone(), sigma_calibrator.clone());

    eprintln!("✅ REST API compilation test passed");
    Ok(())
}
