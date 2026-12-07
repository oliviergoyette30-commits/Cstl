//! Limite des inscriptions de NOUVEAUX noms d'agent (2026-12-03).
//!
//! Sans OIDC, n'importe qui peut s'inscrire sous un nom neuf avec une cle
//! qu'il vient de creer. Rien n'empechait d'en creer des milliers (Sybil),
//! de remplir la base et le registre en memoire. Deux bornes :
//!
//! - `VOIDGUARD_REGISTER_NEW_PER_MIN` (defaut 60) : noms NEUFS par minute et par
//!   adresse IP source, apres une rafale de `VOIDGUARD_REGISTER_NEW_BURST` (defaut
//!   200, pour une mise en place legitime). Se reinscrire avec la meme cle, ou
//!   faire tourner sa cle, ne compte pas.
//! - `VOIDGUARD_MAX_AGENTS` (defaut 100000) : nombre total d'agents inscrits.
//!
//! L'adresse vient de l'ecouteur TCP (`PEER_IP`, une variable propre a la
//! tache de la connexion). Limite : la passerelle JSON relaie depuis
//! 127.0.0.1, donc tous ses clients partagent la meme borne.

use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::sync::OnceLock;

tokio::task_local! {
    /// Adresse IP du client de la connexion en cours.
    pub static PEER_IP: IpAddr;
}

type Limiter = RateLimiter<IpAddr, DefaultKeyedStateStore<IpAddr>, DefaultClock>;

fn env_u32(name: &str, default: u32) -> u32 {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

fn limiter() -> &'static Limiter {
    static L: OnceLock<Limiter> = OnceLock::new();
    L.get_or_init(|| {
        let n = NonZeroU32::new(env_u32("VOIDGUARD_REGISTER_NEW_PER_MIN", 60).max(1)).unwrap();
        let burst = NonZeroU32::new(env_u32("VOIDGUARD_REGISTER_NEW_BURST", 200).max(1)).unwrap();
        RateLimiter::dashmap(Quota::per_minute(n).allow_burst(burst))
    })
}

/// Peut-on inscrire un nom NEUF maintenant ? `registered` : agents deja inscrits.
pub fn admit_new_name(registered: usize) -> Result<(), (&'static str, String)> {
    let max = env_u32("VOIDGUARD_MAX_AGENTS", 100_000) as usize;
    if registered >= max {
        return Err(("too_many_agents", format!("{registered} agents inscrits : plafond VOIDGUARD_MAX_AGENTS atteint")));
    }
    let ip = PEER_IP.try_with(|ip| *ip).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if limiter().check_key(&ip).is_err() {
        return Err(("registration_rate_limited",
                    "trop de nouveaux noms depuis cette adresse : VOIDGUARD_REGISTER_NEW_PER_MIN".to_string()));
    }
    Ok(())
}
