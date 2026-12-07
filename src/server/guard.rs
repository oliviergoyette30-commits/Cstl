//! src/server/guard.rs -- garde complet pour un systeme qui execute, en Rust
//! (2026-12-06).
//!
//! Avant, un systeme vise ecrit en Rust devait appeler lui-meme, dans le bon
//! ordre, `verify_authorization` (signature, action, agent, montant, temps),
//! `verify_proof` (cle de l'agent), `verify_args` (arguments exacts) et
//! `UsedTokens::consume` (usage unique). En oublier un ne produisait aucune
//! erreur : la protection manquait en silence. C'est ce qu'une revue externe
//! a releve. `Guard` fait tout, dans l'ordre de la spec (section 7.3), et il
//! est FERME par defaut : un jeton non lie a la cle de l'agent, ou sans
//! arguments fixes, est refuse tant que le systeme ne l'accepte pas
//! explicitement (`allow_unbound_tokens`, `allow_unbound_args`).
//!
//! ```no_run
//! use voidguard_parser::server::guard::{Guard, Call};
//! # let (pubkey, fields, body, proof) = ("", std::collections::HashMap::new(), b"".as_slice(), "");
//! let guard = Guard::new(pubkey).unwrap();
//! let token = Guard::token_from_fields(&fields).unwrap();
//! let args = serde_json::json!({"order_id": 42, "amount": 80});
//! guard.run(&token, &Call::new("refund_order").amount("80").args(&args).proof(proof, body),
//!           || println!("rembourse"))
//!      .unwrap();
//! ```

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use super::server_key::{decimal, verify_proof, Authorization, AuthzError, UsedTokens};

/// Un jeton recu : son contenu signe et la signature du serveur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub auth: Authorization,
    pub signature: String,
}

/// L'appel que le systeme s'apprete a executer.
#[derive(Debug, Clone, Default)]
pub struct Call<'a> {
    pub action: &'a str,
    pub agent: Option<&'a str>,
    pub amount: Option<&'a str>,
    pub args: Option<&'a serde_json::Value>,
    pub proof: Option<&'a str>,
    pub body: &'a [u8],
}

impl<'a> Call<'a> {
    pub fn new(action: &'a str) -> Self {
        Call { action, ..Default::default() }
    }
    /// L'agent attendu, si le systeme le connait.
    pub fn agent(mut self, a: &'a str) -> Self {
        self.agent = Some(a);
        self
    }
    /// Le montant REELLEMENT execute.
    pub fn amount(mut self, a: &'a str) -> Self {
        self.amount = Some(a);
        self
    }
    /// Les arguments REELLEMENT executes (leur JSON canonique est hache).
    pub fn args(mut self, a: &'a serde_json::Value) -> Self {
        self.args = Some(a);
        self
    }
    /// Preuve de possession (en-tete `X-VOIDGUARD-Proof`) et corps exact de la requete.
    pub fn proof(mut self, proof_hex: &'a str, body: &'a [u8]) -> Self {
        self.proof = Some(proof_hex);
        self.body = body;
        self
    }
}

/// Garde complet. Le registre d'usage unique vit dans ce processus ; pour le
/// partager entre plusieurs systemes, ou survivre a un redemarrage, ajoutez
/// la verification en direct du serveur (`token_status`, `consume=true`).
pub struct Guard {
    key: VerifyingKey,
    require_proof: bool,
    require_args: bool,
    skew: u64,
    used: Mutex<UsedTokens>,
}

impl Guard {
    /// `server_public_hex` : la cle publique du serveur, recue hors bande
    /// (`<db>.server_key.pub`), jamais celle qu'une reponse annonce.
    pub fn new(server_public_hex: &str) -> Result<Self, AuthzError> {
        let bytes: [u8; 32] = hex::decode(server_public_hex.trim()).ok()
            .and_then(|b| b.try_into().ok()).ok_or(AuthzError::BadKey)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| AuthzError::BadKey)?;
        Ok(Guard { key, require_proof: true, require_args: true, skew: 5, used: Mutex::new(UsedTokens::new()) })
    }

    /// Accepte un jeton non lie a la cle de l'agent (meme processus que
    /// l'agent : rien ne voyage sur un lien).
    pub fn allow_unbound_tokens(mut self) -> Self {
        self.require_proof = false;
        self
    }

    /// Accepte un jeton sans arguments fixes (action sans autre argument que
    /// son montant).
    pub fn allow_unbound_args(mut self) -> Self {
        self.require_args = false;
        self
    }

    /// Tolerance d'horloge, en secondes (5 par defaut).
    pub fn skew(mut self, secs: u64) -> Self {
        self.skew = secs;
        self
    }

    /// Lit le jeton d'une reponse `action_authorization` (ses champs
    /// `INTENT_PAYLOAD`). `None` si la decision n'est pas `allowed` ou si un
    /// champ manque : rien n'est alors permis.
    pub fn token_from_fields(f: &HashMap<String, String>) -> Option<Token> {
        if f.get("decision").map(String::as_str) != Some("allowed") {
            return None;
        }
        let g = |k: &str| f.get(k).cloned();
        let auth = Authorization {
            agent: g("receiver")?,
            action: g("action")?,
            request_id: g("request_id")?,
            issued_at: f.get("issued_at")?.parse().ok()?,
            expires_at: f.get("expires_at")?.parse().ok()?,
            audit_hash: g("audit_hash")?,
            amount: g("amount"),
            agent_key: g("agent_key"),
            args_sha256: g("args_sha256"),
            policy_hash: g("policy_hash"),
            mandate: g("mandate"),
            on_behalf_of: g("on_behalf_of"),
        };
        Some(Token { auth, signature: g("authorization")? })
    }

    /// Verifie le jeton pour cet appel, a l'instant `now` (secondes unix),
    /// SANS le consommer. Ordre de la spec, section 7.3.
    pub fn check_at(&self, t: &Token, call: &Call, now: u64) -> Result<(), AuthzError> {
        let a = &t.auth;
        let sig: [u8; 64] = hex::decode(&t.signature).ok()
            .and_then(|b| b.try_into().ok()).ok_or(AuthzError::BadSignature)?;
        self.key.verify(a.message().as_bytes(), &Signature::from_bytes(&sig))
            .map_err(|_| AuthzError::BadSignature)?;
        if a.action != call.action {
            return Err(AuthzError::WrongAction);
        }
        if call.agent.is_some_and(|x| x != a.agent) {
            return Err(AuthzError::WrongAgent);
        }
        if call.amount.is_some() || a.amount.is_some() {
            match (call.amount.and_then(decimal), a.amount.as_deref().and_then(decimal)) {
                (Some(x), Some(y)) if x == y => {}
                _ => return Err(AuthzError::WrongAmount),
            }
        }
        verify_proof(a, call.proof, call.body, self.require_proof)?;
        match a.args_sha256.as_deref() {
            Some(want) => {
                let got = call.args.and_then(|v| args_sha256(v).ok());
                if got.as_deref() != Some(want) {
                    return Err(AuthzError::WrongArgs);
                }
            }
            None if self.require_args => return Err(AuthzError::UnboundArgs),
            None => {}
        }
        if a.issued_at > now + self.skew {
            return Err(AuthzError::NotYetValid);
        }
        if now > a.expires_at + self.skew {
            return Err(AuthzError::Expired);
        }
        Ok(())
    }

    /// Verifie puis consomme le jeton (usage unique), a l'instant `now`.
    pub fn admit_at(&self, t: &Token, call: &Call, now: u64) -> Result<(), AuthzError> {
        self.check_at(t, call, now)?;
        self.used.lock().unwrap_or_else(|e| e.into_inner()).consume(&t.auth, now, self.skew)
    }

    /// Verifie puis consomme le jeton, maintenant.
    pub fn admit(&self, t: &Token, call: &Call) -> Result<(), AuthzError> {
        self.admit_at(t, call, unix_now())
    }

    /// Execute `f` SEULEMENT avec un jeton valide jamais utilise.
    pub fn run<R>(&self, t: &Token, call: &Call, f: impl FnOnce() -> R) -> Result<R, AuthzError> {
        self.admit(t, call)?;
        Ok(f())
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl AuthzError {
    /// Le verdict, tel que la spec (section 7.3) et les autres SDK le nomment.
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthzError::BadKey => "bad_key",
            AuthzError::BadSignature => "bad_signature",
            AuthzError::WrongAction => "wrong_action",
            AuthzError::WrongAgent => "wrong_agent",
            AuthzError::Expired => "expired",
            AuthzError::NotYetValid => "not_yet_valid",
            AuthzError::WrongAmount => "wrong_amount",
            AuthzError::ProofRequired => "proof_required",
            AuthzError::BadProof => "bad_proof",
            AuthzError::UnboundToken => "unbound_token",
            AuthzError::AlreadyUsed => "already_used",
            AuthzError::WrongArgs => "wrong_args",
            AuthzError::UnboundArgs => "unbound_args",
        }
    }
}

/// `voidguard_parser --guard-check` : lit sur l'entree standard une liste de cas
/// JSON `{server_key, token: {agent, action, request_id, issued_at,
/// expires_at, audit_hash, signature, amount?, agent_key?, args_sha256?,
/// policy_hash?, mandate?, on_behalf_of?}, call: {action, agent?, amount?,
/// args?, proof?, body?}, now, require_proof, require_args}` et ecrit le
/// verdict de chacun (`ok` ou le refus). Sert a comparer ce garde a ceux des
/// autres langages, sur de vrais jetons du serveur.
pub fn check_cli() -> i32 {
    use std::io::Read;
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        return 2;
    }
    let cases: Vec<serde_json::Value> = match serde_json::from_str(&input) {
        Ok(v) => v,
        Err(e) => {
            println!("{}", serde_json::json!({"error": format!("entree illisible : {e}")}));
            return 2;
        }
    };
    let out: Vec<String> = cases.iter().map(|c| {
        let s = |v: &serde_json::Value, k: &str| v[k].as_str().map(str::to_string);
        let t = &c["token"];
        let token = Token {
            auth: Authorization {
                agent: s(t, "agent").unwrap_or_default(),
                action: s(t, "action").unwrap_or_default(),
                request_id: s(t, "request_id").unwrap_or_default(),
                issued_at: t["issued_at"].as_u64().unwrap_or(0),
                expires_at: t["expires_at"].as_u64().unwrap_or(0),
                audit_hash: s(t, "audit_hash").unwrap_or_default(),
                amount: s(t, "amount"),
                agent_key: s(t, "agent_key"),
                args_sha256: s(t, "args_sha256"),
                policy_hash: s(t, "policy_hash"),
                mandate: s(t, "mandate"),
                on_behalf_of: s(t, "on_behalf_of"),
            },
            signature: s(t, "signature").unwrap_or_default(),
        };
        let mut g = match Guard::new(c["server_key"].as_str().unwrap_or("")) {
            Ok(g) => g,
            Err(e) => return e.as_str().to_string(),
        };
        if c["require_proof"] == false {
            g = g.allow_unbound_tokens();
        }
        if c["require_args"] == false {
            g = g.allow_unbound_args();
        }
        let k = &c["call"];
        let body = k["body"].as_str().unwrap_or("");
        let call = Call {
            action: k["action"].as_str().unwrap_or(""),
            agent: k["agent"].as_str(),
            amount: k["amount"].as_str(),
            args: k.get("args"),
            proof: k["proof"].as_str(),
            body: body.as_bytes(),
        };
        match g.check_at(&token, &call, c["now"].as_u64().unwrap_or_else(unix_now)) {
            Ok(()) => "ok".to_string(),
            Err(e) => e.as_str().to_string(),
        }
    }).collect();
    println!("{}", serde_json::json!(out));
    0
}

// --------------------------------------------- JSON canonique des arguments

/// Arguments sans forme canonique (nombre non fini, entier au-dela de 2^53).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgsError(pub String);

const MAX_SAFE: u64 = 1 << 53;

/// Nombre au format ECMAScript (`Number.prototype.toString`), comme
/// `voidguard_guard.canonical_args` en Python et `canonicalArgs` en TypeScript.
fn es_number(f: f64) -> Result<String, ArgsError> {
    if !f.is_finite() {
        return Err(ArgsError("nombre non fini".into()));
    }
    if f == 0.0 {
        return Ok("0".into());
    }
    let (sign, f) = if f < 0.0 { ("-", -f) } else { ("", f) };
    let e = format!("{f:e}"); // chiffres les plus courts qui relisent f : "1.2345e20"
    let (mant, exp) = e.split_once('e').expect("format {:e}");
    let digits = mant.replace('.', "");
    let exp: i64 = exp.parse().expect("exposant");
    let (n, k) = (exp + 1, digits.len() as i64);
    Ok(if k <= n && n <= 21 {
        format!("{sign}{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{sign}{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("{sign}0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let m = if k > 1 { format!("{}.{}", &digits[..1], &digits[1..]) } else { digits.clone() };
        format!("{sign}{m}e{}{}", if n - 1 < 0 { "-" } else { "+" }, (n - 1).abs())
    })
}

fn json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn canon(v: &serde_json::Value, out: &mut String) -> Result<(), ArgsError> {
    use serde_json::Value;
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::String(s) => json_string(s, out),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > MAX_SAFE {
                    return Err(ArgsError("entier au-dela de 2^53".into()));
                }
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                if u > MAX_SAFE {
                    return Err(ArgsError("entier au-dela de 2^53".into()));
                }
                out.push_str(&u.to_string());
            } else {
                out.push_str(&es_number(n.as_f64().ok_or_else(|| ArgsError("nombre illisible".into()))?)?);
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (i, x) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canon(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                json_string(k, out);
                out.push(':');
                canon(&m[k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// JSON canonique des arguments d'une action (spec 7.8) : cles triees par
/// unites UTF-16, aucun espace, nombres ECMAScript, UTF-8.
pub fn canonical_args(v: &serde_json::Value) -> Result<String, ArgsError> {
    let mut s = String::new();
    canon(v, &mut s)?;
    Ok(s)
}

/// Empreinte des arguments exacts : sha256 hex de leur JSON canonique.
pub fn args_sha256(v: &serde_json::Value) -> Result<String, ArgsError> {
    Ok(hex::encode(Sha256::digest(canonical_args(v)?.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    #[test]
    fn canonical_args_match_the_shared_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/sdk/typescript/test/args_vectors.json");
        let vectors: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert!(vectors.len() >= 4);
        for v in vectors {
            assert_eq!(canonical_args(&v["args"]).unwrap(), v["canonical"].as_str().unwrap(), "{v}");
            assert_eq!(args_sha256(&v["args"]).unwrap(), v["sha256"].as_str().unwrap());
        }
        assert!(canonical_args(&json!({"x": 9007199254740993u64})).is_err());
    }

    struct Fixture {
        server: SigningKey,
        agent: SigningKey,
    }

    impl Fixture {
        fn new() -> Self {
            Fixture { server: SigningKey::from_bytes(&[7; 32]), agent: SigningKey::from_bytes(&[9; 32]) }
        }
        fn guard(&self) -> Guard {
            Guard::new(&hex::encode(self.server.verifying_key().to_bytes())).unwrap()
        }
        fn token(&self, rid: &str, args: Option<&serde_json::Value>, bind: bool) -> Token {
            let auth = Authorization {
                agent: "bot".into(), action: "refund_order".into(), request_id: rid.into(),
                issued_at: 1000, expires_at: 1060, audit_hash: "sha256:ab".into(), amount: Some("80".into()),
                agent_key: bind.then(|| hex::encode(self.agent.verifying_key().to_bytes())),
                args_sha256: args.map(|a| args_sha256(a).unwrap()),
                policy_hash: None, mandate: None, on_behalf_of: None,
            };
            let signature = hex::encode(self.server.sign(auth.message().as_bytes()).to_bytes());
            Token { auth, signature }
        }
        fn proof(&self, t: &Token, body: &[u8]) -> String {
            let msg = super::super::server_key::proof_message(&t.auth, &hex::encode(Sha256::digest(body)));
            hex::encode(self.agent.sign(msg.as_bytes()).to_bytes())
        }
    }

    #[test]
    fn one_call_checks_everything_and_is_closed_by_default() {
        let fx = Fixture::new();
        let g = fx.guard();
        let args = json!({"order_id": 42, "amount": 80});
        let other = json!({"order_id": 43, "amount": 80});
        let body = br#"{"order_id":42}"#;
        let t = fx.token("r1", Some(&args), true);
        let p = fx.proof(&t, body);
        let ok = Call::new("refund_order").agent("bot").amount("80.0").args(&args).proof(&p, body);
        let v = |t: &Token, c: &Call| g.check_at(t, c, 1010).err().map(|e| e.as_str());

        assert_eq!(v(&t, &ok), None);
        assert_eq!(v(&t, &Call { action: "wipe_db", ..ok.clone() }), Some("wrong_action"));
        assert_eq!(v(&t, &ok.clone().agent("eve")), Some("wrong_agent"));
        assert_eq!(v(&t, &ok.clone().amount("8000")), Some("wrong_amount"));
        assert_eq!(v(&t, &Call { proof: None, ..ok.clone() }), Some("proof_required"));
        assert_eq!(v(&t, &ok.clone().proof(&p, b"autre corps")), Some("bad_proof"));
        assert_eq!(v(&t, &ok.clone().args(&other)), Some("wrong_args"), "commande 43 avec le jeton de la 42");
        assert_eq!(v(&t, &Call { args: None, ..ok.clone() }), Some("wrong_args"));
        assert_eq!(g.check_at(&t, &ok, 2000).unwrap_err().as_str(), "expired");
        assert_eq!(g.check_at(&t, &ok, 900).unwrap_err().as_str(), "not_yet_valid");
        let forged = Token { signature: t.signature.replace(&t.signature[..2], "00"), ..t.clone() };
        assert_eq!(v(&forged, &ok), Some("bad_signature"));

        // Ferme par defaut : jeton non lie, ou sans arguments fixes.
        let plain = fx.token("r2", Some(&args), false);
        assert_eq!(v(&plain, &ok), Some("unbound_token"));
        let no_args = fx.token("r3", None, true);
        let p3 = fx.proof(&no_args, body);
        assert_eq!(v(&no_args, &ok.clone().proof(&p3, body)), Some("unbound_args"));
        let relaxed = fx.guard().allow_unbound_tokens().allow_unbound_args();
        assert!(relaxed.check_at(&plain, &ok, 1010).is_ok());
        assert!(relaxed.check_at(&no_args, &ok.clone().proof(&p3, body), 1010).is_ok());

        // Usage unique.
        assert!(g.admit_at(&t, &ok, 1010).is_ok());
        assert_eq!(g.admit_at(&t, &ok, 1011).unwrap_err().as_str(), "already_used");
    }

    #[test]
    fn run_executes_only_with_a_valid_unused_token() {
        let fx = Fixture::new();
        let g = fx.guard().allow_unbound_tokens();
        let args = json!({"order_id": 42});
        let mut t = fx.token("r9", Some(&args), false);
        // Fenetre autour de maintenant, pour `run` (horloge reelle).
        let now = unix_now();
        t.auth.issued_at = now;
        t.auth.expires_at = now + 60;
        t.signature = hex::encode(fx.server.sign(t.auth.message().as_bytes()).to_bytes());
        let call = Call::new("refund_order").amount("80").args(&args);
        let mut runs = 0;
        assert!(g.run(&t, &call, || runs += 1).is_ok());
        assert_eq!(g.run(&t, &call, || runs += 1).unwrap_err(), AuthzError::AlreadyUsed);
        assert_eq!(runs, 1);
    }

    #[test]
    fn a_token_is_read_from_the_answer_fields() {
        let fx = Fixture::new();
        let t = fx.token("r5", None, false);
        let mut f: HashMap<String, String> = [
            ("decision", "allowed"), ("receiver", "bot"), ("action", "refund_order"), ("request_id", "r5"),
            ("issued_at", "1000"), ("expires_at", "1060"), ("audit_hash", "sha256:ab"), ("amount", "80"),
        ].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        f.insert("authorization".into(), t.signature.clone());
        assert_eq!(Guard::token_from_fields(&f), Some(t));
        f.insert("decision".into(), "denied".into());
        assert_eq!(Guard::token_from_fields(&f), None);
        f.insert("decision".into(), "allowed".into());
        f.remove("authorization");
        assert_eq!(Guard::token_from_fields(&f), None, "allowed sans signature ne permet rien");
    }
}
