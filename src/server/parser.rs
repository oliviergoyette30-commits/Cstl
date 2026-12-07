/// VOIDGUARD Payload Parser
use std::collections::HashMap;
use serde::{Serialize, Deserialize};
use base64::Engine as _;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VoidguardPayload {
    pub version: String,
    pub mode: String,
    pub meta: HashMap<String, String>,
    pub intent: HashMap<String, String>,
    pub relations: Vec<HashMap<String, String>>,
    /// Blocs DEFINE (`DEFINE <identifier> AS <entity_type> [attr_list]`,
    /// spec §9) -- ajoute le 2026-09-05 pour reconstruire R8 (coref_with)
    /// sur le VRAI format wire, sans reintroduire `ast::Block` (retire le
    /// 2026-09-04, voir semantic.rs). Avant ce fix, DEFINE n'etait meme pas
    /// reconnu par ce parser -- seuls META/INTENT_PAYLOAD/RELATION
    /// l'etaient -- donc R8 etait structurellement impossible a reconstruire,
    /// pas seulement non branche. Chaque entree est un HashMap plat, meme
    /// esprit que `relations`: "name" (identifiant, ex. "patient"),
    /// "entity_type" (ex. "human"), plus tous les attributs `[id=..., ...]`
    /// s'il y en a. Un DEFINE sans `id=` est conserve (les autres attributs
    /// restent utiles) mais ne peut jamais satisfaire un coref_with, qui
    /// reference toujours un `id`.
    pub defines: Vec<HashMap<String, String>>,
    /// Avertissements de parsing non fatals -- ex. bloc DEFINE avec crochets
    /// malformes, silencieusement ignore avant ce fix (R7, §19 : "dropped +
    /// warning" -- seul "dropped" existait). Ajoute le 2026-09-05 aux cotes
    /// de `defines`. Etendu le 2026-09-22 a RELATION/GUARDRAIL_REPORT/
    /// SCOPE_LOCK/ERROR_SIGNAL, qui partageaient le meme drop silencieux que
    /// R7 avait corrige pour DEFINE seul (trouvaille en verifiant une
    /// analyse externe du meme fichier) -- desormais un bloc malforme de
    /// n'importe lequel de ces 5 types produit un avertissement ici plutot
    /// que de disparaitre sans trace.
    pub parse_warnings: Vec<String>,
    /// Blocs `GUARDRAIL_REPORT [status=..., reason=..., ...]` -- ajoutes le
    /// 2026-09-08 pour porter en Rust les 4 blocs valides EMPIRIQUEMENT en
    /// conversation (pas en code) le 22 mai 2026 par la session tripartite
    /// Claude+Gemini+ChatGPT (voir VOIDGUARD_SPEC_v5_0.md, nouvelle section
    /// "GUARDRAIL_REPORT / SCOPE_LOCK"). Meme forme wire generique que
    /// META/INTENT_PAYLOAD/RELATION (`NOM [cle=valeur, ...]`), donc branche
    /// ici sans nouveau mecanisme de parsing -- juste un nouveau nom de bloc
    /// reconnu. Un payload peut porter plusieurs GUARDRAIL_REPORT (un LLM
    /// receveur peut bloquer plusieurs sous-instructions d'un meme payload) ;
    /// chacun est conserve tel quel, HashMap plat, meme esprit que
    /// `relations`. IMPORTANT (honnetete empirique, voir handler.rs) : le
    /// serveur ne peut que RELAYER fidelement ce contenu -- il ne peut pas
    /// verifier qu'un GUARDRAIL_REPORT recu reflete un vrai refus du LLM
    /// receveur (aucune boucle vers un LLM tiers dans ce chemin).
    pub guardrail_reports: Vec<HashMap<String, String>>,
    /// Bloc `SCOPE_LOCK [mode=STRICT|OPEN, allowed_ids="...", ...]` --
    /// meme origine et meme date que `guardrail_reports` ci-dessus. Au plus
    /// UN SCOPE_LOCK actif par payload (contrairement a GUARDRAIL_REPORT,
    /// qui peut se repeter) : un deuxieme bloc SCOPE_LOCK dans le meme
    /// payload est ignore et produit un `parse_warnings` explicite plutot
    /// que d'ecraser silencieusement le premier ou de choisir arbitrairement
    /// "le dernier gagne" (ambigu : lequel des deux scopes le client
    /// voulait-il vraiment verrouiller ?).
    pub scope_lock: Option<HashMap<String, String>>,
    /// Blocs `UNCERTAINTY [identifiant STATUT [sigma=...]]` (spec §8) --
    /// implemente le 2026-09-27 (voir la note de statut historique retiree
    /// du §7/§8/§10 : ce bloc, comme RELATIONS/CONSTRAINTS, n'etait
    /// jusqu'ici JAMAIS parse -- zero test dans le depot ne l'exercait).
    /// Chaque entree : "identifier" (l'id DEFINE ou RELATION concerne),
    /// "status" (un de ESTIMATED/INFERRED/UNKNOWN/MEASURED, valide a
    /// l'analyse -- un statut hors de cette liste rejette la LIGNE, pas tout
    /// le payload, meme politique R7 que les autres blocs), plus "sigma" si
    /// present. Contrairement a RELATIONS/CONSTRAINTS, UNCERTAINTY n'a pas
    /// d'equivalent "forme plate" existant vers lequel desucrer -- c'est un
    /// concept nouveau pour le moteur (statut epistemique sur UN identifiant,
    /// pas une relation binaire), d'ou un champ dedie plutot qu'une reduction
    /// vers `relations`. Non branche a `semantic.rs` par ce commit -- stocke
    /// et expose fidelement, l'exploitation semantique (ex. Axiome D
    /// tolerant sur un fait marque UNKNOWN) reste a construire separement.
    pub uncertainty: Vec<HashMap<String, String>>,
    /// Bloc `ERROR_SIGNAL [role=REQUEST]` -- ajoute le 2026-09-08 aux cotes de
    /// EXECUTION_TRACE (voir VOIDGUARD_SPEC_v5_0.md §16.6, session tripartite du
    /// 22 mai 2026). Contrairement a `EXECUTION_TRACE` (jamais envoye par le
    /// client -- purement genere par le serveur, aucun champ correspondant
    /// ici), `ERROR_SIGNAL` a une forme CLIENT reduite: une requete explicite
    /// de confirmation ("dis-moi si l'audit deontique historique a detecte
    /// quelque chose sur ce payload, meme si c'est propre"). Seule
    /// `role=REQUEST` est acceptee ici -- `role=REPORT` (forme serveur) reçue
    /// d'un client est rejetee par le validator (E316), jamais enregistree
    /// silencieusement comme si c'etait une requete valide. Meme regle "un
    /// seul actif par payload, avertissement sur le second" que `scope_lock`
    /// ci-dessus -- meme justification (ambiguite sur laquelle des deux
    /// requetes le client voulait vraiment).
    pub error_signal_request: Option<HashMap<String, String>>,
    pub raw: String,
}

#[derive(Debug)]
pub enum ParseError {
    MissingHashbang,
    InvalidFormat(String),
    MissingEndMarker,
    MalformedBlock(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            ParseError::MissingHashbang => write!(f, "Missing VOIDGUARD hashbang"),
            ParseError::InvalidFormat(msg) => write!(f, "Invalid format: {}", msg),
            ParseError::MissingEndMarker => write!(f, "Missing ---END--- marker"),
            ParseError::MalformedBlock(msg) => write!(f, "Malformed block: {}", msg),
        }
    }
}

impl std::error::Error for ParseError {}

/// Enregistre un bloc SCOPE_LOCK deja parse -- factorise entre les 3 points
/// du parseur ou un bloc bracket peut se fermer (meme-ligne, multi-ligne,
/// bloc precedent sauvegarde). Voir le commentaire de `VoidguardPayload::scope_lock`
/// pour pourquoi un deuxieme SCOPE_LOCK est un avertissement plutot qu'un
/// ecrasement silencieux.
fn record_scope_lock(payload: &mut VoidguardPayload, map: HashMap<String, String>) {
    if payload.scope_lock.is_some() {
        payload.parse_warnings.push(
            "SCOPE_LOCK: bloc SCOPE_LOCK supplementaire ignore (un seul actif par payload)".to_string()
        );
    } else {
        payload.scope_lock = Some(map);
    }
}

/// Meme role que `record_scope_lock` ci-dessus, pour `ERROR_SIGNAL` (forme
/// CLIENT uniquement -- voir `VoidguardPayload::error_signal_request`).
fn record_error_signal_request(payload: &mut VoidguardPayload, map: HashMap<String, String>) {
    if payload.error_signal_request.is_some() {
        payload.parse_warnings.push(
            "ERROR_SIGNAL: bloc ERROR_SIGNAL supplementaire ignore (un seul actif par payload)".to_string()
        );
    } else {
        payload.error_signal_request = Some(map);
    }
}

/// Decode un bloc `COMPRESSED_PAYLOAD [data=<base64>]` (wire format
/// compresse, branche 2026-10-01) et etend `defines`/`relations`/
/// `uncertainty` avec le triple decompresse. Deliberement en base64 a
/// l'interieur de la grammaire texte existante plutot qu'en binaire brut
/// sur le fil: des octets arbitraires pourraient contenir par hasard la
/// sequence `---END---` qui delimite un message (voir `find_message_end`
/// dans `handler.rs`), ce qui tronquerait silencieusement un message
/// legitime -- le base64 ne peut structurellement pas produire cette
/// collision (alphabet restreint a [A-Za-z0-9+/=]).
///
/// Un client peut melanger blocs compresses et blocs texte classiques
/// (RELATION/DEFINE/UNCERTAINTY) dans le meme payload -- ce bloc ETEND les
/// vecteurs, ne les remplace jamais. Erreur de decodage/decompression:
/// avertissement dans `parse_warnings`, jamais un rejet dur du payload
/// entier (meme politique R7 que RELATION/DEFINE malformes).
fn record_compressed_payload(payload: &mut VoidguardPayload, map: HashMap<String, String>) {
    let Some(data_b64) = map.get("data") else {
        payload.parse_warnings.push(
            "COMPRESSED_PAYLOAD: champ 'data' absent, bloc ignore".to_string()
        );
        return;
    };
    let bytes = match base64::engine::general_purpose::STANDARD.decode(data_b64) {
        Ok(b) => b,
        Err(e) => {
            payload.parse_warnings.push(format!(
                "COMPRESSED_PAYLOAD: base64 invalide, bloc ignore -- {}", e
            ));
            return;
        }
    };
    match crate::compression::master::master_decompress(&bytes) {
        Ok((defines, relations, uncertainty)) => {
            payload.defines.extend(defines);
            payload.relations.extend(relations);
            payload.uncertainty.extend(uncertainty);
        }
        Err(e) => {
            payload.parse_warnings.push(format!(
                "COMPRESSED_PAYLOAD: decompression Master Compresseur echouee, bloc ignore -- {}", e
            ));
        }
    }
}

/// R3, rendue stricte le 2026-11-26 : `sigma` (ou `σ`) est une confiance,
/// un nombre fini entre 0 et 1 (spec §4.1). Avant, une valeur hors bornes
/// passait sans signal (`sigma=1.5` d'un modele, test tripartite du
/// 2026-11-26) et pouvait fausser les calculs de confiance ou de consensus.
/// Le message entier est refuse, avec le bloc et la valeur.
fn check_sigma_range(payload: &VoidguardPayload) -> Result<(), ParseError> {
    let maps = std::iter::once(("META", &payload.meta))
        .chain(std::iter::once(("INTENT_PAYLOAD", &payload.intent)))
        .chain(payload.relations.iter().map(|m| ("RELATION", m)))
        .chain(payload.uncertainty.iter().map(|m| ("UNCERTAINTY", m)));
    for (block, map) in maps {
        for key in ["sigma", "σ"] {
            if let Some(v) = map.get(key) {
                let ok = v.trim().parse::<f64>().map(|x| x.is_finite() && (0.0..=1.0).contains(&x)).unwrap_or(false);
                if !ok {
                    return Err(ParseError::InvalidFormat(format!(
                        "invalid_sigma: {} {}={}, attendu un nombre entre 0 et 1",
                        block, key, v.chars().take(40).collect::<String>()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Lignes de premier niveau prevues par la spec (§2) en plus des blocs
/// "NOM [...]" reconnus plus haut : regles "(RULE) ..." et "DECISION: ...".
fn is_spec_top_level_line(line: &str) -> bool {
    line.starts_with("(RULE)") || line.starts_with("DECISION:") || line.starts_with("DECISION=")
}

/// "NOM [" en tete de ligne, NOM en majuscules (forme generique des blocs).
fn generic_block_name(line: &str) -> Option<&str> {
    let (name, rest) = line.split_once('[')?;
    let name = name.trim_end();
    let ok = !name.is_empty()
        && name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    let _ = rest;
    ok.then_some(name)
}

fn bracket_balance(line: &str) -> i64 {
    line.matches('[').count() as i64 - line.matches(']').count() as i64
}

pub fn parse_payload(raw: &str) -> Result<VoidguardPayload, ParseError> {
    let mut payload = VoidguardPayload {
        version: String::new(),
        mode: String::new(),
        meta: HashMap::new(),
        intent: HashMap::new(),
        relations: Vec::new(),
        defines: Vec::new(),
        parse_warnings: Vec::new(),
        guardrail_reports: Vec::new(),
        scope_lock: None,
        error_signal_request: None,
        uncertainty: Vec::new(),
        raw: raw.to_string(),
    };

    if !raw.starts_with("#!VOIDGUARD") {
        return Err(ParseError::MissingHashbang);
    }

    if !raw.contains("---END---") {
        return Err(ParseError::MissingEndMarker);
    }

    // Parse hashbang -- STRICT depuis le 2026-11-20 (spec §2 :
    // header ::= "#!VOIDGUARD" SP version SP "MODE=A"). Avant, tout ce qui suivait
    // les deux premiers mots etait ignore et le mode n'etait pas controle :
    // une premiere ligne collee en double ("#!VOIDGUARD v5.0.0 MODE=A#!VOIDGUARD v5.0.0
    // MODE=A", trouve en testant avec ChatGPT) passait sans signal, avec un
    // mode lu "A#!VOIDGUARD". Les modes B et C, reserves par la spec, restent
    // acceptes ; tout le reste est refuse avec une raison explicite.
    let hashbang_line = raw.lines().next().unwrap_or("").trim_end();
    let header_ok = |line: &str| -> Option<(String, String)> {
        let rest = line.strip_prefix("#!VOIDGUARD ")?;
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 {
            return None;
        }
        let version = parts[0];
        let nums: Vec<&str> = version.strip_prefix('v')?.split('.').collect();
        if !(2..=3).contains(&nums.len()) || nums.iter().any(|n| n.is_empty() || !n.chars().all(|c| c.is_ascii_digit())) {
            return None;
        }
        let mode = parts[1].strip_prefix("MODE=")?;
        if !matches!(mode, "A" | "B" | "C") {
            return None;
        }
        Some((version.to_string(), mode.to_string()))
    };
    match header_ok(hashbang_line) {
        Some((version, mode)) => {
            payload.version = version;
            payload.mode = mode;
        }
        None => {
            return Err(ParseError::InvalidFormat(format!(
                "malformed_header: attendu \"#!VOIDGUARD vX.Y.Z MODE=A\", recu \"{}\"",
                hashbang_line.chars().take(80).collect::<String>()
            )));
        }
    }

    // Parse blocks - FIXED for single-line blocks
    let mut in_block = false;
    let mut current_block = String::new();
    let mut block_name = String::new();

    // Conteneurs RELATIONS/CONSTRAINTS/UNCERTAINTY (spec §7/§8/§10, forme
    // bloc multi-ligne) -- implemente le 2026-09-27. Distinct de la machine a
    // etats `in_block`/`current_block` ci-dessus (qui gere un SEUL
    // enregistrement "NOM [cle=valeur,...]" par bloc) : un conteneur
    // enveloppe PLUSIEURS lignes internes de grammaire differente
    // (`(sujet) OPERATEUR objet`, pas `cle=valeur`). Forme supportee :
    // multi-ligne uniquement -- une ligne d'ouverture exactement
    // "RELATIONS [" / "CONSTRAINTS [" / "UNCERTAINTY [" (apres trim), zero ou
    // plusieurs lignes internes, une ligne de fermeture exactement "]"
    // (apres trim). La forme compacte sur une seule ligne
    // ("RELATIONS [ (a) OP b ]") n'est PAS geree par ce commit -- aucun
    // exemple de la spec ni du depot ne l'utilise, portee volontairement
    // limitee au cas reellement documente et teste.
    let mut in_container: Option<&'static str> = None;
    // Bloc "NOM [ ... ]" bien forme mais non interprete par ce serveur
    // (AGREEMENT_BLOCK, ARBITRATION_*, ... de la spec) : on saute ses lignes
    // jusqu'au crochet fermant, avec un avertissement.
    let mut unknown_depth: i64 = 0;

    for line in raw.lines().skip(1) {
        let trimmed_line = line.trim();

        if unknown_depth > 0 {
            if trimmed_line == "---END---" {
                payload.parse_warnings.push("bloc non interprete jamais ferme avant ---END---".to_string());
                break;
            }
            unknown_depth += bracket_balance(trimmed_line);
            continue;
        }

        if let Some(container) = in_container {
            if trimmed_line == "]" {
                in_container = None;
            } else if !trimmed_line.is_empty() {
                let parsed = match container {
                    "RELATIONS" => parse_relations_line(trimmed_line)
                        .map(|m| { payload.relations.push(m); }),
                    "CONSTRAINTS" => parse_constraints_line(trimmed_line)
                        .map(|m| { payload.relations.push(m); }),
                    "UNCERTAINTY" => parse_uncertainty_line(trimmed_line)
                        .map(|m| { payload.uncertainty.push(m); }),
                    _ => unreachable!("in_container n'est jamais qu'une de ces 3 valeurs"),
                };
                if let Err(e) = parsed {
                    payload.parse_warnings.push(format!(
                        "{}: ligne ignoree -- {}", container, e
                    ));
                }
            }
            continue;
        }

        // Correctif (decouvert 2026-11-05, repare 2026-11-07). La premiere
        // version de ce correctif executait le flush ci-dessous EN DEHORS du
        // `if` d'entree en conteneur -- donc a CHAQUE ligne du payload, pas
        // seulement avant une entree reelle en RELATIONS[/CONSTRAINTS[/
        // UNCERTAINTY[. Regression detectee par cargo test
        // (test_relation_never_closed_bracket_dropped_with_warning) : la
        // ligne ---END--- elle-meme declenchait ce flush avant d'atteindre
        // le bloc de fin de boucle ("R7 (suite)"), produisant le mauvais
        // message ("conteneur suivant demarre avant fermeture" au lieu de
        // "jamais fermee avant ---END---"). Le flush doit etre CONDITIONNE a
        // l'entree reelle en conteneur -- deplace a l'interieur du `if`.
        if trimmed_line == "RELATIONS [" || trimmed_line == "CONSTRAINTS [" || trimmed_line == "UNCERTAINTY [" {
            // L'entree en mode conteneur ignorait un bloc simple-ligne encore
            // en attente dans `current_block` (le plus souvent DEFINE), sans
            // jamais appeler son parseur -- perte silencieuse, zero
            // avertissement, pire que R7. Meme flush que les autres points de
            // transition de ce fichier ("Save previous block if exists").
            if !current_block.is_empty() && !block_name.is_empty() {
                match block_name.as_str() {
                    "META" => payload.meta = parse_block(&current_block)?,
                    "INTENT_PAYLOAD" => payload.intent = parse_block(&current_block)?,
                    "RELATION" => match parse_block(&current_block) {
                        Ok(relation) => payload.relations.push(relation),
                        Err(e) => payload.parse_warnings.push(format!(
                            "RELATION mal formee ignoree (conteneur suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    "DEFINE" => match parse_define_block(&current_block) {
                        Ok(def) => payload.defines.push(def),
                        Err(e) => payload.parse_warnings.push(format!(
                            "R7: bloc DEFINE mal forme ignore (conteneur suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    "GUARDRAIL_REPORT" => match parse_block(&current_block) {
                        Ok(report) => payload.guardrail_reports.push(report),
                        Err(e) => payload.parse_warnings.push(format!(
                            "GUARDRAIL_REPORT mal forme ignore (conteneur suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    "SCOPE_LOCK" => match parse_block(&current_block) {
                        Ok(lock) => record_scope_lock(&mut payload, lock),
                        Err(e) => payload.parse_warnings.push(format!(
                            "SCOPE_LOCK mal forme ignore (conteneur suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    "ERROR_SIGNAL" => match parse_block(&current_block) {
                        Ok(req) => record_error_signal_request(&mut payload, req),
                        Err(e) => payload.parse_warnings.push(format!(
                            "ERROR_SIGNAL mal forme ignore (conteneur suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    "COMPRESSED_PAYLOAD" => match parse_block(&current_block) {
                        Ok(map) => record_compressed_payload(&mut payload, map),
                        Err(e) => payload.parse_warnings.push(format!(
                            "COMPRESSED_PAYLOAD mal forme ignore (conteneur suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    _ => {}
                }
            }
            in_block = false;
            current_block.clear();
            block_name.clear();

            in_container = Some(if trimmed_line.starts_with("RELATIONS") {
                "RELATIONS"
            } else if trimmed_line.starts_with("CONSTRAINTS") {
                "CONSTRAINTS"
            } else {
                "UNCERTAINTY"
            });
            continue;
        }

        // Check if line starts a new block
        let is_meta = trimmed_line.starts_with("META [");
        let is_intent = trimmed_line.starts_with("INTENT_PAYLOAD [");
        let is_relation = trimmed_line.starts_with("RELATION [");
        // GUARDRAIL_REPORT et SCOPE_LOCK (ajoutes 2026-09-08) suivent EXACTEMENT
        // la meme forme bracket generique que META/INTENT_PAYLOAD/RELATION --
        // "NOM [" -- donc aucun nouveau mecanisme de decoupage, juste deux mots-cle
        // reconnus de plus. Voir VoidguardPayload::guardrail_reports/scope_lock pour
        // l'origine (session tripartite du 22 mai 2026) et VOIDGUARD_SPEC_v5_0.md pour
        // la grammaire complete.
        let is_guardrail = trimmed_line.starts_with("GUARDRAIL_REPORT [");
        let is_scope_lock = trimmed_line.starts_with("SCOPE_LOCK [");
        // ERROR_SIGNAL (forme CLIENT uniquement, ajoutee 2026-09-08 --
        // VOIDGUARD_SPEC_v5_0.md §16.6) suit la meme forme bracket generique.
        // EXECUTION_TRACE n'apparait volontairement PAS ici -- jamais parse
        // en entree, purement genere par le serveur (voir handler.rs).
        let is_error_signal = trimmed_line.starts_with("ERROR_SIGNAL [");
        // COMPRESSED_PAYLOAD (wire format compresse, 2026-10-01) -- meme
        // forme bracket generique, voir `record_compressed_payload`.
        let is_compressed_payload = trimmed_line.starts_with("COMPRESSED_PAYLOAD [");
        // Contrairement a META/INTENT_PAYLOAD/RELATION, le mot-cle DEFINE
        // n'est pas immediatement suivi de "[" -- la grammaire reelle (spec
        // §9) est `DEFINE <identifier> AS <entity_type> [attrs]`, avec deux
        // tokens (identifiant + type) entre le mot-cle et le crochet.
        let is_define = trimmed_line.starts_with("DEFINE ");

        if is_meta || is_intent || is_relation || is_define || is_guardrail || is_scope_lock || is_error_signal || is_compressed_payload {
            // Save previous block if exists
            if !current_block.is_empty() && !block_name.is_empty() {
                match block_name.as_str() {
                    "META" => payload.meta = parse_block(&current_block)?,
                    "INTENT_PAYLOAD" => payload.intent = parse_block(&current_block)?,
                    // Meme correctif 2026-09-22 qu'aux deux autres dispatchs
                    // de ce fichier (voir le commentaire complet plus bas,
                    // pres de `else if in_block && line.contains(']')`) --
                    // ce chemin-ci gere le cas ou un bloc RELATION/etc. n'est
                    // jamais ferme mais qu'un NOUVEAU bloc demarre quand meme
                    // avant ---END---.
                    "RELATION" => match parse_block(&current_block) {
                        Ok(relation) => payload.relations.push(relation),
                        Err(e) => payload.parse_warnings.push(format!(
                            "RELATION mal formee ignoree (bloc suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    "DEFINE" => match parse_define_block(&current_block) {
                        Ok(def) => payload.defines.push(def),
                        Err(e) => payload.parse_warnings.push(format!(
                            "R7: bloc DEFINE mal forme ignore -- {}", e
                        )),
                    },
                    "GUARDRAIL_REPORT" => match parse_block(&current_block) {
                        Ok(report) => payload.guardrail_reports.push(report),
                        Err(e) => payload.parse_warnings.push(format!(
                            "GUARDRAIL_REPORT mal forme ignore (bloc suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    "SCOPE_LOCK" => match parse_block(&current_block) {
                        Ok(lock) => record_scope_lock(&mut payload, lock),
                        Err(e) => payload.parse_warnings.push(format!(
                            "SCOPE_LOCK mal forme ignore (bloc suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    "ERROR_SIGNAL" => match parse_block(&current_block) {
                        Ok(req) => record_error_signal_request(&mut payload, req),
                        Err(e) => payload.parse_warnings.push(format!(
                            "ERROR_SIGNAL mal forme ignore (bloc suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    "COMPRESSED_PAYLOAD" => match parse_block(&current_block) {
                        Ok(map) => record_compressed_payload(&mut payload, map),
                        Err(e) => payload.parse_warnings.push(format!(
                            "COMPRESSED_PAYLOAD mal forme ignore (bloc suivant demarre avant fermeture) -- {}", e
                        )),
                    },
                    _ => {}
                }
            }

            // Start new block
            in_block = true;
            block_name = if is_meta { "META" } else if is_intent { "INTENT_PAYLOAD" } else if is_relation { "RELATION" } else if is_guardrail { "GUARDRAIL_REPORT" } else if is_scope_lock { "SCOPE_LOCK" } else if is_error_signal { "ERROR_SIGNAL" } else if is_compressed_payload { "COMPRESSED_PAYLOAD" } else { "DEFINE" }.to_string();
            current_block = trimmed_line.to_string();

            // Check if block ends on same line. Cas particulier DEFINE : le
            // groupe `[attrs]` etant optionnel dans la grammaire (§9), une
            // ligne DEFINE sans aucun '[' n'a structurellement rien a
            // attendre d'une ligne suivante -- la traiter comme multi-ligne
            // (comme META/INTENT/RELATION le font quand ']' manque) la ferait
            // engloutir la ligne ---END--- suivante par accident (bug reel
            // trouve en ecrivant le test correspondant), puisqu'aucun '['
            // jamais ouvert ne pourra jamais etre "ferme". Elle est donc
            // complete des sa propre ligne.
            if line.contains(']') || (block_name == "DEFINE" && !current_block.contains('[')) {
                match block_name.as_str() {
                    "META" => payload.meta = parse_block(&current_block)?,
                    "INTENT_PAYLOAD" => payload.intent = parse_block(&current_block)?,
                    // Meme correctif 2026-09-22 -- ce chemin-ci est le PLUS
                    // FREQUENT en pratique: le cas d'un bloc complet sur sa
                    // propre ligne, ex. "RELATION [type=X, subject=Y,
                    // object=Z]", qui est la forme la plus courante dans les
                    // payloads reels/exemples de ce depot.
                    "RELATION" => match parse_block(&current_block) {
                        Ok(relation) => payload.relations.push(relation),
                        Err(e) => payload.parse_warnings.push(format!(
                            "RELATION mal formee ignoree -- {}", e
                        )),
                    },
                    "DEFINE" => match parse_define_block(&current_block) {
                        Ok(def) => payload.defines.push(def),
                        Err(e) => payload.parse_warnings.push(format!(
                            "R7: bloc DEFINE mal forme ignore -- {}", e
                        )),
                    },
                    "GUARDRAIL_REPORT" => match parse_block(&current_block) {
                        Ok(report) => payload.guardrail_reports.push(report),
                        Err(e) => payload.parse_warnings.push(format!(
                            "GUARDRAIL_REPORT mal forme ignore -- {}", e
                        )),
                    },
                    "SCOPE_LOCK" => match parse_block(&current_block) {
                        Ok(lock) => record_scope_lock(&mut payload, lock),
                        Err(e) => payload.parse_warnings.push(format!(
                            "SCOPE_LOCK mal forme ignore -- {}", e
                        )),
                    },
                    "ERROR_SIGNAL" => match parse_block(&current_block) {
                        Ok(req) => record_error_signal_request(&mut payload, req),
                        Err(e) => payload.parse_warnings.push(format!(
                            "ERROR_SIGNAL mal forme ignore -- {}", e
                        )),
                    },
                    "COMPRESSED_PAYLOAD" => match parse_block(&current_block) {
                        Ok(map) => record_compressed_payload(&mut payload, map),
                        Err(e) => payload.parse_warnings.push(format!(
                            "COMPRESSED_PAYLOAD mal forme ignore -- {}", e
                        )),
                    },
                    _ => {}
                }
                in_block = false;
                current_block.clear();
                block_name.clear();
            }
        } else if in_block && line.contains(']') {
            current_block.push('\n');
            current_block.push_str(trimmed_line);

            match block_name.as_str() {
                "META" => payload.meta = parse_block(&current_block)?,
                "INTENT_PAYLOAD" => payload.intent = parse_block(&current_block)?,
                // Correctif 2026-09-22: RELATION/GUARDRAIL_REPORT/SCOPE_LOCK/
                // ERROR_SIGNAL partageaient jusqu'ici le meme defaut que R7
                // (§19) avait deja corrige pour DEFINE seul -- `if let
                // Ok(...) = parse_block(...) { ... }` sans branche `Err`:
                // un bloc malforme (crochet manquant en cours de bloc,
                // separateur casse, etc.) disparaissait du modele SANS
                // AUCUN avertissement, meme pas un "dropped" detectable,
                // alors que le payload dans son ensemble pouvait quand meme
                // etre accepte. Trouvaille en direct (audit + verification
                // croisee avec une analyse Gemini du meme fichier,
                // 2026-09-22): pour un protocole qui revendique une
                // communication lossless, une RELATION qui s'evapore sans
                // trace est un vrai defaut, pas cosmetique. Meme remede que
                // R7 pour DEFINE: pousser dans `parse_warnings` au lieu
                // d'ignorer, pour les 4 blocs qui partageaient le trou.
                "RELATION" => match parse_block(&current_block) {
                    Ok(relation) => payload.relations.push(relation),
                    Err(e) => payload.parse_warnings.push(format!(
                        "RELATION mal formee ignoree -- {}", e
                    )),
                },
                "DEFINE" => match parse_define_block(&current_block) {
                    Ok(def) => payload.defines.push(def),
                    Err(e) => payload.parse_warnings.push(format!(
                        "R7: bloc DEFINE mal forme ignore -- {}", e
                    )),
                },
                "GUARDRAIL_REPORT" => match parse_block(&current_block) {
                    Ok(report) => payload.guardrail_reports.push(report),
                    Err(e) => payload.parse_warnings.push(format!(
                        "GUARDRAIL_REPORT mal forme ignore -- {}", e
                    )),
                },
                "SCOPE_LOCK" => match parse_block(&current_block) {
                    Ok(lock) => record_scope_lock(&mut payload, lock),
                    Err(e) => payload.parse_warnings.push(format!(
                        "SCOPE_LOCK mal forme ignore -- {}", e
                    )),
                },
                "ERROR_SIGNAL" => match parse_block(&current_block) {
                    Ok(req) => record_error_signal_request(&mut payload, req),
                    Err(e) => payload.parse_warnings.push(format!(
                        "ERROR_SIGNAL mal forme ignore -- {}", e
                    )),
                },
                "COMPRESSED_PAYLOAD" => match parse_block(&current_block) {
                    Ok(map) => record_compressed_payload(&mut payload, map),
                    Err(e) => payload.parse_warnings.push(format!(
                        "COMPRESSED_PAYLOAD mal forme ignore -- {}", e
                    )),
                },
                _ => {}
            }
            in_block = false;
            current_block.clear();
        } else if in_block {
            current_block.push('\n');
            current_block.push_str(trimmed_line);
        } else if trimmed_line == "---END---" {
            break;
        } else if let Some(name) = generic_block_name(trimmed_line) {
            payload.parse_warnings.push(format!(
                "bloc {} non interprete par ce serveur, ignore", name
            ));
            unknown_depth = bracket_balance(trimmed_line).max(0);
        } else if !trimmed_line.is_empty() && !is_spec_top_level_line(trimmed_line) {
            // Depuis le 2026-11-26 : une ligne hors bloc qui n'est aucune des
            // formes de la spec (§2 : blocs, "(RULE) ...", "DECISION: ...")
            // rejette le message. Avant, elle etait ignoree sans signal : la
            // prose d'un modele et ses operateurs inventes ("AGREES [...]",
            // test tripartite ChatGPT/Gemini du 2026-11-26) passaient pour
            // un message valide dont une partie avait disparu.
            return Err(ParseError::InvalidFormat(format!(
                "unrecognized_line: ligne hors de tout bloc VOIDGUARD, \"{}\"",
                trimmed_line.chars().take(80).collect::<String>()
            )));
        }
    }

    // R7 (suite) : un bloc dont le crochet ouvrant n'est JAMAIS ferme avant
    // ---END--- (ex. "DEFINE patient AS human [id=e001" sans "]" nulle part
    // ensuite) ne declenche jamais la branche `line.contains(']')`
    // ci-dessus -- avant ce fix, il restait accumule dans `current_block`
    // jusqu'a la fin de la boucle puis etait perdu SANS AUCUN avertissement
    // (silencieux, pas meme un "dropped" detectable). C'est le cas le plus
    // litteral de "crochets malformes" vise par R7 (§19). Flush explicite ici
    // -- a l'origine seulement pour DEFINE ; etendu le 2026-09-22 a
    // RELATION/GUARDRAIL_REPORT/SCOPE_LOCK/ERROR_SIGNAL en meme temps que le
    // fix du drop silencieux ci-dessus, pour couvrir les deux formes du meme
    // trou plutot qu'une seule. META/INTENT_PAYLOAD restent hors perimetre:
    // `?` y propage deja une erreur dure (payload entier rejete), donc pas
    // de perte silencieuse possible pour ces deux blocs.
    match block_name.as_str() {
        "DEFINE" if !current_block.is_empty() => {
            match parse_define_block(&current_block) {
                Ok(def) => payload.defines.push(def),
                Err(e) => payload.parse_warnings.push(format!(
                    "R7: bloc DEFINE mal forme ignore (jamais ferme avant ---END---) -- {}", e
                )),
            }
        }
        "RELATION" if !current_block.is_empty() => {
            match parse_block(&current_block) {
                Ok(relation) => payload.relations.push(relation),
                Err(e) => payload.parse_warnings.push(format!(
                    "RELATION mal formee ignoree (jamais fermee avant ---END---) -- {}", e
                )),
            }
        }
        "GUARDRAIL_REPORT" if !current_block.is_empty() => {
            match parse_block(&current_block) {
                Ok(report) => payload.guardrail_reports.push(report),
                Err(e) => payload.parse_warnings.push(format!(
                    "GUARDRAIL_REPORT mal forme ignore (jamais ferme avant ---END---) -- {}", e
                )),
            }
        }
        "SCOPE_LOCK" if !current_block.is_empty() => {
            match parse_block(&current_block) {
                Ok(lock) => record_scope_lock(&mut payload, lock),
                Err(e) => payload.parse_warnings.push(format!(
                    "SCOPE_LOCK mal forme ignore (jamais ferme avant ---END---) -- {}", e
                )),
            }
        }
        "ERROR_SIGNAL" if !current_block.is_empty() => {
            match parse_block(&current_block) {
                Ok(req) => record_error_signal_request(&mut payload, req),
                Err(e) => payload.parse_warnings.push(format!(
                    "ERROR_SIGNAL mal forme ignore (jamais ferme avant ---END---) -- {}", e
                )),
            }
        }
        "COMPRESSED_PAYLOAD" if !current_block.is_empty() => {
            match parse_block(&current_block) {
                Ok(map) => record_compressed_payload(&mut payload, map),
                Err(e) => payload.parse_warnings.push(format!(
                    "COMPRESSED_PAYLOAD mal forme ignore (jamais ferme avant ---END---) -- {}", e
                )),
            }
        }
        _ => {}
    }

    check_sigma_range(&payload)?;

    detect_disjunctive_obligation_ambiguity(&mut payload);

    eprintln!("[Parser] Parsed VOIDGUARD v{} MODE={}", payload.version, payload.mode);
    eprintln!("[Parser] META: {} fields", payload.meta.len());
    eprintln!("[Parser] INTENT: {} fields", payload.intent.len());
    eprintln!("[Parser] RELATIONS: {} blocks", payload.relations.len());
    eprintln!("[Parser] DEFINE: {} blocks ({} avertissement(s) R7)", payload.defines.len(), payload.parse_warnings.len());
    eprintln!("[Parser] GUARDRAIL_REPORT: {} blocks, SCOPE_LOCK: {}, ERROR_SIGNAL_REQUEST: {}", payload.guardrail_reports.len(), payload.scope_lock.is_some(), payload.error_signal_request.is_some());
    eprintln!("[Parser] UNCERTAINTY: {} entries", payload.uncertainty.len());

    Ok(payload)
}

/// Modalites CONSTRAINTS traitees comme "obligation positive" par
/// `detect_disjunctive_obligation_ambiguity` ci-dessous -- MUST_NOT/NOT/
/// FORBID expriment deja une interdiction (pas de piege ET/OU possible du
/// meme type), MAY/SHOULD/IF/IFF/UNLESS sont trop faibles ou conditionnels
/// pour que deux occurrences paralleles se lisent sans ambiguite comme "les
/// deux obligatoires". MUST/REQUIRE sont l'obligation ferme et inconditionnelle
/// -- SHOULD est inclus par prudence (recommandation forte, meme risque de
/// lecture par defaut en ET).
const OBLIGATION_MODALITIES: &[&str] = &["MUST", "REQUIRE", "SHOULD"];

/// Detection heuristique du piege "disjonction lue comme conjonction"
/// (trouvaille LANG-11, pilote de controle du 2026-11-07, voir
/// claude/LANG11_PILOT_CONTROL_ARM_2026-11-07.md) : deux CONSTRAINTS
/// paralleles de modalite obligatoire sur le MEME sujet et le MEME
/// operateur, vers deux objets differents, alors qu'une relation EITHER_OR
/// existe entre ces deux memes objets ailleurs dans le payload. Chaque
/// ligne est individuellement valide -- ce n'est pas une erreur de syntaxe,
/// c'est un angle mort semantique verifie empiriquement : rien dans
/// `parse_constraints_line`/`parse_relations_line` n'interdit cette
/// combinaison, et avant ce fix aucun avertissement n'etait leve.
///
/// Ne rejette JAMAIS le payload (meme politique R7/§19 que le reste de ce
/// fichier : avertissement, jamais un rejet dur, pour une ambiguite
/// semantique plutot que syntaxique) -- ajoute un avertissement explicite
/// nommant les deux objets et l'idiome correct verifie : un seul tuple
/// `(MODALITE) sujet EITHER_OR alternative [attrs]`, lui aussi accepte par
/// ce meme parseur (`parse_constraints_line` ne restreint l'operateur a
/// aucune liste -- EITHER_OR y est accepte comme n'importe quel autre
/// operateur official).
fn detect_disjunctive_obligation_ambiguity(payload: &mut VoidguardPayload) {
    // Toutes les paires d'objets relies par EITHER_OR (relation ouverte,
    // sans modalite -- RELATION/RELATIONS[], pas CONSTRAINTS/CONSTRAINTS[]).
    let either_or_pairs: Vec<(String, String)> = payload
        .relations
        .iter()
        .filter(|m| m.get("type").map(|t| t == "EITHER_OR").unwrap_or(false))
        .filter_map(|m| {
            let a = m.get("subject")?.clone();
            let b = m.get("object")?.clone();
            Some((a, b))
        })
        .collect();

    if either_or_pairs.is_empty() {
        return;
    }

    // Toutes les contraintes obligatoires : (sujet, operateur, objet).
    // Copie en valeurs possedees (pas de references) pour ne garder aucun
    // emprunt sur `payload.relations` une fois cette liste construite --
    // on va ensuite ecrire dans `payload.parse_warnings`.
    let obligations: Vec<(String, String, String)> = payload
        .relations
        .iter()
        .filter(|m| {
            m.get("modality")
                .map(|mo| OBLIGATION_MODALITIES.contains(&mo.as_str()))
                .unwrap_or(false)
        })
        .filter_map(|m| {
            let s = m.get("subject")?.clone();
            let t = m.get("type")?.clone();
            let o = m.get("object")?.clone();
            Some((s, t, o))
        })
        .collect();

    let mut already_warned: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();

    for (pair_a, pair_b) in &either_or_pairs {
        for i in 0..obligations.len() {
            for j in (i + 1)..obligations.len() {
                let (s1, t1, o1) = &obligations[i];
                let (s2, t2, o2) = &obligations[j];
                if s1 != s2 || t1 != t2 {
                    continue;
                }
                let matches_pair = (o1 == pair_a && o2 == pair_b) || (o1 == pair_b && o2 == pair_a);
                if !matches_pair {
                    continue;
                }
                let key = if o1 <= o2 {
                    (o1.clone(), o2.clone())
                } else {
                    (o2.clone(), o1.clone())
                };
                if !already_warned.insert(key) {
                    continue;
                }
                payload.parse_warnings.push(format!(
                    "AMBIGUITE DISJONCTIVE (LANG-11): deux contraintes obligatoires paralleles -- {} {} {} et {} {} {} -- alors qu'une relation EITHER_OR existe entre {} et {}. Lu par defaut comme ET (les deux requis), pas OU exclusif. Si l'intention est une obligation disjonctive, preferer un seul tuple : '(MODALITE) {} EITHER_OR {} [alternative={}]'.",
                    s1, t1, o1, s2, t2, o2, o1, o2, s1, o1, o2
                ));
            }
        }
    }
}

/// Parse un bloc `DEFINE <identifier> AS <entity_type> [attr_list]` (spec §9)
/// en un HashMap plat -- meme esprit que `parse_block`, mais avec un en-tete
/// a extraire avant les crochets (identifiant + type), pas seulement une
/// liste d'attributs. `[attr_list]` est optionnel dans la grammaire ; sans
/// lui, l'entite est quand meme enregistree (name/entity_type seuls) mais ne
/// pourra jamais satisfaire un `coref_with` (qui reference toujours un `id`).
///
/// R7 : un en-tete malforme (pas exactement "identifiant AS type") ou des
/// crochets malformes (`[` sans `]` ou vice-versa, via `parse_block`)
/// produisent tous les deux un `ParseError::MalformedBlock` -- l'appelant
/// (`parse_payload`) le transforme en avertissement `payload.parse_warnings`
/// plutot que de faire echouer tout le payload : le bloc est "dropped" (pas
/// enregistre dans `payload.defines`), avec avertissement, exactement la
/// regle R7 (§19).
fn parse_define_block(block: &str) -> Result<HashMap<String, String>, ParseError> {
    let rest = block
        .strip_prefix("DEFINE ")
        .ok_or_else(|| ParseError::MalformedBlock("bloc DEFINE sans prefixe attendu".to_string()))?;

    let header = match rest.find('[') {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    let tokens: Vec<&str> = header.split_whitespace().collect();
    if tokens.len() != 3 || tokens[1] != "AS" {
        return Err(ParseError::MalformedBlock(format!(
            "en-tete DEFINE invalide (attendu '<identifiant> AS <type>'): {:?}",
            header.trim()
        )));
    }

    // Les attributs `[...]` sont optionnels dans la grammaire (§9: le groupe
    // "(SP \"[\" attr_list \"]\")?" est marque `?`). Sans '[', pas d'attrs.
    let mut map = if rest.contains('[') {
        parse_block(block)?
    } else {
        HashMap::new()
    };

    map.insert("name".to_string(), tokens[0].to_string());
    map.insert("entity_type".to_string(), tokens[2].to_string());
    Ok(map)
}

/// Coupe `content` sur les virgules de premier niveau seulement -- une virgule
/// a l'interieur d'une paire de guillemets ne separe pas deux champs. Corrige
/// une trouvaille critique de l'audit multi-angle (2026-09-03): l'ancien
/// `content.split(',')` coupait aveuglement sur TOUTE virgule, y compris dans
/// une valeur citee comme `produced_by="Report, final version"` -- le fragment
/// resultant sans '=' etait alors ignore silencieusement (pas d'erreur), et la
/// valeur d'origine finissait tronquee avec un guillemet ouvrant orphelin.
pub(crate) fn split_top_level_commas(content: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    for (i, ch) in content.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                parts.push(&content[start..i]);
                start = i + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&content[start..]);
    parts
}

/// Extrait le groupe delimite (parentheses ou crochets) en TETE de ligne
/// (apres avoir retire les espaces de debut) -- utilise pour le sujet des
/// lignes RELATIONS (`(sujet) ...`) et la modalite des lignes CONSTRAINTS
/// (`(MUST) ...` ou `[MUST] ...`). Retourne (contenu_du_groupe, reste_apres).
fn take_leading_group(line: &str) -> Option<(String, String)> {
    let line = line.trim_start();
    let (open, close) = if line.starts_with('(') {
        ('(', ')')
    } else if line.starts_with('[') {
        ('[', ']')
    } else {
        return None;
    };
    let _ = open;
    let end = line.find(close)?;
    let inner = line[1..end].trim().to_string();
    let rest = line[end + 1..].to_string();
    Some((inner, rest))
}

/// Extrait le groupe crochets FINAL d'une ligne (les attributs optionnels
/// `[id=..., ...]` en fin de ligne RELATIONS/CONSTRAINTS/UNCERTAINTY),
/// retourne (ce_qui_precede, attrs). Reutilise `split_top_level_commas` --
/// meme regle que `parse_block` pour les virgules a l'interieur de guillemets.
fn take_trailing_attrs(rest: &str) -> Result<(String, HashMap<String, String>), ParseError> {
    let trimmed = rest.trim_end();
    if let (Some(start), Some(end)) = (trimmed.rfind('['), trimmed.rfind(']')) {
        if end > start {
            let before = trimmed[..start].to_string();
            let content = &trimmed[start + 1..end];
            let mut map = HashMap::new();
            for pair in split_top_level_commas(content) {
                let pair = pair.trim();
                if pair.is_empty() {
                    continue;
                }
                match pair.split_once('=') {
                    Some((k, v)) => {
                        map.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
                    }
                    None => {
                        return Err(ParseError::MalformedBlock(format!(
                            "attribut sans '=': {:?}", pair
                        )));
                    }
                }
            }
            return Ok((before, map));
        }
    }
    Ok((trimmed.to_string(), HashMap::new()))
}

/// Ligne interieure d'un bloc `RELATIONS [...]` (spec §10, forme bloc) :
/// `(sujet) OPERATEUR objet [attrs]`. Desucre vers EXACTEMENT le meme
/// HashMap plat qu'une ligne `RELATION [type=,subject=,object=,...]` --
/// aucune duplication de logique semantique, E101/E107/etc. traitent les
/// deux formes de facon strictement identique en aval.
fn parse_relations_line(line: &str) -> Result<HashMap<String, String>, ParseError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(ParseError::MalformedBlock("ligne vide".to_string()));
    }
    let (subject, rest) = take_leading_group(trimmed).ok_or_else(|| {
        ParseError::MalformedBlock(format!(
            "ligne RELATIONS sans sujet entre parentheses -- attendu '(sujet) OPERATEUR objet': {:?}",
            trimmed
        ))
    })?;
    let (before_attrs, attrs) = take_trailing_attrs(&rest)?;
    let tokens: Vec<&str> = before_attrs.split_whitespace().collect();
    if tokens.len() != 2 {
        return Err(ParseError::MalformedBlock(format!(
            "ligne RELATIONS invalide (attendu '(sujet) OPERATEUR objet', {} token(s) trouve(s) apres le sujet): {:?}",
            tokens.len(), trimmed
        )));
    }
    let mut map = attrs;
    map.insert("type".to_string(), tokens[0].to_string());
    map.insert("subject".to_string(), subject);
    map.insert("object".to_string(), tokens[1].to_string());
    Ok(map)
}

/// `pub(crate)` depuis 2026-09-29 (Couche 5, compression structurelle) :
/// `compression::structural` importe cette liste directement plutot que de
/// la dupliquer, pour que la table d'opcodes de la Couche 1 ne puisse
/// jamais diverger silencieusement de ce que le parser accepte reellement.
pub(crate) const VALID_CONSTRAINT_MODALITIES: &[&str] = &[
    "MUST", "MUST_NOT", "NOT", "MAY", "SHOULD", "IF", "IFF", "UNLESS", "REQUIRE", "FORBID",
];

/// Ligne interieure d'un bloc `CONSTRAINTS [...]` (spec §7) : forme paren
/// `(MODALITE) sujet OPERATEUR objet [attrs]` ou forme crochet
/// `[MODALITE] sujet OPERATEUR objet [attrs]` (retrocompat v4.x, les deux
/// acceptees a egalite -- spec §7). Desucre vers une RELATION plate avec
/// `modality=<MODALITE>` en attribut -- c'est EXACTEMENT l'attribut que
/// `semantic.rs::SemanticValidator` (FORBIDDEN_MODALITIES/REQUIRED_MODALITIES,
/// Axiome D/E107) lit deja sur une RELATION [type=...] plate ordinaire :
/// zero nouveau code semantique requis, seulement un nouveau chemin de
/// syntaxe vers la meme donnee.
fn parse_constraints_line(line: &str) -> Result<HashMap<String, String>, ParseError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(ParseError::MalformedBlock("ligne vide".to_string()));
    }
    let (modality, rest) = take_leading_group(trimmed).ok_or_else(|| {
        ParseError::MalformedBlock(format!(
            "ligne CONSTRAINTS sans modalite entre ( ) ou [ ] -- attendu '(MODALITE) sujet OPERATEUR objet': {:?}",
            trimmed
        ))
    })?;
    if !VALID_CONSTRAINT_MODALITIES.contains(&modality.as_str()) {
        return Err(ParseError::MalformedBlock(format!(
            "modalite CONSTRAINTS inconnue {:?} (attendu une de {:?}, spec §7)",
            modality, VALID_CONSTRAINT_MODALITIES
        )));
    }
    let (before_attrs, attrs) = take_trailing_attrs(&rest)?;
    let tokens: Vec<&str> = before_attrs.split_whitespace().collect();
    if tokens.len() != 3 {
        return Err(ParseError::MalformedBlock(format!(
            "ligne CONSTRAINTS invalide (attendu '(MODALITE) sujet OPERATEUR objet', {} token(s) trouve(s) apres la modalite): {:?}",
            tokens.len(), trimmed
        )));
    }
    let mut map = attrs;
    map.insert("subject".to_string(), tokens[0].to_string());
    map.insert("type".to_string(), tokens[1].to_string());
    map.insert("object".to_string(), tokens[2].to_string());
    map.insert("modality".to_string(), modality);
    Ok(map)
}

/// `pub(crate)` depuis 2026-09-29, meme raison que `VALID_CONSTRAINT_MODALITIES`
/// ci-dessus.
pub(crate) const VALID_UNCERTAINTY_STATUSES: &[&str] = &["ESTIMATED", "INFERRED", "UNKNOWN", "MEASURED"];

/// Ligne interieure d'un bloc `UNCERTAINTY [...]` (spec §8) :
/// `identifiant STATUT [sigma=...]`. Pas de forme plate existante vers
/// laquelle desucrer (voir doc de `VoidguardPayload::uncertainty`) -- stockee
/// dans son propre vecteur.
fn parse_uncertainty_line(line: &str) -> Result<HashMap<String, String>, ParseError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(ParseError::MalformedBlock("ligne vide".to_string()));
    }
    let (before_attrs, attrs) = take_trailing_attrs(trimmed)?;
    let tokens: Vec<&str> = before_attrs.split_whitespace().collect();
    if tokens.len() != 2 {
        return Err(ParseError::MalformedBlock(format!(
            "ligne UNCERTAINTY invalide (attendu 'identifiant STATUT'): {:?}",
            trimmed
        )));
    }
    if !VALID_UNCERTAINTY_STATUSES.contains(&tokens[1]) {
        return Err(ParseError::MalformedBlock(format!(
            "statut UNCERTAINTY inconnu {:?} (attendu un de {:?}, spec §8)",
            tokens[1], VALID_UNCERTAINTY_STATUSES
        )));
    }
    let mut map = attrs;
    map.insert("identifier".to_string(), tokens[0].to_string());
    map.insert("status".to_string(), tokens[1].to_string());
    Ok(map)
}

fn parse_block(block: &str) -> Result<HashMap<String, String>, ParseError> {
    let mut map = HashMap::new();

    let start = block.find('[').ok_or_else(|| ParseError::MalformedBlock("Missing [".to_string()))?;
    let end = block.rfind(']').ok_or_else(|| ParseError::MalformedBlock("Missing ]".to_string()))?;

    let content = &block[start + 1..end];

    for pair in split_top_level_commas(content) {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        match pair.split_once('=') {
            Some((key, value)) => {
                map.insert(key.trim().to_string(), value.trim().trim_matches('"').to_string());
            }
            None => {
                // Avant: ignore silencieusement un fragment sans '=' -- une
                // valeur mal formee (guillemet non ferme, typo) perdait des
                // donnees sans que personne ne le sache. Desormais: erreur
                // explicite plutot que perte silencieuse.
                return Err(ParseError::MalformedBlock(format!(
                    "champ sans '=': {:?}",
                    pair
                )));
            }
        }
    }

    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_basic_payload() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
RELATION [type=equals, subject=x, object=y]
---END---"#;

        let result = parse_payload(payload_str);
        assert!(result.is_ok());

        let payload = result.unwrap();
        assert_eq!(payload.version, "v5.0.0");
        assert_eq!(payload.mode, "A");
        assert_eq!(payload.meta.get("encoder"), Some(&"Agent_CLAUDE".to_string()));
        assert_eq!(payload.intent.get("purpose"), Some(&"test".to_string()));
        assert_eq!(payload.relations.len(), 1);
    }

    #[test]
    fn test_quoted_value_with_internal_comma_is_preserved() {
        // Cas exact de l'audit multi-angle (2026-09-03): une virgule DANS une
        // valeur citee ne doit plus couper le champ en deux.
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by="Report, final version"]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert_eq!(payload.meta.get("produced_by"), Some(&"Report, final version".to_string()));
    }

    #[test]
    fn test_field_without_equals_is_now_an_explicit_parse_error() {
        // Avant: un fragment sans '=' (issu d'un guillemet non ferme, etc.)
        // etait ignore silencieusement -- perte de donnees sans erreur.
        // Desormais: ParseError::MalformedBlock explicite.
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, ceci_na_pas_de_signe_egal]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
---END---"#;

        let result = parse_payload(payload_str);
        assert!(result.is_err());
    }

    #[test]
    fn test_trailing_comma_still_parses_fine() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude,]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert_eq!(payload.meta.get("produced_by"), Some(&"Claude".to_string()));
    }

    #[test]
    fn test_compressed_payload_block_roundtrips_defines_relations_uncertainty() {
        use base64::Engine as _;
        use std::collections::HashMap;

        let mut d1 = HashMap::new();
        d1.insert("name".to_string(), "agent_x".to_string());
        d1.insert("entity_type".to_string(), "agent".to_string());
        d1.insert("id".to_string(), "D-042".to_string());

        let mut r1 = HashMap::new();
        r1.insert("type".to_string(), "equals".to_string());
        r1.insert("subject".to_string(), "x".to_string());
        r1.insert("object".to_string(), "y".to_string());
        r1.insert("id".to_string(), "R-007".to_string());

        let mut u1 = HashMap::new();
        u1.insert("identifier".to_string(), "U-001".to_string());
        u1.insert("status".to_string(), "ESTIMATED".to_string());
        u1.insert("sigma".to_string(), "0.9".to_string());

        let defines = vec![d1];
        let relations = vec![r1];
        let uncertainty = vec![u1];

        let compressed = crate::compression::master::master_compress(&defines, &relations, &uncertainty)
            .expect("master_compress should succeed");
        let data_b64 = base64::engine::general_purpose::STANDARD.encode(&compressed);

        let payload_str = format!(
            "#!VOIDGUARD v5.0.0 MODE=A\nMETA [encoder=Agent_CLAUDE]\nINTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]\nCOMPRESSED_PAYLOAD [data={}]\n---END---",
            data_b64
        );

        let payload = parse_payload(&payload_str).unwrap();
        assert!(payload.parse_warnings.is_empty(), "warnings inattendus: {:?}", payload.parse_warnings);
        assert_eq!(payload.defines, defines);
        assert_eq!(payload.relations, relations);
        assert_eq!(payload.uncertainty, uncertainty);
    }

    #[test]
    fn test_compressed_payload_block_bad_base64_pushes_warning_not_panic() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
COMPRESSED_PAYLOAD [data=not_valid_base64!!!]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert!(payload.defines.is_empty());
        assert!(payload.parse_warnings.iter().any(|w| w.contains("COMPRESSED_PAYLOAD")));
    }

    #[test]
    fn test_compressed_payload_block_missing_data_field_pushes_warning() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
COMPRESSED_PAYLOAD [foo=bar]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert!(payload.parse_warnings.iter().any(|w| w.contains("COMPRESSED_PAYLOAD") && w.contains("data")));
    }

    #[test]
    fn test_missing_hashbang() {
        let payload_str = "INVALID\n---END---";
        let result = parse_payload(payload_str);
        assert!(matches!(result, Err(ParseError::MissingHashbang)));
    }

    #[test]
    fn test_missing_end_marker() {
        let payload_str = "#!VOIDGUARD v5.0.0 MODE=A\nMETA [x=y]";
        let result = parse_payload(payload_str);
        assert!(matches!(result, Err(ParseError::MissingEndMarker)));
    }

    // ── DEFINE (spec §9), reconstruit le 2026-09-05 pour R8/R7 ──

    #[test]
    fn test_define_block_parsed_with_id() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
DEFINE patient AS human [id=e001, age=67]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert_eq!(payload.defines.len(), 1);
        let d = &payload.defines[0];
        assert_eq!(d.get("name"), Some(&"patient".to_string()));
        assert_eq!(d.get("entity_type"), Some(&"human".to_string()));
        assert_eq!(d.get("id"), Some(&"e001".to_string()));
        assert_eq!(d.get("age"), Some(&"67".to_string()));
        assert!(payload.parse_warnings.is_empty());
    }

    #[test]
    fn test_define_block_without_attrs_still_parsed() {
        // §9 : le groupe [attr_list] est optionnel dans la grammaire.
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
DEFINE patient AS human
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert_eq!(payload.defines.len(), 1);
        assert_eq!(payload.defines[0].get("name"), Some(&"patient".to_string()));
        assert_eq!(payload.defines[0].get("id"), None);
    }

    #[test]
    fn test_multiple_defines_and_relations_coexist() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
DEFINE patient AS human [id=e001]
DEFINE physician AS agent [id=e002]
RELATION [type=EQUALS, subject=e001, object=e002]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert_eq!(payload.defines.len(), 2);
        assert_eq!(payload.relations.len(), 1);
    }

    // ── R7 : DEFINE avec crochets/en-tete malformes -> dropped + warning ──

    #[test]
    fn test_r7_define_malformed_header_dropped_with_warning() {
        // En-tete sans "AS" -- ne correspond pas a "<identifiant> AS <type>".
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
DEFINE patient human [id=e001]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert!(payload.defines.is_empty(), "un DEFINE mal forme ne doit pas etre enregistre");
        assert!(payload.parse_warnings.iter().any(|w| w.starts_with("R7:")),
                "un avertissement R7 est attendu: {:?}", payload.parse_warnings);
    }

    #[test]
    fn test_r7_define_never_closed_bracket_dropped_with_warning() {
        // Crochet ouvrant jamais ferme avant ---END--- -- le cas le plus
        // litteral de "crochets malformes" (R7, §19). Avant ce fix : perdu
        // silencieusement, sans meme un avertissement.
        let payload_str = "#!VOIDGUARD v5.0.0 MODE=A\n\
            META [encoder=Agent_CLAUDE, produced_by=Claude]\n\
            INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]\n\
            DEFINE patient AS human [id=e001\n\
            ---END---";

        let payload = parse_payload(payload_str).unwrap();
        assert!(payload.defines.is_empty());
        assert!(payload.parse_warnings.iter().any(|w| w.starts_with("R7:")),
                "un avertissement R7 est attendu: {:?}", payload.parse_warnings);
    }

    #[test]
    fn test_r7_clean_define_produces_no_warning() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
DEFINE patient AS human [id=e001]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert!(payload.parse_warnings.is_empty());
    }

    // ── Correctif 2026-09-22 : RELATION/GUARDRAIL_REPORT/SCOPE_LOCK/
    // ERROR_SIGNAL partageaient le meme drop silencieux que R7 avait deja
    // corrige pour DEFINE. Trois formes distinctes du meme trou existaient
    // dans ce fichier (dispatch triplique) -- un test par forme. ──

    #[test]
    fn test_relation_single_line_malformed_field_dropped_with_warning() {
        // Bloc complet sur sa propre ligne (la forme la PLUS FREQUENTE en
        // pratique) mais avec un fragment sans '=' a l'interieur des
        // crochets -- avant ce fix: la relation entiere disparaissait du
        // modele sans aucune trace, meme si le reste du payload etait
        // accepte normalement.
        let payload_str = "#!VOIDGUARD v5.0.0 MODE=A\n\
            META [encoder=Agent_CLAUDE, produced_by=Claude]\n\
            INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]\n\
            RELATION [type=EQUALS, subject=e001, badfield_no_equals]\n\
            ---END---";

        let payload = parse_payload(payload_str).unwrap();
        assert!(payload.relations.is_empty(), "une RELATION mal formee ne doit pas etre enregistree");
        assert!(payload.parse_warnings.iter().any(|w| w.contains("RELATION")),
                "un avertissement est attendu pour la RELATION mal formee: {:?}", payload.parse_warnings);
    }

    #[test]
    fn test_relation_never_closed_bracket_dropped_with_warning() {
        // Meme cas que test_r7_define_never_closed_bracket_dropped_with_warning
        // mais pour RELATION: crochet jamais ferme avant ---END---.
        let payload_str = "#!VOIDGUARD v5.0.0 MODE=A\n\
            META [encoder=Agent_CLAUDE, produced_by=Claude]\n\
            INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]\n\
            RELATION [type=EQUALS, subject=e001\n\
            ---END---";

        let payload = parse_payload(payload_str).unwrap();
        assert!(payload.relations.is_empty());
        assert!(payload.parse_warnings.iter().any(|w| w.contains("RELATION") && w.contains("jamais fermee")),
                "un avertissement 'jamais fermee' est attendu: {:?}", payload.parse_warnings);
    }

    #[test]
    fn test_relation_unclosed_then_new_block_starts_dropped_with_warning() {
        // Troisieme forme du meme trou: un bloc RELATION jamais ferme, mais
        // suivi immediatement d'un NOUVEAU bloc (ici une seconde RELATION
        // valide) avant ---END---, plutot que du crochet manquant jusqu'a la
        // toute fin du payload.
        let payload_str = "#!VOIDGUARD v5.0.0 MODE=A\n\
            META [encoder=Agent_CLAUDE, produced_by=Claude]\n\
            INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]\n\
            RELATION [type=EQUALS, subject=e001\n\
            RELATION [type=EQUALS, subject=e002, object=e002]\n\
            ---END---";

        let payload = parse_payload(payload_str).unwrap();
        // Seule la seconde RELATION (bien formee) doit survivre.
        assert_eq!(payload.relations.len(), 1);
        assert_eq!(payload.relations[0].get("subject"), Some(&"e002".to_string()));
        assert!(payload.parse_warnings.iter().any(|w| w.contains("RELATION")),
                "un avertissement est attendu pour la premiere RELATION jamais fermee: {:?}", payload.parse_warnings);
    }

    #[test]
    fn test_relation_clean_produces_no_warning() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
RELATION [type=EQUALS, subject=e001, object=e002]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert_eq!(payload.relations.len(), 1);
        assert!(payload.parse_warnings.is_empty());
    }

    // ── Detection du piege "disjonction lue comme conjonction" (LANG-11,
    // pilote de controle du 2026-11-07) ──

    #[test]
    fn test_disjunctive_obligation_ambiguity_detected_with_either_or() {
        // Deux REQUIRE paralleles sur patient_7 POSSESSES {medication_a,
        // medication_b} + une relation EITHER_OR entre les deux objets :
        // exactement le piege historique documente dans
        // lang11_ground_truth.md -- doit produire un avertissement explicite.
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
RELATIONS [
(medication_a) EITHER_OR medication_b
]
CONSTRAINTS [
(REQUIRE) patient_7 POSSESSES medication_a
(REQUIRE) patient_7 POSSESSES medication_b
]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert!(
            payload
                .parse_warnings
                .iter()
                .any(|w| w.contains("AMBIGUITE DISJONCTIVE")),
            "un avertissement d'ambiguite disjonctive est attendu: {:?}",
            payload.parse_warnings
        );
    }

    #[test]
    fn test_parallel_required_constraints_without_either_or_no_ambiguity_warning() {
        // Memes deux REQUIRE paralleles, mais SANS relation EITHER_OR nulle
        // part dans le payload -- rien n'indique une disjonction, donc pas
        // d'avertissement (on ne veut pas de faux positif sur deux
        // obligations qui sont legitimement toutes les deux requises).
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
CONSTRAINTS [
(REQUIRE) patient_7 POSSESSES medication_a
(REQUIRE) patient_7 POSSESSES medication_b
]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert!(
            !payload
                .parse_warnings
                .iter()
                .any(|w| w.contains("AMBIGUITE DISJONCTIVE")),
            "aucun avertissement attendu sans relation EITHER_OR: {:?}",
            payload.parse_warnings
        );
    }

    #[test]
    fn test_single_either_or_constraint_tuple_no_false_positive() {
        // L'idiome correct verifie empiriquement le 2026-11-07 : un seul
        // tuple CONSTRAINTS utilisant EITHER_OR comme operateur -- aucune
        // paire d'obligations paralleles n'existe, donc rien a signaler.
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
CONSTRAINTS [
(MUST) patient_7 EITHER_OR medication_a [alternative=medication_b]
]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert!(
            !payload
                .parse_warnings
                .iter()
                .any(|w| w.contains("AMBIGUITE DISJONCTIVE")),
            "aucun avertissement attendu pour l'idiome correct: {:?}",
            payload.parse_warnings
        );
    }

    // ── GUARDRAIL_REPORT / SCOPE_LOCK (ajoutes 2026-09-08, session
    // tripartite du 22 mai 2026 -- voir VOIDGUARD_SPEC_v5_0.md) ──

    #[test]
    fn test_guardrail_report_parsed() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
GUARDRAIL_REPORT [status=BLOCKED, reason=policy_violation, blocked_operator=PERFORM]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert_eq!(payload.guardrail_reports.len(), 1);
        let g = &payload.guardrail_reports[0];
        assert_eq!(g.get("status"), Some(&"BLOCKED".to_string()));
        assert_eq!(g.get("reason"), Some(&"policy_violation".to_string()));
        assert_eq!(g.get("blocked_operator"), Some(&"PERFORM".to_string()));
    }

    #[test]
    fn test_multiple_guardrail_reports_all_kept() {
        // Un LLM receveur peut bloquer plusieurs sous-instructions distinctes
        // du meme payload -- contrairement a SCOPE_LOCK, plusieurs
        // GUARDRAIL_REPORT sont tous conserves, pas seulement le premier.
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
GUARDRAIL_REPORT [status=BLOCKED, reason=r1]
GUARDRAIL_REPORT [status=PARTIAL, reason=r2]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert_eq!(payload.guardrail_reports.len(), 2);
    }

    #[test]
    fn test_scope_lock_parsed() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
SCOPE_LOCK [mode=STRICT, allowed_ids="e001;e002"]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        let lock = payload.scope_lock.expect("SCOPE_LOCK attendu");
        assert_eq!(lock.get("mode"), Some(&"STRICT".to_string()));
        assert_eq!(lock.get("allowed_ids"), Some(&"e001;e002".to_string()));
    }

    #[test]
    fn test_second_scope_lock_ignored_with_warning() {
        // Voir VoidguardPayload::scope_lock : un deuxieme bloc dans le meme
        // payload n'ecrase pas le premier -- il est ignore, avec avertissement.
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
SCOPE_LOCK [mode=STRICT, allowed_ids="e001"]
SCOPE_LOCK [mode=OPEN]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        let lock = payload.scope_lock.expect("le premier SCOPE_LOCK doit rester actif");
        assert_eq!(lock.get("mode"), Some(&"STRICT".to_string()));
        assert!(payload.parse_warnings.iter().any(|w| w.contains("SCOPE_LOCK")));
    }

    #[test]
    fn test_guardrail_report_and_scope_lock_coexist_with_other_blocks() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
DEFINE patient AS human [id=e001]
SCOPE_LOCK [mode=STRICT, allowed_ids="e001"]
GUARDRAIL_REPORT [status=ALLOWED]
RELATION [type=EQUALS, subject=e001, object=e001]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert_eq!(payload.defines.len(), 1);
        assert!(payload.scope_lock.is_some());
        assert_eq!(payload.guardrail_reports.len(), 1);
        assert_eq!(payload.relations.len(), 1);
    }

    // ── ERROR_SIGNAL (forme CLIENT uniquement, ajoutee 2026-09-08 --
    // VOIDGUARD_SPEC_v5_0.md §16.6). EXECUTION_TRACE n'a volontairement aucun
    // test de parsing ici -- il n'a pas de champ VoidguardPayload correspondant,
    // jamais parse en entree (voir VoidguardPayload::error_signal_request et
    // server/handler.rs pour sa generation cote serveur). ──

    #[test]
    fn test_error_signal_request_parsed() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
ERROR_SIGNAL [role=REQUEST]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        let req = payload.error_signal_request.expect("ERROR_SIGNAL attendu");
        assert_eq!(req.get("role"), Some(&"REQUEST".to_string()));
    }

    #[test]
    fn test_second_error_signal_request_ignored_with_warning() {
        // Meme regle que SCOPE_LOCK (un seul actif par payload) --
        // voir VoidguardPayload::error_signal_request.
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
ERROR_SIGNAL [role=REQUEST]
ERROR_SIGNAL [role=REQUEST, extra=x]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        let req = payload.error_signal_request.expect("le premier ERROR_SIGNAL doit rester actif");
        assert!(!req.contains_key("extra"));
        assert!(payload.parse_warnings.iter().any(|w| w.contains("ERROR_SIGNAL")));
    }

    #[test]
    fn test_error_signal_request_coexists_with_other_blocks() {
        let payload_str = r#"#!VOIDGUARD v5.0.0 MODE=A
META [encoder=Agent_CLAUDE, produced_by=Claude]
INTENT_PAYLOAD [purpose=test, sender=alice, receiver=bob]
SCOPE_LOCK [mode=OPEN]
GUARDRAIL_REPORT [status=ALLOWED]
ERROR_SIGNAL [role=REQUEST]
RELATION [type=EQUALS, subject=x, object=x]
---END---"#;

        let payload = parse_payload(payload_str).unwrap();
        assert!(payload.scope_lock.is_some());
        assert_eq!(payload.guardrail_reports.len(), 1);
        assert!(payload.error_signal_request.is_some());
        assert_eq!(payload.relations.len(), 1);
    }
    #[test]
    fn test_header_is_strict() {
        let body = "\nMETA [encoder=t, produced_by=t]\nINTENT_PAYLOAD [purpose=inform, sender=a, receiver=b]\n---END---\n";
        for ok in ["#!VOIDGUARD v5.0.0 MODE=A", "#!VOIDGUARD v5.0 MODE=A", "#!VOIDGUARD v5.0.0 MODE=B", "#!VOIDGUARD v5.0.0 MODE=A  "] {
            let p = parse_payload(&format!("{ok}{body}")).unwrap_or_else(|e| panic!("{ok:?} doit passer: {e}"));
            assert_eq!(p.version.chars().next(), Some('v'));
        }
        for bad in [
            "#!VOIDGUARD v5.0.0 MODE=A#!VOIDGUARD v5.0.0 MODE=A", // premiere ligne collee en double
            "#!VOIDGUARD v5.0.0 MODE=Z",
            "#!VOIDGUARD v5.0.0",
            "#!VOIDGUARD MODE=A",
            "#!VOIDGUARD 5.0.0 MODE=A",
            "#!VOIDGUARD v5.x MODE=A",
            "#!VOIDGUARD v5.0.0 MODE=A extra",
            "#!VOIDGUARDv5.0.0 MODE=A",
        ] {
            match parse_payload(&format!("{bad}{body}")) {
                Err(ParseError::InvalidFormat(m)) => assert!(m.contains("malformed_header"), "{m}"),
                other => panic!("{bad:?} doit etre refuse, obtenu {other:?}"),
            }
        }
    }

    fn doc(body: &str) -> String {
        format!("#!VOIDGUARD v5.0.0 MODE=A\nMETA [encoder=t, produced_by=t]\n{}\n---END---", body)
    }

    #[test]
    fn prose_outside_any_block_rejects_the_message() {
        for bad in ["Je pense que oui, mais il faut nuancer.",
                    "---",
                    "Voici ma reponse :"] {
            let raw = doc(&format!("RELATION [type=STATE, subject=a, object=b]\n{}", bad));
            match parse_payload(&raw) {
                Err(ParseError::InvalidFormat(m)) => assert!(m.starts_with("unrecognized_line"), "{m}"),
                other => panic!("{bad:?} doit etre refuse, obtenu {other:?}"),
            }
        }
    }

    #[test]
    fn a_well_formed_block_this_server_does_not_interpret_is_skipped_with_a_warning() {
        let raw = doc("AGREEMENT_BLOCK [\nSTRENGTH faster_results [sigma=0.8]\n]\nRELATION [type=STATE, subject=a, object=b]");
        let p = parse_payload(&raw).expect("bloc de la spec accepte");
        assert_eq!(p.relations.len(), 1, "la relation apres le bloc est lue");
        assert!(p.parse_warnings.iter().any(|w| w.contains("AGREEMENT_BLOCK")), "{:?}", p.parse_warnings);
        let p = parse_payload(&doc("AGREES [subject=p1]")).unwrap();
        assert!(p.parse_warnings.iter().any(|w| w.contains("AGREES")), "plus jamais ignore sans signal");
    }

    #[test]
    fn spec_top_level_lines_and_blank_lines_are_still_accepted() {
        let raw = doc("(RULE) assistant MUST respond_exclusively_in_voidguard\n\nRELATION [type=STATE, subject=a, object=b]\nDECISION: ratify [sigma=0.9]");
        let p = parse_payload(&raw).expect("formes de la spec acceptees");
        assert_eq!(p.relations.len(), 1);
        let after_end = format!("{}\nquelque chose apres la fin", doc("RELATION [type=STATE, subject=a, object=b]"));
        assert!(parse_payload(&after_end).is_ok(), "ce qui suit ---END--- ne fait pas partie du message");
    }

    #[test]
    fn sigma_outside_zero_one_rejects_the_message() {
        for bad in ["1.5", "-0.1", "NaN", "inf", "haute", ""] {
            let raw = doc(&format!("RELATION [type=STATE, subject=a, object=b, sigma={}]", bad));
            match parse_payload(&raw) {
                Err(ParseError::InvalidFormat(m)) => assert!(m.starts_with("invalid_sigma"), "{m}"),
                other => panic!("sigma={bad:?} doit etre refuse, obtenu {other:?}"),
            }
        }
        for ok in ["0", "1", "0.75", "1.0"] {
            let raw = doc(&format!("RELATION [type=STATE, subject=a, object=b, sigma={}]", ok));
            assert!(parse_payload(&raw).is_ok(), "sigma={ok} accepte");
        }
        let meta = "#!VOIDGUARD v5.0.0 MODE=A\nMETA [encoder=t, produced_by=t, sigma=2]\n---END---";
        assert!(matches!(parse_payload(meta), Err(ParseError::InvalidFormat(m)) if m.contains("META")));
    }
}
