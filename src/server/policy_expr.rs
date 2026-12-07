//! src/server/policy_expr.rs -- conditions sur la RESSOURCE et sur l'AGENT
//! (2026-12-06, spec section 7.10).
//!
//! Une regle peut porter `when="<expression>"`, evaluee par le serveur :
//!
//! ```text
//! RELATION [type=PERFORM, subject=role:support, object=refund_order, modality=MAY,
//!           resource_type=order, when="resource.owner == principal.client and resource.total <= 500"]
//! ```
//!
//! Les ENTITES sont declarees par des relations, comme les faits :
//!
//! ```text
//! RELATION [type=entity, subject=order:42, object=order, owner=client_7, total=80]
//! RELATION [type=entity, subject=agent:agent_support, object=agent, client=client_7]
//! RELATION [type=member_of, subject=order:42, object=account:acme]
//! ```
//!
//! La demande nomme sa ressource : `INTENT_PAYLOAD [purpose=action_request,
//! ..., resource=order:42]`.
//!
//! Grammaire (pas de `"`, `,` ni `]` : le fil VOIDGUARD ne les porte pas) :
//!
//! ```text
//! expr    := or
//! or      := and ("or" and)*
//! and     := unary ("and" unary)*
//! unary   := "not" unary | primary
//! primary := "(" expr ")"
//!          | ("resource" | "principal") "in" ENTITE        -- hierarchie (member_of)
//!          | ("resource" | "principal") "has" NOM           -- attribut present
//!          | operande (OP operande)?                        -- OP : == != < <= > >=
//! operande := resource | principal | resource.NOM | principal.NOM | context.amount
//!           | nombre | 'texte' | true | false | null | type:id
//! ```
//!
//! Evaluation a TROIS valeurs (Kleene) : vrai, faux, INCONNU. Un attribut
//! absent, une entite jamais declaree, une valeur `?`, des types qui ne se
//! comparent pas : inconnu. `not inconnu` reste inconnu ; `faux and x` est
//! faux ; `vrai or x` est vrai. Puis la prudence habituelle : une condition
//! inconnue fait APPLIQUER une interdiction et NE PAS appliquer une permission
//! ni une obligation. Le vide ne donne jamais de droit.

use std::collections::{HashMap, HashSet};

/// Longueur et profondeur maximales d'une expression.
pub const MAX_LEN: usize = 1000;
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    True,
    False,
    Unknown,
}

impl Tri {
    fn and(self, o: Tri) -> Tri {
        match (self, o) {
            (Tri::False, _) | (_, Tri::False) => Tri::False,
            (Tri::True, Tri::True) => Tri::True,
            _ => Tri::Unknown,
        }
    }
    fn or(self, o: Tri) -> Tri {
        match (self, o) {
            (Tri::True, _) | (_, Tri::True) => Tri::True,
            (Tri::False, Tri::False) => Tri::False,
            _ => Tri::Unknown,
        }
    }
    fn not(self) -> Tri {
        match self {
            Tri::True => Tri::False,
            Tri::False => Tri::True,
            Tri::Unknown => Tri::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Num(f64),
    Str(String),
    Bool(bool),
    Null,
}

impl Val {
    /// Valeur d'un attribut d'entite tel qu'il est stocke (texte du fil).
    /// `None` : inconnue (`?`, `unknown`, vide).
    pub fn from_wire(s: &str) -> Option<Val> {
        let t = s.trim();
        match t {
            "" | "?" | "unknown" => None,
            "null" => Some(Val::Null),
            "true" => Some(Val::Bool(true)),
            "false" => Some(Val::Bool(false)),
            _ => Some(parse_num(t).map(Val::Num).unwrap_or_else(|| Val::Str(t.to_string()))),
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Val::Num(_) => "num",
            Val::Str(_) => "str",
            Val::Bool(_) => "bool",
            Val::Null => "null",
        }
    }
}

/// Nombre decimal ecrit simplement (`-12`, `3.5`), au plus 15 chiffres significatifs.
pub fn parse_num(t: &str) -> Option<f64> {
    let body = t.strip_prefix('-').unwrap_or(t);
    let (i, f) = body.split_once('.').unwrap_or((body, ""));
    if i.is_empty() || !i.bytes().all(|b| b.is_ascii_digit()) || !f.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if body.contains('.') && f.is_empty() {
        return None;
    }
    if format!("{i}{f}").trim_start_matches('0').len() > 15 {
        return None;
    }
    t.parse::<f64>().ok().filter(|x| x.is_finite())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Resource,
    Principal,
}

impl Scope {
    pub fn name(self) -> &'static str {
        match self {
            Scope::Resource => "resource",
            Scope::Principal => "principal",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    Lit(Val),
    /// `resource` / `principal` (l'identifiant), ou un attribut.
    Ref(Scope, Option<String>),
    /// `context.amount`.
    Amount,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    fn ordering(self) -> bool {
        matches!(self, Op::Lt | Op::Le | Op::Gt | Op::Ge)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Cmp(Operand, Op, Operand),
    /// Operande seule : vraie si elle vaut `true`.
    Test(Operand),
    In(Scope, String),
    Has(Scope, String),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
}

/// Une entite telle que la voit l'evaluation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Entity {
    /// `<type>:<id>`.
    pub id: String,
    /// Attributs declares (texte du fil). `None` : entite jamais declaree --
    /// ses attributs sont INCONNUS (pas absents).
    pub attrs: Option<HashMap<String, String>>,
    /// Ancetres (`member_of`, transitif), identifiants complets.
    pub ancestors: HashSet<String>,
}

impl Entity {
    pub fn etype(&self) -> &str {
        self.id.split_once(':').map(|(t, _)| t).unwrap_or("")
    }
    fn local_id(&self) -> &str {
        self.id.split_once(':').map(|(_, i)| i).unwrap_or("")
    }
}

/// Ce que l'expression peut lire.
#[derive(Debug, Clone, Copy, Default)]
pub struct Env<'a> {
    pub resource: Option<&'a Entity>,
    pub principal: Option<&'a Entity>,
    pub amount: Option<f64>,
}

/// Identifiant d'entite valide : `<type>:<id>`, type en minuscules.
pub fn is_entity_id(s: &str) -> bool {
    let Some((t, i)) = s.split_once(':') else { return false };
    !t.is_empty() && t.len() <= 64 && t.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && t.as_bytes()[0].is_ascii_lowercase()
        && !i.is_empty() && i.len() <= 128 && i.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
}

fn is_attr_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

// ---------------------------------------------------------------- lecture

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    LParen,
    RParen,
    Op(Op),
    Str(String),
    Word(String),
}

fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b' ' | b'\t' => i += 1,
            b'(' => { out.push(Tok::LParen); i += 1; }
            b')' => { out.push(Tok::RParen); i += 1; }
            b'=' | b'!' | b'<' | b'>' => {
                let two = b.get(i + 1) == Some(&b'=');
                let op = match (c, two) {
                    (b'=', true) => Op::Eq,
                    (b'!', true) => Op::Ne,
                    (b'<', true) => Op::Le,
                    (b'>', true) => Op::Ge,
                    (b'<', false) => Op::Lt,
                    (b'>', false) => Op::Gt,
                    _ => return Err(format!("operateur inconnu a la position {i} (== != < <= > >=)")),
                };
                out.push(Tok::Op(op));
                i += if two { 2 } else { 1 };
            }
            b'\'' => {
                let end = s[i + 1..].find('\'').ok_or_else(|| format!("texte non ferme a la position {i}"))?;
                out.push(Tok::Str(s[i + 1..i + 1 + end].to_string()));
                i += end + 2;
            }
            _ if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'.' | b':' | b'-')) {
                    i += 1;
                }
                out.push(Tok::Word(s[start..i].to_string()));
            }
            _ => return Err(format!("caractere inattendu {:?} a la position {i}", c as char)),
        }
    }
    Ok(out)
}

struct P {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
}

impl P {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn word(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(x)) if x == w)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }
    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH { Err(format!("expression trop profonde (au plus {MAX_DEPTH})")) } else { Ok(()) }
    }

    fn or(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let mut e = self.and()?;
        while self.word("or") {
            self.pos += 1;
            e = Expr::Or(Box::new(e), Box::new(self.and()?));
        }
        self.depth -= 1;
        Ok(e)
    }
    fn and(&mut self) -> Result<Expr, String> {
        let mut e = self.unary()?;
        while self.word("and") {
            self.pos += 1;
            e = Expr::And(Box::new(e), Box::new(self.unary()?));
        }
        Ok(e)
    }
    fn unary(&mut self) -> Result<Expr, String> {
        if self.word("not") {
            self.pos += 1;
            self.enter()?;
            let e = Expr::Not(Box::new(self.unary()?));
            self.depth -= 1;
            return Ok(e);
        }
        self.primary()
    }
    fn primary(&mut self) -> Result<Expr, String> {
        if self.peek() == Some(&Tok::LParen) {
            self.pos += 1;
            let e = self.or()?;
            if self.next() != Some(Tok::RParen) {
                return Err("parenthese non fermee".into());
            }
            return Ok(e);
        }
        let left = self.operand()?;
        if let Operand::Ref(scope, None) = left {
            if self.word("in") {
                self.pos += 1;
                return match self.next() {
                    Some(Tok::Word(w)) if is_entity_id(&w) => Ok(Expr::In(scope, w)),
                    _ => Err(format!("{} in : une entite <type>:<id> est attendue", scope.name())),
                };
            }
            if self.word("has") {
                self.pos += 1;
                return match self.next() {
                    Some(Tok::Word(w)) if is_attr_name(&w) => Ok(Expr::Has(scope, w)),
                    _ => Err(format!("{} has : un nom d'attribut est attendu", scope.name())),
                };
            }
        }
        if let Some(Tok::Op(op)) = self.peek().cloned() {
            self.pos += 1;
            let right = self.operand()?;
            return Ok(Expr::Cmp(left, op, right));
        }
        Ok(Expr::Test(left))
    }
    fn operand(&mut self) -> Result<Operand, String> {
        match self.next() {
            Some(Tok::Str(s)) => Ok(Operand::Lit(Val::Str(s))),
            Some(Tok::Word(w)) => {
                match w.as_str() {
                    "true" => return Ok(Operand::Lit(Val::Bool(true))),
                    "false" => return Ok(Operand::Lit(Val::Bool(false))),
                    "null" => return Ok(Operand::Lit(Val::Null)),
                    "resource" => return Ok(Operand::Ref(Scope::Resource, None)),
                    "principal" => return Ok(Operand::Ref(Scope::Principal, None)),
                    "context.amount" => return Ok(Operand::Amount),
                    "and" | "or" | "not" | "in" | "has" => return Err(format!("mot reserve {w} a la place d'une valeur")),
                    _ => {}
                }
                if let Some(n) = parse_num(&w) {
                    return Ok(Operand::Lit(Val::Num(n)));
                }
                for (prefix, scope) in [("resource.", Scope::Resource), ("principal.", Scope::Principal)] {
                    if let Some(a) = w.strip_prefix(prefix) {
                        return if is_attr_name(a) { Ok(Operand::Ref(scope, Some(a.to_string()))) } else { Err(format!("attribut illisible : {w}")) };
                    }
                }
                if is_entity_id(&w) {
                    return Ok(Operand::Lit(Val::Str(w)));
                }
                Err(format!("valeur inconnue : {w} (texte entre apostrophes : 'texte')"))
            }
            Some(t) => Err(format!("valeur attendue, trouve {t:?}")),
            None => Err("expression incomplete".into()),
        }
    }
}

/// Lit une expression `when=`.
pub fn parse(s: &str) -> Result<Expr, String> {
    if s.len() > MAX_LEN {
        return Err(format!("expression trop longue (au plus {MAX_LEN} caracteres)"));
    }
    let toks = lex(s)?;
    if toks.is_empty() {
        return Err("expression vide".into());
    }
    let mut p = P { toks, pos: 0, depth: 0 };
    let e = p.or()?;
    if p.pos != p.toks.len() {
        return Err(format!("texte en trop apres l'expression (element {})", p.pos + 1));
    }
    Ok(e)
}

// ---------------------------------------------------------------- evaluation

fn value(o: &Operand, env: &Env) -> Option<Val> {
    match o {
        Operand::Lit(v) => Some(v.clone()),
        Operand::Amount => env.amount.map(Val::Num),
        Operand::Ref(scope, attr) => {
            let e = match scope {
                Scope::Resource => env.resource?,
                Scope::Principal => env.principal?,
            };
            match attr.as_deref() {
                None => Some(Val::Str(e.id.clone())),
                Some("type") => Some(Val::Str(e.etype().to_string())),
                Some("id") => Some(Val::Str(e.local_id().to_string())),
                Some(a) => Val::from_wire(e.attrs.as_ref()?.get(a)?),
            }
        }
    }
}

/// Date ISO (avec un `-`), en secondes : les dates se comparent dans le temps.
fn as_date(s: &str) -> Option<u64> {
    if s.contains('-') { super::action_authorization::parse_time(s) } else { None }
}

fn compare(a: &Val, op: Op, b: &Val) -> Tri {
    use std::cmp::Ordering;
    let ord: Option<Ordering> = match (a, b) {
        (Val::Null, Val::Null) => Some(Ordering::Equal),
        (Val::Null, _) | (_, Val::Null) => {
            return if op.ordering() { Tri::Unknown } else if op == Op::Eq { Tri::False } else { Tri::True };
        }
        (Val::Num(x), Val::Num(y)) => x.partial_cmp(y),
        (Val::Bool(x), Val::Bool(y)) if !op.ordering() => Some(x.cmp(y)),
        (Val::Str(x), Val::Str(y)) if !op.ordering() => Some(x.cmp(y)),
        (Val::Str(x), Val::Str(y)) => match (as_date(x), as_date(y)) {
            (Some(p), Some(q)) => Some(p.cmp(&q)),
            _ => None,
        },
        _ => None,
    };
    let Some(o) = ord else { return Tri::Unknown };
    let r = match op {
        Op::Eq => o == Ordering::Equal,
        Op::Ne => o != Ordering::Equal,
        Op::Lt => o == Ordering::Less,
        Op::Le => o != Ordering::Greater,
        Op::Gt => o == Ordering::Greater,
        Op::Ge => o != Ordering::Less,
    };
    if r { Tri::True } else { Tri::False }
}

pub fn eval(e: &Expr, env: &Env) -> Tri {
    match e {
        Expr::And(a, b) => eval(a, env).and(eval(b, env)),
        Expr::Or(a, b) => eval(a, env).or(eval(b, env)),
        Expr::Not(a) => eval(a, env).not(),
        Expr::Cmp(a, op, b) => match (value(a, env), value(b, env)) {
            (Some(x), Some(y)) => compare(&x, *op, &y),
            _ => Tri::Unknown,
        },
        Expr::Test(a) => match value(a, env) {
            Some(Val::Bool(true)) => Tri::True,
            Some(Val::Bool(false)) => Tri::False,
            _ => Tri::Unknown,
        },
        Expr::In(scope, target) => {
            let ent = match scope {
                Scope::Resource => env.resource,
                Scope::Principal => env.principal,
            };
            match ent {
                None => Tri::Unknown,
                Some(x) if x.id == *target || x.ancestors.contains(target) => Tri::True,
                Some(_) => Tri::False,
            }
        }
        Expr::Has(scope, attr) => {
            let ent = match scope {
                Scope::Resource => env.resource,
                Scope::Principal => env.principal,
            };
            match ent.and_then(|x| x.attrs.as_ref()) {
                None => Tri::Unknown,
                Some(m) => match m.get(attr) {
                    None => Tri::False,
                    Some(v) if Val::from_wire(v).is_none() => Tri::Unknown,
                    Some(_) => Tri::True,
                },
            }
        }
    }
}

// ---------------------------------------------------------------- typage

/// Schemas d'entites : type d'entite -> (attribut -> type du schema).
pub type EntitySchemas = HashMap<String, HashMap<String, String>>;

fn schema_kind(ty: &str) -> &'static str {
    match ty {
        "num" | "int" => "num",
        "bool" => "bool",
        "date" => "date",
        _ => "str",
    }
}

/// Type statique d'une operande : `Ok(None)` si inconnu (pas de schema).
fn static_kind(o: &Operand, scope_type: &dyn Fn(Scope) -> Option<String>, schemas: &EntitySchemas) -> Result<Option<&'static str>, String> {
    Ok(match o {
        Operand::Lit(v) => Some(match v {
            Val::Str(s) if as_date(s).is_some() => "date?",
            other => other.kind(),
        }),
        Operand::Amount => Some("num"),
        Operand::Ref(_, None) => Some("str"),
        Operand::Ref(_, Some(a)) if a == "type" || a == "id" => Some("str"),
        Operand::Ref(scope, Some(a)) => {
            if let Some(t) = scope_type(*scope) {
                match schemas.get(&t) {
                    Some(cols) => match cols.get(a) {
                        Some(ty) => Some(schema_kind(ty)),
                        None => return Err(format!("{}.{a} : attribut absent du schema entity:{t}", scope.name())),
                    },
                    None => None,
                }
            } else {
                // Type d'entite non fixe : un attribut declare partout du meme type le garde.
                let kinds: HashSet<&'static str> = schemas.values().filter_map(|c| c.get(a)).map(|t| schema_kind(t)).collect();
                if kinds.len() == 1 { kinds.into_iter().next() } else { None }
            }
        }
    })
}

/// Verifie une expression contre les schemas d'entites. `resource_type` :
/// celui de la regle (`resource_type=`), s'il y en a un. Le type de l'agent
/// est toujours `agent`.
pub fn typecheck(e: &Expr, resource_type: Option<&str>, schemas: &EntitySchemas) -> Result<(), String> {
    let scope_type = |s: Scope| -> Option<String> {
        match s {
            Scope::Resource => resource_type.map(str::to_string),
            Scope::Principal => Some("agent".to_string()),
        }
    };
    match e {
        Expr::And(a, b) | Expr::Or(a, b) => {
            typecheck(a, resource_type, schemas)?;
            typecheck(b, resource_type, schemas)
        }
        Expr::Not(a) => typecheck(a, resource_type, schemas),
        Expr::In(..) => Ok(()),
        Expr::Has(scope, attr) => {
            if let Some(t) = scope_type(*scope) {
                if let Some(cols) = schemas.get(&t) {
                    if !cols.contains_key(attr) {
                        return Err(format!("{} has {attr} : attribut absent du schema entity:{t}", scope.name()));
                    }
                }
            }
            Ok(())
        }
        Expr::Test(o) => match static_kind(o, &scope_type, schemas)? {
            Some("bool") | None => Ok(()),
            Some(k) => Err(format!("{} seul n'est pas un booleen (type {k})", show(o))),
        },
        Expr::Cmp(a, op, b) => {
            let (ka, kb) = (static_kind(a, &scope_type, schemas)?, static_kind(b, &scope_type, schemas)?);
            let norm = |k: &'static str| if k == "date?" { "str" } else { k };
            if let (Some(x), Some(y)) = (ka, kb) {
                let compatible = norm(x) == norm(y)
                    || x == "null" || y == "null"
                    || (x == "date" && (y == "date?" || y == "date")) || (y == "date" && (x == "date?" || x == "date"));
                if !compatible {
                    return Err(format!("{} {} {} : types incompatibles ({x} et {y})", show(a), op_str(*op), show(b)));
                }
                let dateish = |k: &str| k == "date" || k == "date?";
                if op.ordering() && !(norm(x) == "num" && norm(y) == "num") && !(dateish(x) && dateish(y)) {
                    return Err(format!("{} {} {} : < <= > >= ne comparent que des nombres ou des dates", show(a), op_str(*op), show(b)));
                }
            }
            Ok(())
        }
    }
}

fn op_str(op: Op) -> &'static str {
    match op {
        Op::Eq => "==",
        Op::Ne => "!=",
        Op::Lt => "<",
        Op::Le => "<=",
        Op::Gt => ">",
        Op::Ge => ">=",
    }
}

fn show(o: &Operand) -> String {
    match o {
        Operand::Lit(Val::Str(s)) if is_entity_id(s) => s.clone(),
        Operand::Lit(Val::Str(s)) => format!("'{s}'"),
        Operand::Lit(Val::Num(n)) => n.to_string(),
        Operand::Lit(Val::Bool(b)) => b.to_string(),
        Operand::Lit(Val::Null) => "null".into(),
        Operand::Amount => "context.amount".into(),
        Operand::Ref(s, None) => s.name().into(),
        Operand::Ref(s, Some(a)) => format!("{}.{a}", s.name()),
    }
}

/// L'expression lit-elle la ressource ?
pub fn uses_resource(e: &Expr) -> bool {
    match e {
        Expr::And(a, b) | Expr::Or(a, b) => uses_resource(a) || uses_resource(b),
        Expr::Not(a) => uses_resource(a),
        Expr::In(s, _) | Expr::Has(s, _) => *s == Scope::Resource,
        Expr::Test(o) => matches!(o, Operand::Ref(Scope::Resource, _)),
        Expr::Cmp(a, _, b) => matches!(a, Operand::Ref(Scope::Resource, _)) || matches!(b, Operand::Ref(Scope::Resource, _)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ent(id: &str, attrs: &[(&str, &str)]) -> Entity {
        Entity { id: id.into(), attrs: Some(attrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()), ancestors: HashSet::new() }
    }

    fn ev(src: &str, env: &Env) -> Tri {
        eval(&parse(src).unwrap(), env)
    }

    #[test]
    fn owner_matches_client() {
        let r = ent("order:42", &[("owner", "client_7"), ("total", "80"), ("paid", "true")]);
        let p = ent("agent:bot", &[("client", "client_7")]);
        let env = Env { resource: Some(&r), principal: Some(&p), amount: Some(80.0) };
        assert_eq!(ev("resource.owner == principal.client", &env), Tri::True);
        assert_eq!(ev("resource.owner == principal.client and resource.total <= 100", &env), Tri::True);
        assert_eq!(ev("resource.total > context.amount", &env), Tri::False);
        assert_eq!(ev("resource.paid", &env), Tri::True);
        assert_eq!(ev("not (resource.paid or resource.missing == 1)", &env), Tri::False);
        assert_eq!(ev("resource.type == 'order' and resource.id == '42' and resource == order:42", &env), Tri::True);
        assert_eq!(ev("resource has owner and not (resource has nope)", &env), Tri::True);
    }

    #[test]
    fn unknown_is_three_valued() {
        let undeclared = Entity { id: "order:9".into(), attrs: None, ancestors: HashSet::new() };
        let env = Env { resource: Some(&undeclared), principal: None, amount: None };
        assert_eq!(ev("resource.owner == 'a'", &env), Tri::Unknown);
        assert_eq!(ev("not (resource.owner == 'a')", &env), Tri::Unknown);
        assert_eq!(ev("resource.owner == 'a' and false", &env), Tri::False);
        assert_eq!(ev("resource.owner == 'a' or true", &env), Tri::True);
        assert_eq!(ev("resource has owner", &env), Tri::Unknown);
        assert_eq!(ev("context.amount > 5", &env), Tri::Unknown);
        assert_eq!(ev("resource.type == 'order'", &env), Tri::True);
        let none = Env::default();
        assert_eq!(ev("resource in account:acme", &none), Tri::Unknown);
        let r = ent("order:1", &[("x", "?"), ("n", "null"), ("s", "abc")]);
        let env = Env { resource: Some(&r), ..Default::default() };
        assert_eq!(ev("resource.x == 1", &env), Tri::Unknown, "? : inconnu");
        assert_eq!(ev("resource has x", &env), Tri::Unknown);
        assert_eq!(ev("resource.n == null", &env), Tri::True);
        assert_eq!(ev("resource.n != 3", &env), Tri::True);
        assert_eq!(ev("resource.n < 3", &env), Tri::Unknown);
        assert_eq!(ev("resource.s < 'b'", &env), Tri::Unknown, "pas d'ordre sur le texte");
        assert_eq!(ev("resource.s == 3", &env), Tri::Unknown, "types differents : inconnu");
    }

    #[test]
    fn hierarchy_and_dates() {
        let mut r = ent("order:42", &[("due", "2026-12-31")]);
        r.ancestors.insert("account:acme".into());
        let env = Env { resource: Some(&r), ..Default::default() };
        assert_eq!(ev("resource in account:acme", &env), Tri::True);
        assert_eq!(ev("resource in account:other", &env), Tri::False);
        assert_eq!(ev("resource in order:42", &env), Tri::True);
        assert_eq!(ev("resource.due > '2026-06-01'", &env), Tri::True);
    }

    #[test]
    fn bad_expressions_are_refused() {
        for bad in ["", "resource.owner ==", "(a", "resource.owner = 'x'", "resource.owner == \"x\"", "resource in 'x'",
                    "foo == 1", "resource.owner == 'x' extra", "resource has", "and", "resource.a.b == 1", "1 == 1 or"] {
            assert!(parse(bad).is_err(), "{bad:?} devrait etre refusee");
        }
        let deep = format!("{}true{}", "(".repeat(40), ")".repeat(40));
        assert!(parse(&deep).unwrap_err().contains("profonde"));
        assert!(parse(&"not ".repeat(40)).is_err());
    }

    #[test]
    fn typing_against_entity_schemas() {
        let schemas: EntitySchemas = [
            ("order".to_string(), [("owner", "str"), ("total", "num"), ("paid", "bool"), ("due", "date")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()),
            ("agent".to_string(), [("client", "str"), ("level", "int")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()),
        ].into();
        let ok = |s: &str| typecheck(&parse(s).unwrap(), Some("order"), &schemas);
        assert!(ok("resource.owner == principal.client and resource.total <= 500 and resource.paid").is_ok());
        assert!(ok("resource.due < '2027-01-01' and principal.level >= 2").is_ok());
        assert!(ok("resource.total == 'beaucoup'").unwrap_err().contains("incompatibles"));
        assert!(ok("resource.owner < 'b'").unwrap_err().contains("nombres ou des dates"));
        assert!(ok("resource.ownr == 'x'").unwrap_err().contains("absent du schema"));
        assert!(ok("resource.total").unwrap_err().contains("booleen"));
        assert!(ok("principal has nope").is_err());
        // Sans resource_type : l'attribut garde le type de ses declarations.
        assert!(typecheck(&parse("resource.total == 'x'").unwrap(), None, &schemas).is_err());
        assert!(typecheck(&parse("resource.unknown_attr == 'x'").unwrap(), None, &schemas).is_ok());
    }
}
