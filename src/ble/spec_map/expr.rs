//! Evaluator for the small JavaScript-like expression language of `appMsgDictionary.db` rules.
//!
//! The official hub evaluates a rule's `valueExpression` / `targetKeyExpression` with
//! `eval()`, with `srcValue` and `targetKey` bound and a handful of helper functions
//! (`subStr`, `reverseBytes`, `parseInt(v, base, bits)`, `toInt`, `toNumber`, `max`,
//! `printf("%d", n)`). The value of an expression is the value of the `if / else if / else`
//! chain that ran, or of the plain expression. This module reimplements that subset: it parses
//! a rule once into a tree and evaluates it without any scripting engine. Anything outside the
//! subset (for example `operationMethod`, the lock-event lookup) makes parsing or evaluation
//! fail with [`EvalError`], and the caller then drops that one message.

/// Parse or evaluation failure (unknown syntax, unknown function or identifier, too deep).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalError;

/// A value of the rule language.
#[derive(Debug, Clone, PartialEq)]
pub enum V {
    Undef,
    Num(f64),
    Str(String),
    Bool(bool),
    List(Vec<V>),
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(f64),
    Str(String),
    Id(String),
    P(&'static str),
}

const PUNCT: [&str; 22] = [
    "===", "!==", "==", "!=", "<=", ">=", "&&", "||", "(", ")", "{", "}", "[", "]", ",", "+", "-", "*", "/", "!", "<",
    ">",
];

fn lex(s: &str) -> Result<Vec<Tok>, EvalError> {
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() || c == ';' {
            i += 1;
        } else if c.is_ascii_digit() || (c == '.' && b.get(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            let st = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == '.') {
                i += 1;
            }
            let t: String = b[st..i].iter().collect();
            out.push(Tok::Num(t.parse().map_err(|_| EvalError)?));
        } else if c == '"' || c == '\'' {
            i += 1;
            let mut t = String::new();
            loop {
                match b.get(i) {
                    None => return Err(EvalError),
                    Some('\\') => {
                        t.push(*b.get(i + 1).ok_or(EvalError)?);
                        i += 2;
                    }
                    Some(&q) if q == c => {
                        i += 1;
                        break;
                    }
                    Some(&ch) => {
                        t.push(ch);
                        i += 1;
                    }
                }
            }
            out.push(Tok::Str(t));
        } else if c.is_ascii_alphabetic() || c == '_' || c == '$' {
            let st = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == '_' || b[i] == '$') {
                i += 1;
            }
            out.push(Tok::Id(b[st..i].iter().collect()));
        } else {
            let rest: String = b[i..b.len().min(i + 3)].iter().collect();
            let p = PUNCT.iter().find(|p| rest.starts_with(**p)).ok_or(EvalError)?;
            i += p.len();
            out.push(Tok::P(p));
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Or,
    And,
    Eq,
    StrictEq,
    Ne,
    StrictNe,
    Lt,
    Gt,
    Le,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
}

#[derive(Debug, Clone)]
enum Ex {
    Num(f64),
    Str(String),
    Id(String),
    List(Vec<Ex>),
    Call(String, Vec<Ex>),
    Index(Box<Ex>, Box<Ex>),
    Not(Box<Ex>),
    Neg(Box<Ex>),
    Bin(Op, Box<Ex>, Box<Ex>),
    If(Vec<(Ex, Ex)>, Option<Box<Ex>>),
}

const MAX_DEPTH: usize = 48;
/// Longest rule expression accepted (real rules are well under 300 bytes).
const MAX_SRC_BYTES: usize = 1024;
/// Most tree nodes. Operator chains (`a+b+c…`, `x[0][0]…`) are parsed in a loop, so the depth
/// limit alone does not bound the tree that the recursive evaluator walks; this does.
const MAX_NODES: usize = 256;

struct Parser {
    t: Vec<Tok>,
    i: usize,
    depth: usize,
    nodes: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }

    fn eat_p(&mut self, p: &str) -> bool {
        if matches!(self.peek(), Some(Tok::P(q)) if *q == p) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn eat_id(&mut self, w: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Id(q)) if q == w) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expect_p(&mut self, p: &str) -> Result<(), EvalError> {
        if self.eat_p(p) {
            Ok(())
        } else {
            Err(EvalError)
        }
    }

    fn node(&mut self) -> Result<(), EvalError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            Err(EvalError)
        } else {
            Ok(())
        }
    }

    fn enter(&mut self) -> Result<(), EvalError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            Err(EvalError)
        } else {
            Ok(())
        }
    }

    fn expr(&mut self) -> Result<Ex, EvalError> {
        self.enter()?;
        let r = if matches!(self.peek(), Some(Tok::Id(w)) if w == "if") { self.if_chain() } else { self.or() };
        self.depth -= 1;
        r
    }

    fn block(&mut self) -> Result<Ex, EvalError> {
        self.expect_p("{")?;
        let e = self.expr()?;
        self.expect_p("}")?;
        Ok(e)
    }

    fn if_chain(&mut self) -> Result<Ex, EvalError> {
        let mut arms = Vec::new();
        let mut els = None;
        loop {
            if !self.eat_id("if") {
                return Err(EvalError);
            }
            self.expect_p("(")?;
            let c = self.or()?;
            self.expect_p(")")?;
            let b = self.block()?;
            arms.push((c, b));
            if !self.eat_id("else") {
                break;
            }
            if matches!(self.peek(), Some(Tok::Id(w)) if w == "if") {
                continue;
            }
            els = Some(Box::new(self.block()?));
            break;
        }
        Ok(Ex::If(arms, els))
    }

    fn bin_level(&mut self, ops: &[(&'static str, Op)], next: fn(&mut Self) -> Result<Ex, EvalError>) -> Result<Ex, EvalError> {
        let mut l = next(self)?;
        'outer: loop {
            for (p, op) in ops {
                if self.eat_p(p) {
                    let r = next(self)?;
                    self.node()?;
                    l = Ex::Bin(*op, Box::new(l), Box::new(r));
                    continue 'outer;
                }
            }
            return Ok(l);
        }
    }

    fn or(&mut self) -> Result<Ex, EvalError> {
        self.bin_level(&[("||", Op::Or)], Self::and)
    }

    fn and(&mut self) -> Result<Ex, EvalError> {
        self.bin_level(&[("&&", Op::And)], Self::eq)
    }

    fn eq(&mut self) -> Result<Ex, EvalError> {
        self.bin_level(
            &[("===", Op::StrictEq), ("!==", Op::StrictNe), ("==", Op::Eq), ("!=", Op::Ne)],
            Self::rel,
        )
    }

    fn rel(&mut self) -> Result<Ex, EvalError> {
        self.bin_level(&[("<=", Op::Le), (">=", Op::Ge), ("<", Op::Lt), (">", Op::Gt)], Self::add)
    }

    fn add(&mut self) -> Result<Ex, EvalError> {
        self.bin_level(&[("+", Op::Add), ("-", Op::Sub)], Self::mul)
    }

    fn mul(&mut self) -> Result<Ex, EvalError> {
        self.bin_level(&[("*", Op::Mul), ("/", Op::Div)], Self::unary)
    }

    fn unary(&mut self) -> Result<Ex, EvalError> {
        self.enter()?;
        let r = if self.eat_p("!") {
            self.unary().map(|e| Ex::Not(Box::new(e)))
        } else if self.eat_p("-") {
            self.unary().map(|e| Ex::Neg(Box::new(e)))
        } else {
            self.postfix()
        };
        self.depth -= 1;
        r
    }

    fn postfix(&mut self) -> Result<Ex, EvalError> {
        let mut e = self.primary()?;
        while self.eat_p("[") {
            let ix = self.expr()?;
            self.expect_p("]")?;
            self.node()?;
            e = Ex::Index(Box::new(e), Box::new(ix));
        }
        Ok(e)
    }

    fn args(&mut self, close: &str) -> Result<Vec<Ex>, EvalError> {
        let mut v = Vec::new();
        if self.eat_p(close) {
            return Ok(v);
        }
        loop {
            v.push(self.expr()?);
            if self.eat_p(",") {
                continue;
            }
            self.expect_p(close)?;
            return Ok(v);
        }
    }

    fn primary(&mut self) -> Result<Ex, EvalError> {
        self.node()?;
        match self.t.get(self.i).cloned() {
            Some(Tok::Num(n)) => {
                self.i += 1;
                Ok(Ex::Num(n))
            }
            Some(Tok::Str(s)) => {
                self.i += 1;
                Ok(Ex::Str(s))
            }
            Some(Tok::Id(name)) => {
                self.i += 1;
                if self.eat_p("(") {
                    Ok(Ex::Call(name, self.args(")")?))
                } else {
                    Ok(Ex::Id(name))
                }
            }
            Some(Tok::P("(")) => {
                self.i += 1;
                let e = self.expr()?;
                self.expect_p(")")?;
                Ok(e)
            }
            Some(Tok::P("[")) => {
                self.i += 1;
                Ok(Ex::List(self.args("]")?))
            }
            _ => Err(EvalError),
        }
    }
}

/// A parsed rule expression.
#[derive(Debug, Clone)]
pub struct Expr(Ex);

impl Expr {
    /// Parse `src`; fails on syntax outside the supported subset.
    pub fn parse(src: &str) -> Result<Expr, EvalError> {
        if src.len() > MAX_SRC_BYTES {
            return Err(EvalError);
        }
        let mut p = Parser { t: lex(src)?, i: 0, depth: 0, nodes: 0 };
        let e = p.expr()?;
        if p.i != p.t.len() {
            return Err(EvalError);
        }
        Ok(Expr(e))
    }

    /// Evaluate with `srcValue = src` and `targetKey = target`.
    pub fn eval(&self, src: &V, target: Option<&str>) -> Result<V, EvalError> {
        let env = Env { src, target };
        eval(&self.0, &env)
    }
}

struct Env<'a> {
    src: &'a V,
    target: Option<&'a str>,
}

fn truthy(v: &V) -> bool {
    match v {
        V::Undef => false,
        V::Bool(b) => *b,
        V::Num(n) => *n != 0.0 && !n.is_nan(),
        V::Str(s) => !s.is_empty(),
        V::List(_) => true,
    }
}

/// JavaScript `String(number)` for the values rules produce.
fn num_to_js_string(n: f64) -> String {
    if n.is_nan() {
        "NaN".into()
    } else if n.is_infinite() {
        if n > 0.0 { "Infinity".into() } else { "-Infinity".into() }
    } else if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

fn to_js_string(v: &V) -> String {
    match v {
        V::Undef => "undefined".into(),
        V::Num(n) => num_to_js_string(*n),
        V::Str(s) => s.clone(),
        V::Bool(b) => b.to_string(),
        V::List(l) => l.iter().map(|x| if matches!(x, V::Undef) { String::new() } else { to_js_string(x) }).collect::<Vec<_>>().join(","),
    }
}

/// Longest numeric prefix of `s` (JavaScript `parseFloat`).
fn parse_float_prefix(s: &str) -> f64 {
    let t = s.trim_start();
    let b = t.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let ds = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut nd = i - ds;
    if i < b.len() && b[i] == b'.' {
        let fs = i + 1;
        let mut j = fs;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        nd += j - fs;
        if nd > 0 {
            i = j;
        }
    }
    if nd == 0 {
        return f64::NAN;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let mut j = i + 1;
        if j < b.len() && (b[j] == b'+' || b[j] == b'-') {
            j += 1;
        }
        let es = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j > es {
            i = j;
        }
    }
    t[..i].parse().unwrap_or(f64::NAN)
}

/// JavaScript `Number(value)` coercion.
fn to_js_number(v: &V) -> f64 {
    match v {
        V::Undef => f64::NAN,
        V::Num(n) => *n,
        V::Bool(b) => f64::from(u8::from(*b)),
        V::Str(s) => {
            let t = s.trim();
            if t.is_empty() {
                0.0
            } else if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u64::from_str_radix(h, 16).map_or(f64::NAN, |n| n as f64)
            } else if t.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.' | b'e' | b'E')) {
                t.parse().unwrap_or(f64::NAN)
            } else {
                f64::NAN
            }
        }
        V::List(l) => match l.as_slice() {
            [] => 0.0,
            [one] => to_js_number(one),
            _ => f64::NAN,
        },
    }
}

fn loose_eq(a: &V, b: &V) -> bool {
    match (a, b) {
        (V::Undef, V::Undef) => true,
        (V::Undef, _) | (_, V::Undef) => false,
        (V::Str(x), V::Str(y)) => x == y,
        (V::List(_), _) | (_, V::List(_)) => false,
        _ => to_js_number(a) == to_js_number(b),
    }
}

fn strict_eq(a: &V, b: &V) -> bool {
    match (a, b) {
        (V::Num(x), V::Num(y)) => x == y,
        (V::Str(x), V::Str(y)) => x == y,
        (V::Bool(x), V::Bool(y)) => x == y,
        (V::Undef, V::Undef) => true,
        _ => false,
    }
}

fn compare(op: Op, a: &V, b: &V) -> bool {
    if let (V::Str(x), V::Str(y)) = (a, b) {
        return match op {
            Op::Lt => x < y,
            Op::Gt => x > y,
            Op::Le => x <= y,
            _ => x >= y,
        };
    }
    let (x, y) = (to_js_number(a), to_js_number(b));
    match op {
        Op::Lt => x < y,
        Op::Gt => x > y,
        Op::Le => x <= y,
        _ => x >= y,
    }
}

/// `toString` of the built-in rule library (booleans as `1`/`0`, numbers truncated to 3 decimals).
fn lib_to_string(v: &V) -> String {
    match v {
        V::Bool(b) => if *b { "1".into() } else { "0".into() },
        V::Num(n) => num_to_js_string((n * 1000.0).trunc() / 1000.0),
        V::Str(s) => s.clone(),
        _ => String::new(),
    }
}

fn lib_to_number(v: &V) -> f64 {
    match v {
        V::Bool(b) => f64::from(u8::from(*b)),
        V::Num(n) => *n,
        V::Str(s) => parse_float_prefix(s),
        _ => 0.0,
    }
}

fn js_substring(s: &str, a: f64, b: f64) -> String {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len() as f64;
    let clamp = |x: f64| if x.is_nan() { 0.0 } else { x.trunc().clamp(0.0, n) };
    let (mut x, mut y) = (clamp(a), clamp(b));
    if x > y {
        std::mem::swap(&mut x, &mut y);
    }
    chars[x as usize..y as usize].iter().collect()
}

fn reverse_bytes(v: &V) -> V {
    match v {
        V::Str(s) if s.len() >= 2 && s.len() % 2 == 0 && s.is_ascii() => {
            let mut out = String::with_capacity(s.len());
            let mut i = s.len();
            while i >= 2 {
                out.push_str(&s[i - 2..i]);
                i -= 2;
            }
            V::Str(out)
        }
        other => other.clone(),
    }
}

/// `parseInt(v, base)` followed by the rule library's sign adjustment for 8/16/32 bits.
fn parse_int(v: &V, base: f64, bits: f64) -> f64 {
    let s = match v {
        V::Str(s) => s.clone(),
        V::Num(n) => num_to_js_string(*n),
        _ => return f64::NAN,
    };
    let base = if base == 0.0 || base.is_nan() { 10 } else { base as u32 };
    if !(2..=36).contains(&base) {
        return f64::NAN;
    }
    let mut t = s.trim_start();
    let neg = t.starts_with('-');
    if neg || t.starts_with('+') {
        t = &t[1..];
    }
    if base == 16 {
        if let Some(r) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            t = r;
        }
    }
    let mut acc = 0f64;
    let mut any = false;
    for c in t.chars() {
        match c.to_digit(base) {
            Some(d) => {
                acc = acc * f64::from(base) + f64::from(d);
                any = true;
            }
            None => break,
        }
    }
    if !any {
        return f64::NAN;
    }
    let n = if neg { -acc } else { acc };
    let int32 = (n as i64) as i32;
    match bits as i64 {
        8 if int32 & 0x80 != 0 => n - 256.0,
        16 if int32 & 0x8000 != 0 => n - 65536.0,
        32 if int32 & i32::MIN != 0 => n - 4_294_967_296.0,
        _ => n,
    }
}

fn arg(args: &[V], i: usize) -> &V {
    args.get(i).unwrap_or(&V::Undef)
}

fn call(name: &str, args: &[V]) -> Result<V, EvalError> {
    Ok(match name {
        "subStr" => V::Str(js_substring(&lib_to_string(arg(args, 0)), to_js_number(arg(args, 1)), to_js_number(arg(args, 2)))),
        "reverseBytes" => reverse_bytes(arg(args, 0)),
        "parseInt" => V::Num(parse_int(arg(args, 0), to_js_number(arg(args, 1)), to_js_number(arg(args, 2)))),
        "printf" => match (arg(args, 0), arg(args, 1)) {
            (V::Str(f), V::Num(n)) if f == "%d" && n.is_finite() => V::Str(format!("{}", n.trunc() as i64)),
            _ => return Err(EvalError),
        },
        "toInt" => V::Num(lib_to_number(arg(args, 0)).trunc()),
        "toNumber" | "toFloat" => V::Num(lib_to_number(arg(args, 0))),
        "toBool" => V::Bool(match arg(args, 0) {
            V::Bool(b) => *b,
            V::Str(s) => !s.is_empty(),
            V::Num(n) => *n != 0.0,
            _ => false,
        }),
        "toString" => V::Str(lib_to_string(arg(args, 0))),
        "max" => {
            if args.is_empty() {
                V::Num(0.0)
            } else {
                let mut m = lib_to_number(&args[0]);
                for a in &args[1..] {
                    let x = lib_to_number(a);
                    if m < x {
                        m = x;
                    }
                }
                V::Num(m)
            }
        }
        "isArray" => V::Bool(matches!(arg(args, 0), V::List(_))),
        "arrayLen" => V::Num(match arg(args, 0) {
            V::List(l) => l.len() as f64,
            _ => 0.0,
        }),
        _ => return Err(EvalError),
    })
}

fn eval(e: &Ex, env: &Env<'_>) -> Result<V, EvalError> {
    Ok(match e {
        Ex::Num(n) => V::Num(*n),
        Ex::Str(s) => V::Str(s.clone()),
        Ex::Id(n) => match n.as_str() {
            "srcValue" => env.src.clone(),
            "targetKey" => env.target.map_or(V::Undef, |t| V::Str(t.to_string())),
            "true" => V::Bool(true),
            "false" => V::Bool(false),
            "null" | "undefined" | "srcId" | "srcKey" => V::Undef,
            _ => return Err(EvalError),
        },
        Ex::List(items) => V::List(items.iter().map(|x| eval(x, env)).collect::<Result<_, _>>()?),
        Ex::Call(name, args) => {
            let vals = args.iter().map(|x| eval(x, env)).collect::<Result<Vec<_>, _>>()?;
            call(name, &vals)?
        }
        Ex::Index(a, i) => match (eval(a, env)?, eval(i, env)?) {
            (V::List(l), V::Num(n)) if n >= 0.0 && n.fract() == 0.0 => l.get(n as usize).cloned().unwrap_or(V::Undef),
            (V::Str(s), V::Num(n)) if n >= 0.0 && n.fract() == 0.0 => {
                s.chars().nth(n as usize).map_or(V::Undef, |c| V::Str(c.to_string()))
            }
            _ => V::Undef,
        },
        Ex::Not(x) => V::Bool(!truthy(&eval(x, env)?)),
        Ex::Neg(x) => V::Num(-to_js_number(&eval(x, env)?)),
        Ex::Bin(op, l, r) => {
            match op {
                Op::Or => {
                    let a = eval(l, env)?;
                    return if truthy(&a) { Ok(a) } else { eval(r, env) };
                }
                Op::And => {
                    let a = eval(l, env)?;
                    return if truthy(&a) { eval(r, env) } else { Ok(a) };
                }
                _ => {}
            }
            let (a, b) = (eval(l, env)?, eval(r, env)?);
            match op {
                Op::Eq => V::Bool(loose_eq(&a, &b)),
                Op::Ne => V::Bool(!loose_eq(&a, &b)),
                Op::StrictEq => V::Bool(strict_eq(&a, &b)),
                Op::StrictNe => V::Bool(!strict_eq(&a, &b)),
                Op::Lt | Op::Gt | Op::Le | Op::Ge => V::Bool(compare(*op, &a, &b)),
                Op::Add => {
                    if matches!(a, V::Str(_) | V::List(_)) || matches!(b, V::Str(_) | V::List(_)) {
                        V::Str(format!("{}{}", to_js_string(&a), to_js_string(&b)))
                    } else {
                        V::Num(to_js_number(&a) + to_js_number(&b))
                    }
                }
                Op::Sub => V::Num(to_js_number(&a) - to_js_number(&b)),
                Op::Mul => V::Num(to_js_number(&a) * to_js_number(&b)),
                Op::Div => V::Num(to_js_number(&a) / to_js_number(&b)),
                Op::Or | Op::And => unreachable!(),
            }
        }
        Ex::If(arms, els) => {
            for (c, b) in arms {
                if truthy(&eval(c, env)?) {
                    return eval(b, env);
                }
            }
            match els {
                Some(b) => eval(b, env)?,
                None => V::Undef,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(src: &str, v: V, target: Option<&str>) -> V {
        Expr::parse(src).unwrap().eval(&v, target).unwrap()
    }

    fn s(x: &str) -> V {
        V::Str(x.into())
    }

    #[test]
    fn numeric_rules_from_the_dictionary() {
        // temperature: little-endian signed 16 bit, tenths
        let t = r#"printf("%d",parseInt(reverseBytes(subStr(srcValue, 0, 4)), 16, 16))/10"#;
        assert_eq!(run(t, s("eb00"), None), V::Num(23.5));
        assert_eq!(run(t, s("f6ff"), None), V::Num(-1.0));
        assert_eq!(run("parseInt(subStr(srcValue, 0, 2), 16, 64)", s("5a"), None), V::Num(90.0));
        assert_eq!(run("toNumber(srcValue) == 1", s("01"), None), V::Bool(true));
        assert_eq!(run("toNumber(srcValue) == 1", s("00"), None), V::Bool(false));
        assert_eq!(run("toInt(parseInt(reverseBytes(subStr(srcValue,0,6)),16,64)/60)", s("780000"), None), V::Num(2.0));
        assert_eq!(run("parseInt(subStr(srcValue, 2, 4) + subStr(srcValue, 0, 2), 16, 32) / 10", s("2301"), None), V::Num(29.1));
    }

    #[test]
    fn if_chains_and_target_key() {
        let e = r#"if(subStr(srcValue, 0, 2) =="00"){1}else if(subStr(srcValue, 0, 2) =="01") {2} else if(subStr(srcValue, 0, 2) =="f6") {3} else{255}"#;
        assert_eq!(run(e, s("01"), None), V::Num(2.0));
        assert_eq!(run(e, s("f6"), None), V::Num(3.0));
        assert_eq!(run(e, s("42"), None), V::Num(255.0));
        // No branch taken: undefined.
        assert_eq!(run(r#"if(srcValue == "x") {1}"#, s("y"), None), V::Undef);
        // Nested chain with targetKey, as in the smoke sensor rule.
        let sm = r#"if(targetKey == "event.2.1") { [] }else if(targetKey == "prop.2.1") { if( parseInt(srcValue, 16, 64) == 0 ) { 1 } else if( parseInt(srcValue, 16, 64) == 2 ) { 2 } }"#;
        assert_eq!(run(sm, s("02"), Some("prop.2.1")), V::Num(2.0));
        assert_eq!(run(sm, s("01"), Some("event.2.1")), V::List(vec![]));
        assert_eq!(run(sm, s("01"), Some("prop.2.1")), V::Undef);
    }

    #[test]
    fn list_values_and_event_keys() {
        let k = r#"if(subStr(srcValue[0],4,6) == "00") {"event.2.1"} else if(subStr(srcValue[0],4,6) == "01") {"event.2.2"} else if(subStr(srcValue[0],4,6) == "02") {"event.2.3"}"#;
        assert_eq!(run(k, V::List(vec![s("000001")]), None), s("event.2.2"));
        assert_eq!(run(k, V::List(vec![s("000003")]), None), V::Undef);
        let k2 = r#"if (srcValue[0] == "000000") {"event.2.1"} else if (srcValue[0] == "000002") {"event.2.2"}"#;
        assert_eq!(run(k2, V::List(vec![s("000002")]), None), s("event.2.2"));
    }

    #[test]
    fn unsupported_syntax_and_functions_fail() {
        assert!(Expr::parse("function(").is_err());
        assert!(Expr::parse("[1,").is_err());
        let lock = Expr::parse("[operationMethod(srcValue[0])]").unwrap();
        assert_eq!(lock.eval(&V::List(vec![s("00")]), None), Err(EvalError));
        assert!(Expr::parse(&"(".repeat(200)).is_err());
        assert!(Expr::parse("1 2").is_err());
    }

    #[test]
    fn js_semantics_of_the_helpers() {
        // reverseBytes leaves odd or short strings alone; substring swaps and clamps.
        assert_eq!(run("reverseBytes(srcValue)", s("abc"), None), s("abc"));
        assert_eq!(run("reverseBytes(srcValue)", s("010203"), None), s("030201"));
        assert_eq!(run("subStr(srcValue, 4, 1)", s("abcdef"), None), s("bcd"));
        assert_eq!(run("subStr(srcValue, 2, 99)", s("abcdef"), None), s("cdef"));
        // Empty hex has no digits: NaN, which callers reject.
        match run("parseInt(srcValue, 16, 64)", s(""), None) {
            V::Num(n) => assert!(n.is_nan()),
            other => panic!("{other:?}"),
        }
        assert_eq!(run("srcValue == 0", s("00"), None), V::Bool(true));
        assert_eq!(run("max(parseInt(subStr(srcValue,0,2),16,64)) > 6", s("0a"), None), V::Bool(true));
    }
}
