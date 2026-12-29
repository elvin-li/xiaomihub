//! `Calculator.eval` (spec §5.7): the expression language of `varSetNumber`.
//!
//! The expression is split recursively on the **last** operator of the lowest priority found at
//! bracket depth 0 (priorities: `,` 0 < `+ -` 1 < `* / %` 2 < function call 3 < number 4).
//! Numbers go through ECMAScript `Number(text)`, so `0x1f`, `Infinity` and surrounding
//! whitespace are accepted and the empty text is `Invalid number`.
//!
//! Values follow JavaScript: a comma builds an array, `()` without an argument is `undefined`,
//! and arithmetic requires `typeof === "number"` operands (`Invalid expression` otherwise).
//! The time functions read the local time of the engine [`Clock`]; `rand`/`randint` use a
//! small process-wide generator unless a test supplies its own.

use super::clock::Clock;
use super::js;
use std::sync::atomic::{AtomicU64, Ordering};

/// Nesting limit (the official engine dies with a stack overflow far later; this keeps the Rust
/// stack small for hostile input).
const MAX_DEPTH: usize = 300;

/// Result of an evaluation (a JavaScript value of the official evaluator).
#[derive(Debug, Clone, PartialEq)]
pub enum CalcValue {
    /// `undefined` (e.g. the expression `()`).
    Undefined,
    /// A number (never `NaN` at the top of a successful evaluation).
    Number(f64),
    /// A comma list; elements are numbers or `undefined`.
    Array(Vec<CalcValue>),
}

impl CalcValue {
    /// `Array.isArray(v) ? v[0] : v`, the unwrapping `varSetNumber` applies.
    pub fn first(self) -> CalcValue {
        match self {
            CalcValue::Array(a) => a.into_iter().next().unwrap_or(CalcValue::Undefined),
            other => other,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Comma,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Func,
    Number,
}

impl Op {
    fn pri(self) -> u8 {
        match self {
            Op::Comma => 0,
            Op::Add | Op::Sub => 1,
            Op::Mul | Op::Div | Op::Mod => 2,
            Op::Func => 3,
            Op::Number => 4,
        }
    }

    fn of(c: char) -> Option<Op> {
        Some(match c {
            ',' => Op::Comma,
            '+' => Op::Add,
            '-' => Op::Sub,
            '*' => Op::Mul,
            '/' => Op::Div,
            '%' => Op::Mod,
            _ => return None,
        })
    }
}

/// Process-wide generator behind `Math.random()` (SplitMix64 over an atomic counter).
fn global_random() -> f64 {
    static STATE: AtomicU64 = AtomicU64::new(0);
    const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;
    if STATE.load(Ordering::Relaxed) == 0 {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(GOLDEN)
            | 1;
        // Losing the race only means somebody else seeded first.
        let _ = STATE.compare_exchange(0, seed, Ordering::Relaxed, Ordering::Relaxed);
    }
    let mut z = STATE.fetch_add(GOLDEN, Ordering::Relaxed).wrapping_add(GOLDEN);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z >> 11) as f64 / (1u64 << 53) as f64
}

/// `Calculator.eval(expr)` with the process-wide random generator.
pub fn eval(expr: &str, clock: &dyn Clock) -> Result<CalcValue, String> {
    eval_with(expr, clock, &mut global_random)
}

/// `Calculator.eval(expr)` with an explicit `Math.random` source.
pub fn eval_with(expr: &str, clock: &dyn Clock, random: &mut dyn FnMut() -> f64) -> Result<CalcValue, String> {
    let chars: Vec<char> = expr.chars().collect();
    let mut env = Env { clock, random };
    env.eval(&chars, 0)
}

struct Env<'a> {
    clock: &'a dyn Clock,
    random: &'a mut dyn FnMut() -> f64,
}

/// ECMAScript WhiteSpace + LineTerminator (what `String.prototype.trim` strips).
fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\u{b}'
            | '\u{c}'
            | '\r'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

fn trim(a: &[char]) -> &[char] {
    let s = a.iter().position(|c| !is_js_space(*c)).unwrap_or(a.len());
    let e = a.iter().rposition(|c| !is_js_space(*c)).map_or(s, |i| i + 1);
    &a[s..e]
}

/// `a.slice(from, to)` (indices already non-negative; out-of-range clamps, `to < from` is empty).
fn slice(a: &[char], from: usize, to: usize) -> &[char] {
    let to = to.min(a.len());
    let from = from.min(to);
    &a[from..to]
}

fn num_arg(args: &[CalcValue], i: usize) -> f64 {
    match args.get(i) {
        Some(CalcValue::Number(n)) => *n,
        _ => f64::NAN,
    }
}

/// `Math.round`: halves go up, `-0` is kept for `[-0.5, 0)`.
fn js_round(x: f64) -> f64 {
    if !x.is_finite() || x == 0.0 {
        return x;
    }
    let f = x.floor();
    let r = if x - f >= 0.5 { f + 1.0 } else { f };
    if r == 0.0 && x < 0.0 {
        -0.0
    } else {
        r
    }
}

/// `Math.pow` (differs from C `pow` for NaN exponents and `|base| == 1` with infinite exponents).
fn js_pow(x: f64, y: f64) -> f64 {
    if y.is_nan() || (x.abs() == 1.0 && y.is_infinite()) {
        return f64::NAN;
    }
    x.powf(y)
}

/// `Math.max` / `Math.min` over every argument (`undefined` is `NaN`).
fn js_extreme(args: &[CalcValue], max: bool) -> f64 {
    let mut acc = if max { f64::NEG_INFINITY } else { f64::INFINITY };
    let mut nan = false;
    for i in 0..args.len() {
        let x = num_arg(args, i);
        if x.is_nan() {
            nan = true;
            continue;
        }
        let better = if max { x > acc } else { x < acc };
        let zero_tie = x == 0.0 && acc == 0.0 && (if max { acc.is_sign_negative() && x.is_sign_positive() } else { acc.is_sign_positive() && x.is_sign_negative() });
        if better || zero_tie {
            acc = x;
        }
    }
    if nan {
        f64::NAN
    } else {
        acc
    }
}

/// Civil date from days since 1970-01-01 (proleptic Gregorian). Returns `(year, month 1-12, day 1-31)`.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

impl Env<'_> {
    /// `new Date().getX()` on the engine clock's local time.
    fn date_part(&self, part: &str) -> f64 {
        let local = self.clock.local_ms(self.clock.now_ms());
        let days = local.div_euclid(86_400_000);
        let ms_of_day = local.rem_euclid(86_400_000);
        let (y, m, d) = civil_from_days(days);
        let v = match part {
            "year" => y,
            "month" => m,
            "date" => d,
            "day" => (days + 4).rem_euclid(7),
            "hours" => ms_of_day / 3_600_000,
            "minutes" => ms_of_day / 60_000 % 60,
            _ => ms_of_day / 1000 % 60,
        };
        v as f64
    }

    /// The `FUNCS` table. `None` is an unknown name (`Invalid function`).
    fn call(&mut self, name: &str, args: &[CalcValue]) -> Option<CalcValue> {
        let a = num_arg(args, 0);
        let b = num_arg(args, 1);
        let n = |x: f64| Some(CalcValue::Number(x));
        match name {
            "" => Some(args.first().cloned().unwrap_or(CalcValue::Undefined)),
            "abs" => n(a.abs()),
            "pow" => n(js_pow(a, b)),
            "log" => n(b.log2() / a.log2()),
            "sin" => n(a.sin()),
            "cos" => n(a.cos()),
            "tan" => n(a.tan()),
            "asin" => n(a.asin()),
            "acos" => n(a.acos()),
            "atan" => n(a.atan()),
            "max" => n(js_extreme(args, true)),
            "min" => n(js_extreme(args, false)),
            "round" => n(js_round(a)),
            "floor" => n(a.floor()),
            "ceil" => n(a.ceil()),
            "rand" => n((self.random)()),
            "randint" => {
                let r = (self.random)();
                n((r * ((b - a) + 1.0) + a).floor())
            }
            "now" => n(self.clock.now_ms() as f64),
            "year" | "month" | "date" | "day" | "hours" | "minutes" | "seconds" => n(self.date_part(name)),
            "pi" => n(std::f64::consts::PI),
            "e" => n(std::f64::consts::E),
            _ => None,
        }
    }

    fn eval(&mut self, text: &[char], depth: usize) -> Result<CalcValue, String> {
        if depth > MAX_DEPTH {
            return Err("stack overflow".into());
        }
        let a = trim(text);
        let mut op = Op::Number;
        let mut pos: Option<usize> = None;
        let mut level: i64 = 0;
        for (l, &c) in a.iter().enumerate() {
            if c == '(' {
                if level == 0 && op.pri() > Op::Func.pri() {
                    op = Op::Func;
                    pos = Some(l);
                }
                level += 1;
            } else if c == ')' {
                level -= 1;
            } else if level == 0 {
                if c == '-' || c == '+' {
                    // A sign right after `e + - * / %` (ignoring spaces) is part of a number.
                    let mut r = l as isize - 1;
                    while r >= 0 && a[r as usize] == ' ' {
                        r -= 1;
                    }
                    if r >= 0 && matches!(a[r as usize], 'e' | '+' | '-' | '*' | '/' | '%') {
                        continue;
                    }
                }
                if let Some(o) = Op::of(c) {
                    if o.pri() <= op.pri() {
                        op = o;
                        pos = Some(l);
                    }
                }
            }
        }
        if level != 0 {
            return Err("Bracket error".into());
        }
        let result = match (op, pos) {
            (Op::Comma, Some(p)) => {
                let left = self.eval(&a[..p], depth + 1)?;
                let right = self.eval(&a[p + 1..], depth + 1)?;
                let mut out = match left {
                    CalcValue::Array(v) => v,
                    other => vec![other],
                };
                match right {
                    CalcValue::Array(v) => out.extend(v),
                    other => out.push(other),
                }
                return Ok(CalcValue::Array(out));
            }
            (Op::Add | Op::Sub, Some(p)) => {
                let left_text = &a[..p];
                let left = if trim(left_text).is_empty() { CalcValue::Number(0.0) } else { self.eval(left_text, depth + 1)? };
                let right = self.eval(&a[p + 1..], depth + 1)?;
                let (CalcValue::Number(x), CalcValue::Number(y)) = (left, right) else {
                    return Err("Invalid expression".into());
                };
                CalcValue::Number(if op == Op::Add { x + y } else { x - y })
            }
            (Op::Mul | Op::Div | Op::Mod, Some(p)) => {
                let left = self.eval(&a[..p], depth + 1)?;
                let right = self.eval(&a[p + 1..], depth + 1)?;
                let (CalcValue::Number(x), CalcValue::Number(y)) = (left, right) else {
                    return Err("Invalid expression".into());
                };
                CalcValue::Number(match op {
                    Op::Mul => x * y,
                    Op::Div => x / y,
                    _ => x % y,
                })
            }
            (Op::Func, Some(p)) => {
                let name: String = trim(&a[..p]).iter().collect();
                // Unknown names are rejected before the arguments are evaluated.
                const NAMES: [&str; 27] = [
                    "", "abs", "pow", "log", "sin", "cos", "tan", "asin", "acos", "atan", "max", "min", "round", "floor",
                    "ceil", "rand", "randint", "now", "year", "month", "date", "day", "hours", "minutes", "seconds", "pi",
                    "e",
                ];
                if !NAMES.contains(&name.as_str()) {
                    return Err("Invalid function".into());
                }
                let inner = slice(a, p + 1, a.len().saturating_sub(1));
                let args = if inner.iter().all(|c| is_js_space(*c)) {
                    Vec::new()
                } else {
                    match self.eval(inner, depth + 1)? {
                        CalcValue::Array(v) => v,
                        other => vec![other],
                    }
                };
                self.call(&name, &args).ok_or_else(|| "Invalid function".to_string())?
            }
            _ => {
                let s: String = a.iter().collect();
                if a.is_empty() {
                    return Err("Invalid number".into());
                }
                let n = js::string_to_number(&s);
                if n.is_nan() {
                    return Err("Invalid number".into());
                }
                CalcValue::Number(n)
            }
        };
        if matches!(result, CalcValue::Number(n) if n.is_nan()) {
            return Err("Math error".into());
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primary::geek::clock::FixedClock;

    /// Wall time 2026-03-15 14:30:45.123 UTC, a Sunday (22:30:45 at UTC+8).
    const SUNDAY: i64 = 1_773_585_045_123;

    fn run(expr: &str) -> Result<CalcValue, String> {
        let clock = FixedClock::new(SUNDAY, 8 * 3_600_000);
        eval_with(expr, &*clock, &mut || 0.5)
    }

    fn num(expr: &str) -> String {
        match run(expr) {
            Ok(CalcValue::Number(n)) => js::number_to_string(n),
            other => format!("{other:?}"),
        }
    }

    fn err(expr: &str) -> String {
        run(expr).err().unwrap_or_else(|| format!("{expr:?} did not fail"))
    }

    /// Cases derived by hand from the §5.7 rules (split on the last lowest-priority operator).
    #[test]
    fn arithmetic_and_precedence_table() {
        let table: &[(&str, &str)] = &[
            ("1+2", "3"),
            ("1+2*3", "7"),
            ("(1+2)*3", "9"),
            ("10-4-3", "3"),
            ("100/10/5", "2"),
            ("2*3%4", "2"),
            ("7%4", "3"),
            ("-7%4", "-3"),
            ("7%-4", "3"),
            ("1/0", "Infinity"),
            ("-1/0", "-Infinity"),
            ("1e3", "1000"),
            ("1e-3", "0.001"),
            ("1E3", "1000"),
            ("2e+3", "2000"),
            ("1e-5*2", "0.00002"),
            ("2*-3", "-6"),
            ("2--3", "5"),
            ("2+-3", "-1"),
            ("2 - -3", "5"),
            ("3 * - 2", "-6"),
            ("- 3", "-3"),
            ("+3", "3"),
            ("--3", "3"),
            ("+-3", "-3"),
            ("0x1f", "31"),
            ("0b11+0o7", "10"),
            ("Infinity", "Infinity"),
            ("-Infinity", "-Infinity"),
            (" 12 ", "12"),
            (".5+5.", "5.5"),
            ("(1)", "1"),
            ("((2))*(3)", "6"),
            ("(1,2)", "1"),
            ("(1,2)+1", "2"),
            ("1+(2,3)", "3"),
            ("2*3+4*5", "26"),
            ("2*(3+4)*5", "70"),
            ("8/2*4", "16"),
            ("1-1-1-1", "-2"),
            ("0.1+0.2", "0.30000000000000004"),
            ("1e21", "1e+21"),
            ("(((1+2)))", "3"),
            ("abs(-3)", "3"),
            ("abs( -3.5 )", "3.5"),
            (" abs (1)", "1"),
            ("abs(1,2)", "1"),
            ("abs(1)+1", "2"),
            ("2*abs(-3)", "6"),
            ("abs(abs(-2))", "2"),
            ("pow(2,10)", "1024"),
            ("pow(2,0.5)", "1.4142135623730951"),
            ("pow(0,0)", "1"),
            ("pow(2,3)*pow(2,2)", "32"),
            ("log(2,1024)", "10"),
            ("log(10,1000)", "3"),
            ("log(1,5)", "Infinity"),
            ("log(2,0)", "-Infinity"),
            ("sin(0)", "0"),
            ("cos(0)", "1"),
            ("tan(0)", "0"),
            ("acos(1)", "0"),
            ("atan(0)", "0"),
            ("atan(1)*4", "3.141592653589793"),
            ("pi()", "3.141592653589793"),
            ("pi( )", "3.141592653589793"),
            ("pi(1)", "3.141592653589793"),
            ("e()", "2.718281828459045"),
            ("e()-1", "1.718281828459045"),
            ("max(1,5,3)", "5"),
            ("min(4,2,8)", "2"),
            ("max(7)", "7"),
            ("max()", "-Infinity"),
            ("min()", "Infinity"),
            ("max(1,2+3)", "5"),
            ("max(abs(-1),abs(-5))", "5"),
            ("round(2.5)", "3"),
            ("round(-2.5)", "-2"),
            ("round(-0.4)", "0"),
            ("round(0.49999999999999994)", "0"),
            ("floor(-1.5)", "-2"),
            ("floor(2.9)", "2"),
            ("ceil(-1.5)", "-1"),
            ("ceil(1.2)", "2"),
            ("round(rand()*100)", "50"),
            ("randint(1,6)", "4"),
            ("randint(3,3)", "3"),
        ];
        assert!(table.len() >= 80);
        for (expr, want) in table {
            assert_eq!(&num(expr), want, "expression {expr:?}");
        }
    }

    #[test]
    fn signed_zero_is_kept_for_round() {
        assert!(matches!(run("round(-0.4)"), Ok(CalcValue::Number(n)) if n == 0.0 && n.is_sign_negative()));
        assert!(matches!(run("-0"), Ok(CalcValue::Number(n)) if n == 0.0 && n.is_sign_positive()), "0 - 0 is +0");
    }

    #[test]
    fn comma_builds_arrays_and_first_element_wins() {
        let arr = |v: &[f64]| Ok(CalcValue::Array(v.iter().map(|x| CalcValue::Number(*x)).collect()));
        assert_eq!(run("1,2"), arr(&[1.0, 2.0]));
        assert_eq!(run("1,2,3"), arr(&[1.0, 2.0, 3.0]));
        assert_eq!(run("1+1,2*2"), arr(&[2.0, 4.0]));
        assert_eq!(run("1,2+3"), arr(&[1.0, 5.0]));
        assert_eq!(run("1,(2,3)"), arr(&[1.0, 2.0]), "the group is the identity function: first argument only");
        assert_eq!(run("1,2").unwrap().first(), CalcValue::Number(1.0));
        assert_eq!(CalcValue::Array(vec![]).first(), CalcValue::Undefined);
    }

    #[test]
    fn empty_call_is_undefined() {
        assert_eq!(run("()"), Ok(CalcValue::Undefined));
        assert_eq!(run("(())"), Ok(CalcValue::Undefined));
        assert_eq!(run("1,()"), Ok(CalcValue::Array(vec![CalcValue::Number(1.0), CalcValue::Undefined])));
        assert_eq!(run("()+1"), Err("Invalid expression".into()));
        assert_eq!(run("1*()"), Err("Invalid expression".into()));
        assert_eq!(run("-()"), Err("Invalid expression".into()));
    }

    #[test]
    fn error_strings() {
        for e in ["", "   ", "abc", "e", "pi", "1 2", "1+", "*3", "1+*2", "1.5.2", "0x", "1_000", "0x1e-2", "1e", "1e+", "1,2*", "1,,2", ")(", "(1)(2)"] {
            assert_eq!(err(e), "Invalid number", "{e:?}");
        }
        for e in ["(1", "1)", "((1)", "max(1, 2", "abs(1)x"] {
            assert_eq!(err(e), "Bracket error", "{e:?}");
        }
        for e in ["Abs(1)", "foo(1)", "1(2)", "toString(1)"] {
            assert_eq!(err(e), "Invalid function", "{e:?}");
        }
        for e in ["0/0", "5%0", "Infinity-Infinity", "Infinity*0", "pow(1,Infinity)", "pow(2)", "log(2,-1)", "log(2)", "asin(2)", "abs()", "abs(())", "max(1,())", "randint(5)", "acos(2)+1"] {
            assert_eq!(err(e), "Math error", "{e:?}");
        }
        assert_eq!(err("$+1"), "Invalid number", "an unresolved variable placeholder is not a number");
    }

    #[test]
    fn unknown_function_fails_before_arguments_are_evaluated() {
        assert_eq!(err("nope(1+)"), "Invalid function");
    }

    #[test]
    fn deep_nesting_stops_instead_of_overflowing() {
        let deep = format!("{}1{}", "(".repeat(2000), ")".repeat(2000));
        assert_eq!(err(&deep), "stack overflow");
        let ok = format!("{}1{}", "(".repeat(100), ")".repeat(100));
        assert_eq!(num(&ok), "1");
    }

    #[test]
    fn random_functions_use_the_supplied_source() {
        let clock = FixedClock::new(SUNDAY, 0);
        let mut seq = [0.0, 0.999, 0.25].into_iter();
        let mut next = move || seq.next().unwrap_or(0.0);
        let mut get = |e: &str| match eval_with(e, &*clock, &mut next) {
            Ok(CalcValue::Number(n)) => n,
            other => panic!("{other:?}"),
        };
        assert_eq!(get("randint(1,6)"), 1.0);
        assert_eq!(get("randint(1,6)"), 6.0);
        assert_eq!(get("rand()"), 0.25);
        // The built-in generator stays in [0, 1).
        for _ in 0..1000 {
            let r = global_random();
            assert!((0.0..1.0).contains(&r));
        }
    }

    #[test]
    fn time_functions_use_local_time() {
        let at = |ms: i64, off_h: i64, e: &str| {
            let clock = FixedClock::new(ms, off_h * 3_600_000);
            match eval(e, &*clock) {
                Ok(CalcValue::Number(n)) => n,
                other => panic!("{e}: {other:?}"),
            }
        };
        // Sunday 2026-03-15 22:30:45 at UTC+8.
        let sunday: Vec<f64> = ["year()", "month()", "date()", "day()", "hours()", "minutes()", "seconds()"].iter().map(|e| at(SUNDAY, 8, e)).collect();
        assert_eq!(sunday, [2026.0, 3.0, 15.0, 0.0, 22.0, 30.0, 45.0]);
        assert_eq!(at(SUNDAY, 8, "now()"), SUNDAY as f64, "now() is the UTC timestamp");
        assert_eq!(at(SUNDAY, 0, "hours()*60+minutes()"), 14.0 * 60.0 + 30.0);
        // 2026-01-01 03:00 UTC is still Wednesday 2025-12-31 22:00 at UTC-5.
        let west: Vec<f64> = ["year()", "month()", "date()", "day()", "hours()"].iter().map(|e| at(1_767_236_400_000, -5, e)).collect();
        assert_eq!(west, [2025.0, 12.0, 31.0, 3.0, 22.0]);
        // Leap day, Thursday.
        let leap: Vec<f64> = ["year()", "month()", "date()", "day()"].iter().map(|e| at(1_709_208_000_000, 0, e)).collect();
        assert_eq!(leap, [2024.0, 2.0, 29.0, 4.0]);
        // Before 1970 (negative local time) keeps working: 1969-12-31 23:00 Wednesday.
        let old: Vec<f64> = ["year()", "month()", "date()", "day()", "hours()"].iter().map(|e| at(-3_600_000, 0, e)).collect();
        assert_eq!(old, [1969.0, 12.0, 31.0, 3.0, 23.0]);
    }

    /// 2000 random expressions; the expected numbers come from plain JavaScript arithmetic in
    /// `testdata/gen_calc_cases.js` (regenerate with `node gen_calc_cases.js`).
    #[test]
    fn matches_javascript_arithmetic_on_random_expressions() {
        let table = include_str!("testdata/calc_cases.tsv");
        let mut checked = 0;
        for line in table.lines() {
            let mut cols = line.split('\t');
            let (kind, expr, want) = (cols.next().unwrap(), cols.next().unwrap(), cols.next().unwrap());
            let got = run(expr);
            if want == "Math error" {
                assert_eq!(got, Err("Math error".into()), "{expr}");
            } else if kind == "x" {
                assert_eq!(num(expr), want, "{expr}");
            } else {
                let want_f: f64 = match want {
                    "Infinity" => f64::INFINITY,
                    "-Infinity" => f64::NEG_INFINITY,
                    w => w.parse().unwrap(),
                };
                let Ok(CalcValue::Number(g)) = got else { panic!("{expr}: {got:?}") };
                let ok = g == want_f || (g - want_f).abs() <= 1e-9 * want_f.abs().max(1.0);
                assert!(ok, "{expr}: got {g}, want {want_f}");
            }
            checked += 1;
        }
        assert_eq!(checked, 2000);
    }
}
