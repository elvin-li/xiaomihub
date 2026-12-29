//! Small JavaScript value semantics the official engine relies on.
//!
//! The official engine is QuickJS code, so comparisons, `String(v)`, `Number(s)` and
//! `JSON.stringify` follow ECMAScript rules. Node implementations use these helpers so that
//! log lines and compare results match byte for byte (for example `1` instead of `1.0`).

use serde_json::{Map, Value};

/// `typeof v === "number"` for a JSON value (`None` = `undefined`).
pub fn is_number(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Number(_)))
}

/// Numeric value of a JSON number.
pub fn as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// `Number.isInteger(v)`.
pub fn is_integer(v: Option<&Value>) -> bool {
    match v.and_then(as_f64) {
        Some(f) => f.is_finite() && f.fract() == 0.0,
        None => false,
    }
}

/// Build a JSON number from an `f64` the way `JSON.stringify` prints it: integral values
/// become JSON integers (`3`, not `3.0`). `NaN`/`Infinity` become `null` like JSON does.
pub fn num(f: f64) -> Value {
    if !f.is_finite() {
        return Value::Null;
    }
    if f.fract() == 0.0 && f.abs() < 9.007_199_254_740_992e15 {
        if f == 0.0 {
            return Value::from(0i64);
        }
        return Value::from(f as i64);
    }
    serde_json::Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null)
}

/// ECMAScript `Number(string)` (StringToNumber): trims whitespace, `""` is `0`,
/// accepts `0x`/`0o`/`0b` prefixes and `Infinity`, otherwise decimal; anything else is `NaN`.
pub fn string_to_number(s: &str) -> f64 {
    let t = s.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if t.is_empty() {
        return 0.0;
    }
    let radix = |p: &str, r: u32| -> f64 {
        if p.is_empty() {
            return f64::NAN;
        }
        let mut acc = 0f64;
        for c in p.chars() {
            match c.to_digit(r) {
                Some(d) => acc = acc * r as f64 + d as f64,
                None => return f64::NAN,
            }
        }
        acc
    };
    let lower = t.to_ascii_lowercase();
    if let Some(p) = lower.strip_prefix("0x") {
        return radix(p, 16);
    }
    if let Some(p) = lower.strip_prefix("0o") {
        return radix(p, 8);
    }
    if let Some(p) = lower.strip_prefix("0b") {
        return radix(p, 2);
    }
    match t {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    let valid = {
        let b = t.as_bytes();
        let mut i = 0;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let ds = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let mut digits = i - ds;
        if i < b.len() && b[i] == b'.' {
            i += 1;
            let fs = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            digits += i - fs;
        }
        if digits > 0 && i < b.len() && (b[i] == b'e' || b[i] == b'E') {
            i += 1;
            if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                i += 1;
            }
            let es = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i == es {
                return f64::NAN;
            }
        }
        digits > 0 && i == b.len()
    };
    if !valid {
        return f64::NAN;
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

/// ECMAScript `ToNumber` for a JSON value (`None` = `undefined`).
pub fn to_number(v: Option<&Value>) -> f64 {
    match v {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => string_to_number(s),
        Some(other) => string_to_number(&to_js_string(Some(other))),
    }
}

/// ECMAScript `Number::toString()` (radix 10).
pub fn number_to_string(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f == 0.0 {
        return "0".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    let neg = f < 0.0;
    // Shortest round-trip digits from Rust's LowerExp, then the ECMAScript layout rules.
    let e = format!("{:e}", f.abs());
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = exp.parse::<i32>().unwrap_or(0) + 1;
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        let e1 = n - 1;
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if e1 >= 0 { '+' } else { '-' });
        out.push_str(&e1.abs().to_string());
    }
    out
}

/// ECMAScript `String(v)` / string concatenation of a JSON value (`None` = `"undefined"`).
pub fn to_js_string(v: Option<&Value>) -> String {
    match v {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| match x {
                Value::Null => String::new(),
                other => to_js_string(Some(other)),
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}

/// `JSON.stringify(v)` with JavaScript number formatting (`1` not `1.0`, `1e+21`).
/// Object keys come out in the order of the `serde_json::Map` (sorted, see `mod.rs`).
pub fn json_stringify(v: &Value) -> String {
    let mut out = String::new();
    write_json(v, &mut out);
    out
}

fn write_json(v: &Value, out: &mut String) {
    match v {
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(f64::NAN);
            if f.is_finite() {
                if n.is_i64() || n.is_u64() {
                    out.push_str(&n.to_string());
                } else {
                    out.push_str(&number_to_string(f));
                }
            } else {
                out.push_str("null");
            }
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                write_json(x, out);
            }
            out.push('}');
        }
        other => out.push_str(&serde_json::to_string(other).unwrap_or_default()),
    }
}

/// `a === b` (numbers by value, objects never equal unless both empty-identical is not
/// assumed: JS compares object identity, so two objects are treated as different).
pub fn strict_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(Value::Null), Some(Value::Null)) => true,
        (Some(Value::Bool(x)), Some(Value::Bool(y))) => x == y,
        (Some(Value::Number(x)), Some(Value::Number(y))) => x.as_f64() == y.as_f64(),
        (Some(Value::String(x)), Some(Value::String(y))) => x == y,
        _ => false,
    }
}

/// `SameValueZero` as used by `Array.prototype.includes`.
pub fn same_value_zero(a: Option<&Value>, b: Option<&Value>) -> bool {
    if let (Some(Value::Number(x)), Some(Value::Number(y))) = (a, b) {
        let (x, y) = (x.as_f64().unwrap_or(f64::NAN), y.as_f64().unwrap_or(f64::NAN));
        return x == y || (x.is_nan() && y.is_nan());
    }
    strict_eq(a, b)
}

/// `a == b` (Abstract Equality) for JSON values (`None` = `undefined`).
pub fn loose_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    let nullish = |v: Option<&Value>| matches!(v, None | Some(Value::Null));
    if nullish(a) || nullish(b) {
        return nullish(a) && nullish(b);
    }
    let (a, b) = (a.unwrap_or(&Value::Null), b.unwrap_or(&Value::Null));
    let is_obj = |v: &Value| matches!(v, Value::Array(_) | Value::Object(_));
    match (a, b) {
        (Value::Number(_), Value::Number(_))
        | (Value::String(_), Value::String(_))
        | (Value::Bool(_), Value::Bool(_)) => strict_eq(Some(a), Some(b)),
        _ if is_obj(a) && is_obj(b) => false,
        (Value::Bool(_), _) => loose_eq(Some(&num(to_number(Some(a)))), Some(b)),
        (_, Value::Bool(_)) => loose_eq(Some(a), Some(&num(to_number(Some(b))))),
        (Value::Number(x), Value::String(s)) | (Value::String(s), Value::Number(x)) => {
            x.as_f64() == Some(string_to_number(s))
        }
        _ if is_obj(a) => loose_eq(Some(&Value::String(to_js_string(Some(a)))), Some(b)),
        _ if is_obj(b) => loose_eq(Some(a), Some(&Value::String(to_js_string(Some(b))))),
        _ => false,
    }
}

/// `typeof v === "object" && v !== null` (arrays count as objects, like JS).
pub fn is_object_like(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Object(_)) | Some(Value::Array(_)))
}

/// Object view of a value, if it is a JSON object.
pub fn obj(v: Option<&Value>) -> Option<&Map<String, Value>> {
    match v {
        Some(Value::Object(m)) => Some(m),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn number_strings_match_js() {
        assert_eq!(number_to_string(1.0), "1");
        assert_eq!(number_to_string(-3.5), "-3.5");
        assert_eq!(number_to_string(0.1), "0.1");
        assert_eq!(number_to_string(1e21), "1e+21");
        assert_eq!(number_to_string(1e-7), "1e-7");
        assert_eq!(number_to_string(123456789012.0), "123456789012");
        assert_eq!(number_to_string(0.000001), "0.000001");
        assert_eq!(number_to_string(f64::NAN), "NaN");
    }

    #[test]
    fn string_to_number_rules() {
        assert_eq!(string_to_number(" 12 "), 12.0);
        assert_eq!(string_to_number(""), 0.0);
        assert_eq!(string_to_number("0x1f"), 31.0);
        assert_eq!(string_to_number("1e-5"), 1e-5);
        assert_eq!(string_to_number("Infinity"), f64::INFINITY);
        assert!(string_to_number("12a").is_nan());
        assert!(string_to_number(".").is_nan());
        assert_eq!(string_to_number(".5"), 0.5);
    }

    #[test]
    fn equality_rules() {
        assert!(loose_eq(Some(&json!(1)), Some(&json!("1"))));
        assert!(loose_eq(Some(&json!(1)), Some(&json!(true))));
        assert!(loose_eq(Some(&json!(1.0)), Some(&json!(1))));
        assert!(!loose_eq(Some(&json!(0)), None));
        assert!(loose_eq(Some(&Value::Null), None));
        assert!(!strict_eq(Some(&json!(1)), Some(&json!("1"))));
        assert!(strict_eq(Some(&json!(2.0)), Some(&json!(2))));
        assert!(loose_eq(Some(&json!([1])), Some(&json!(1))));
    }

    #[test]
    fn stringify_uses_js_numbers() {
        assert_eq!(json_stringify(&json!({"n": num(3.0)})), r#"{"n":3}"#);
        assert_eq!(json_stringify(&json!([true])), "[true]");
        assert_eq!(json_stringify(&json!([1.5, "a"])), r#"[1.5,"a"]"#);
    }
}
