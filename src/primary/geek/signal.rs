//! Wire values, tri-state algebra and the shared `compareValue` rule (spec §3).

use super::js;
use serde_json::Value;

/// Kind of a port for `l` log typing (`isValidInputType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    /// Pulse / event port (value `null`).
    Signal,
    /// Level port (`true` / `false` / high-Z).
    TriState,
}

impl PortKind {
    /// Kind implied by a wire value: `null` is a signal, anything else a level.
    pub fn of(v: &Val) -> PortKind {
        if v.is_signal() {
            PortKind::Signal
        } else {
            PortKind::TriState
        }
    }
}

/// A value travelling on a wire or injected into a node.
///
/// `J(Value::Null)` is a signal; `J(Bool)` a level; `HighZ` is the official `stateHighZ`
/// symbol. Device and variable injections carry arbitrary JSON (`J(..)`).
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    /// The `stateHighZ` symbol (unknown level). Stored into inputs as `undefined`.
    HighZ,
    /// Any JSON value; `Null` is a signal.
    J(Value),
}

impl Val {
    /// A signal (pulse).
    pub const SIGNAL: Val = Val::J(Value::Null);

    /// Whether this is a signal (`null`).
    pub fn is_signal(&self) -> bool {
        matches!(self, Val::J(Value::Null))
    }

    /// Level value of a boolean.
    pub fn bool(b: bool) -> Val {
        Val::J(Value::Bool(b))
    }

    /// The text JS string concatenation produces for this value in an `l` line.
    pub fn log_repr(&self) -> String {
        match self {
            Val::HighZ => "undefined".into(),
            Val::J(v) => js::to_js_string(Some(v)),
        }
    }

    /// The value `setState` stores into an input (`None` = `undefined`), or `None` for a
    /// signal, which is not stored at all (see [`Val::stores`]).
    pub fn stored(&self) -> Option<Value> {
        match self {
            Val::HighZ => None,
            Val::J(v) => Some(v.clone()),
        }
    }

    /// `value !== null`: whether `setState` writes the value into the input slot.
    pub fn stores(&self) -> bool {
        !self.is_signal()
    }

    /// JSON view (`HighZ` and signal both map to `None`/`Null` respectively).
    pub fn json(&self) -> Option<&Value> {
        match self {
            Val::HighZ => None,
            Val::J(v) => Some(v),
        }
    }
}

impl From<Tri> for Val {
    fn from(t: Tri) -> Val {
        match t {
            Tri::True => Val::bool(true),
            Tri::False => Val::bool(false),
            Tri::HighZ => Val::HighZ,
        }
    }
}

/// Tri-state level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    False,
    True,
    HighZ,
}

impl Tri {
    /// Map a stored input (`None` = undefined) to a level; non-booleans are high-Z.
    pub fn of(v: Option<&Value>) -> Tri {
        match v {
            Some(Value::Bool(true)) => Tri::True,
            Some(Value::Bool(false)) => Tri::False,
            _ => Tri::HighZ,
        }
    }

    /// From a Rust bool.
    pub fn from_bool(b: bool) -> Tri {
        if b {
            Tri::True
        } else {
            Tri::False
        }
    }

    /// `Some(bool)` when the level is resolved.
    pub fn as_bool(self) -> Option<bool> {
        match self {
            Tri::True => Some(true),
            Tri::False => Some(false),
            Tri::HighZ => None,
        }
    }

    /// OR: true if either is true; else high-Z if either is not false; else false.
    pub fn or(self, o: Tri) -> Tri {
        if self == Tri::True || o == Tri::True {
            Tri::True
        } else if self != Tri::False || o != Tri::False {
            Tri::HighZ
        } else {
            Tri::False
        }
    }

    /// AND: false if either is false; else true if both true; else high-Z.
    pub fn and(self, o: Tri) -> Tri {
        if self == Tri::False || o == Tri::False {
            Tri::False
        } else if self == Tri::True && o == Tri::True {
            Tri::True
        } else {
            Tri::HighZ
        }
    }

    /// NOT: true↔false, high-Z stays high-Z.
    #[allow(clippy::should_implement_trait)]
    pub fn not(self) -> Tri {
        match self {
            Tri::True => Tri::False,
            Tri::False => Tri::True,
            Tri::HighZ => Tri::HighZ,
        }
    }

    /// Fold with OR starting at `false`.
    pub fn fold_or<I: IntoIterator<Item = Tri>>(it: I) -> Tri {
        it.into_iter().fold(Tri::False, Tri::or)
    }

    /// Fold with AND starting at `true`.
    pub fn fold_and<I: IntoIterator<Item = Tri>>(it: I) -> Tri {
        it.into_iter().fold(Tri::True, Tri::and)
    }
}

/// Error text thrown by `compareValue` for an unknown operator.
pub const UNKNOWN_OPERATOR: &str = "Unknown operator";

/// `compareValue(p, v)` (spec §3.5). `p` is the node's props (or an event argument object)
/// holding `operator`, `v1`, `v2`; `v` is the reported value (`None` = `undefined`).
pub fn compare_value(p: &Value, v: Option<&Value>) -> Result<bool, String> {
    let op = p.get("operator").and_then(Value::as_str).unwrap_or("");
    let v1 = p.get("v1");
    let num_v = v.and_then(js::as_f64);
    let cmp = |f: fn(f64, f64) -> bool| -> bool {
        match num_v {
            Some(x) => f(x, js::to_number(v1)),
            None => false,
        }
    };
    Ok(match op {
        ">=" => cmp(|a, b| a >= b),
        "<=" => cmp(|a, b| a <= b),
        ">" => cmp(|a, b| a > b),
        "<" => cmp(|a, b| a < b),
        "!=" => !js::loose_eq(v, v1),
        "=" => js::loose_eq(v, v1),
        "include" => match v1 {
            Some(Value::Array(a)) => a.iter().any(|x| js::same_value_zero(Some(x), v)),
            Some(Value::String(s)) => s.contains(&js::to_js_string(v)),
            _ => return Err(format!("not a function: {}.includes", js::to_js_string(v1))),
        },
        "between" => match num_v {
            Some(x) => x >= js::to_number(v1) && x <= js::to_number(p.get("v2")),
            None => false,
        },
        _ => return Err(UNKNOWN_OPERATOR.into()),
    })
}

/// Normalisation applied to device values before comparing when `dtype` is `boolean`:
/// `v === 1 || v === true`.
pub fn normalize_boolean(v: Option<&Value>) -> Value {
    let t = match v {
        Some(Value::Bool(true)) => true,
        Some(Value::Number(n)) => n.as_f64() == Some(1.0),
        _ => false,
    };
    Value::Bool(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tri_algebra_tables() {
        use Tri::*;
        let all = [False, True, HighZ];
        for a in all {
            for b in all {
                let or = a.or(b);
                let and = a.and(b);
                let exp_or = if a == True || b == True {
                    True
                } else if a == False && b == False {
                    False
                } else {
                    HighZ
                };
                let exp_and = if a == False || b == False {
                    False
                } else if a == True && b == True {
                    True
                } else {
                    HighZ
                };
                assert_eq!(or, exp_or, "{a:?} OR {b:?}");
                assert_eq!(and, exp_and, "{a:?} AND {b:?}");
            }
        }
        assert_eq!(True.not(), False);
        assert_eq!(False.not(), True);
        assert_eq!(HighZ.not(), HighZ);
        assert_eq!(Tri::fold_or([]), False);
        assert_eq!(Tri::fold_and([]), True);
        assert_eq!(Tri::of(Some(&json!(1))), HighZ);
    }

    #[test]
    fn compare_value_operators() {
        let p = |op: &str, v1: Value| json!({"operator": op, "v1": v1, "v2": 10});
        assert!(compare_value(&p(">=", json!(5)), Some(&json!(5))).unwrap());
        assert!(!compare_value(&p(">", json!(5)), Some(&json!(5))).unwrap());
        assert!(!compare_value(&p(">", json!(5)), Some(&json!("9"))).unwrap(), "string is not a number");
        assert!(compare_value(&p("<", json!(5)), Some(&json!(4.5))).unwrap());
        assert!(compare_value(&p("=", json!(1)), Some(&json!("1"))).unwrap(), "loose equality");
        assert!(compare_value(&p("!=", json!(1)), Some(&json!(2))).unwrap());
        assert!(!compare_value(&p("!=", json!(1)), Some(&json!(true))).unwrap());
        assert!(compare_value(&p("include", json!([1, 2, 3])), Some(&json!(2))).unwrap());
        assert!(!compare_value(&p("include", json!([1, 2, 3])), Some(&json!("2"))).unwrap());
        assert!(compare_value(&p("between", json!(5)), Some(&json!(10))).unwrap(), "inclusive");
        assert!(compare_value(&p("between", json!(5)), Some(&json!(5))).unwrap());
        assert!(!compare_value(&p("between", json!(5)), Some(&json!(11))).unwrap());
        assert!(!compare_value(&p("between", json!(5)), None).unwrap());
        assert_eq!(compare_value(&p("~", json!(5)), Some(&json!(5))), Err("Unknown operator".into()));
        assert_eq!(normalize_boolean(Some(&json!(1))), json!(true));
        assert_eq!(normalize_boolean(Some(&json!(2))), json!(false));
        assert_eq!(normalize_boolean(Some(&json!("true"))), json!(false));
    }

    #[test]
    fn log_repr_matches_js_concat() {
        assert_eq!(Val::SIGNAL.log_repr(), "null");
        assert_eq!(Val::HighZ.log_repr(), "undefined");
        assert_eq!(Val::bool(false).log_repr(), "false");
    }
}
