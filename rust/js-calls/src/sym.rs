//! What the analysis knows about a value: a constant, an object or array of them, or an expression
//! over what it does not know yet (a function's parameter, an element's attribute).

use serde::{Deserialize, Serialize};

/// The most nodes one value may have, where every {@link TEXT_PER_NODE} bytes of its text count as
/// one more. A value that would grow past it (a string doubled in a loop, a wrapper that nests
/// another, an object of long strings) is not known.
pub const MAX_NODES: usize = 2048;

/// The bytes of text that weigh as much as one node: a value holds at most 64 KiB of text.
pub const TEXT_PER_NODE: usize = 32;

/// The longest text a value resolves to.
pub const MAX_TEXT: usize = 8192;

/// A value as the analysis sees it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "v", rename_all = "camelCase")]
pub enum Sym {
    /// A string.
    Str(String),
    /// A finite number.
    Num(f64),
    /// A boolean.
    Bool(bool),
    /// `null`.
    Null,
    /// `undefined`, or a value that is absent.
    Undef,
    /// An object literal: its properties with names known, in order.
    Obj(Vec<(String, Sym)>),
    /// An array literal.
    Arr(Vec<Sym>),
    /// A parameter of a function: the function's id and the parameter's position.
    Param(u32, u32),
    /// An attribute of the element a handler acts on (`el.dataset.call`,
    /// `el.getAttribute("data-call")`), by its name in HTML.
    Attr(String),
    /// Strings joined.
    Concat(Vec<Sym>),
    /// `test ? then : otherwise`, and `||`, `&&`, `??` written that way.
    Cond(Box<Sym>, Box<Sym>, Box<Sym>),
    /// `a === b` (`true`), or `a !== b` (`false`).
    Eq(Box<Sym>, Box<Sym>, bool),
    /// An object as a query string (`new URLSearchParams(o)`, `$.param(o)`).
    Query(Box<Sym>),
    /// `JSON.stringify(value)`.
    Json(Box<Sym>),
    /// `encodeURIComponent(value)`.
    Encode(Box<Sym>),
    /// A function of the script being read, by id.
    Func(u32),
    /// An element the script makes (`document.createElement("script")`), by tag.
    Element(String),
    /// An axios instance, with its `baseURL` (empty for none).
    Axios(Box<Sym>),
    /// A property of a value not known yet (a parameter's): read once it is.
    Field(Box<Sym>, String),
    /// A header of a headers value not known yet, whatever its case.
    Header(Box<Sym>, String),
    /// `JSON.parse(text)`: written back by `JSON.stringify` as the text it was.
    Parsed(Box<Sym>),
    /// `object[key]` with a key not known yet: read once it is.
    Index(Box<Sym>, Box<Sym>),
    /// Not known.
    Unknown,
}

impl Sym {
    /// A number, or not known if it is not finite (JSON has no NaN).
    pub fn num(n: f64) -> Sym {
        if n.is_finite() {
            Sym::Num(n)
        } else {
            Sym::Unknown
        }
    }

    /// The weight of the value: its nodes, and its text by {@link TEXT_PER_NODE}. Counting stops just
    /// past {@link MAX_NODES}, so it costs at most that much.
    pub fn size(&self) -> usize {
        let mut n = 0;
        self.count(&mut n);
        n
    }

    fn count(&self, n: &mut usize) {
        *n += 1;
        if *n > MAX_NODES {
            return;
        }
        match self {
            Sym::Str(s) | Sym::Attr(s) | Sym::Element(s) => *n += s.len() / TEXT_PER_NODE,
            Sym::Obj(entries) => {
                for (k, v) in entries {
                    *n += k.len() / TEXT_PER_NODE;
                    v.count(n);
                    if *n > MAX_NODES {
                        return;
                    }
                }
            }
            Sym::Arr(items) | Sym::Concat(items) => {
                for v in items {
                    v.count(n);
                    if *n > MAX_NODES {
                        return;
                    }
                }
            }
            Sym::Cond(a, b, c) => {
                a.count(n);
                b.count(n);
                c.count(n);
            }
            Sym::Eq(a, b, _) | Sym::Index(a, b) => {
                a.count(n);
                b.count(n);
            }
            Sym::Query(v) | Sym::Json(v) | Sym::Encode(v) | Sym::Axios(v) | Sym::Parsed(v) => {
                v.count(n)
            }
            Sym::Field(v, name) | Sym::Header(v, name) => {
                *n += name.len() / TEXT_PER_NODE;
                v.count(n);
            }
            _ => {}
        }
    }

    /// The value, or not known if it is over {@link MAX_NODES}.
    pub fn bounded(self) -> Sym {
        if self.size() > MAX_NODES {
            Sym::Unknown
        } else {
            self
        }
    }

    /// Whether the value depends on a parameter of the function `func`.
    pub fn has_param(&self, func: u32) -> bool {
        self.any(&|s| matches!(s, Sym::Param(f, _) if *f == func))
    }

    /// Whether the value depends on any parameter.
    pub fn has_any_param(&self) -> bool {
        self.any(&|s| matches!(s, Sym::Param(..)))
    }

    /// Whether the value reads an element's attribute.
    pub fn has_attr(&self) -> bool {
        self.any(&|s| matches!(s, Sym::Attr(_)))
    }

    fn any(&self, test: &dyn Fn(&Sym) -> bool) -> bool {
        if test(self) {
            return true;
        }
        match self {
            Sym::Obj(entries) => entries.iter().any(|(_, v)| v.any(test)),
            Sym::Arr(items) | Sym::Concat(items) => items.iter().any(|v| v.any(test)),
            Sym::Cond(a, b, c) => a.any(test) || b.any(test) || c.any(test),
            Sym::Eq(a, b, _) | Sym::Index(a, b) => a.any(test) || b.any(test),
            Sym::Query(v)
            | Sym::Json(v)
            | Sym::Encode(v)
            | Sym::Axios(v)
            | Sym::Parsed(v)
            | Sym::Field(v, _)
            | Sym::Header(v, _) => v.any(test),
            _ => false,
        }
    }

    /// The value with every node passed through `f`, from the leaves up.
    fn map(&self, f: &dyn Fn(&Sym) -> Option<Sym>) -> Sym {
        if let Some(v) = f(self) {
            return v;
        }
        let b = |v: &Sym| Box::new(v.map(f));
        match self {
            Sym::Obj(entries) => {
                Sym::Obj(entries.iter().map(|(k, v)| (k.clone(), v.map(f))).collect())
            }
            Sym::Arr(items) => Sym::Arr(items.iter().map(|v| v.map(f)).collect()),
            Sym::Concat(items) => Sym::Concat(items.iter().map(|v| v.map(f)).collect()),
            Sym::Cond(a, x, y) => Sym::Cond(b(a), b(x), b(y)),
            Sym::Eq(x, y, same) => Sym::Eq(b(x), b(y), *same),
            Sym::Index(x, y) => Sym::Index(b(x), b(y)),
            Sym::Query(v) => Sym::Query(b(v)),
            Sym::Json(v) => Sym::Json(b(v)),
            Sym::Encode(v) => Sym::Encode(b(v)),
            Sym::Axios(v) => Sym::Axios(b(v)),
            Sym::Parsed(v) => Sym::Parsed(b(v)),
            Sym::Field(v, k) => Sym::Field(b(v), k.clone()),
            Sym::Header(v, k) => Sym::Header(b(v), k.clone()),
            other => other.clone(),
        }
    }

    /// The value with the parameters of `func` replaced by `args` (a missing one is `undefined`),
    /// and what that makes known worked out.
    pub fn subst(&self, func: u32, args: &[Sym]) -> Sym {
        self.map(&|s| match s {
            Sym::Param(f, i) if *f == func => {
                Some(args.get(*i as usize).cloned().unwrap_or(Sym::Undef))
            }
            _ => None,
        })
        .simplify()
        .bounded()
    }

    /// The value with every parameter id `from` renumbered `to`.
    pub fn renumber(&self, from: u32, to: u32) -> Sym {
        self.map(&|s| match s {
            Sym::Param(f, i) if *f == from => Some(Sym::Param(to, *i)),
            _ => None,
        })
    }

    /// The value with what is known worked out: a condition whose test is known is its branch, a
    /// property of an object now known is that property's value.
    pub fn simplify(&self) -> Sym {
        let b = |v: &Sym| Box::new(v.simplify());
        match self {
            Sym::Obj(entries) => Sym::Obj(
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.simplify()))
                    .collect(),
            ),
            Sym::Arr(items) => Sym::Arr(items.iter().map(Sym::simplify).collect()),
            Sym::Concat(items) => Sym::Concat(items.iter().map(Sym::simplify).collect()),
            Sym::Cond(t, x, y) => {
                let t = t.simplify();
                match t.truthy() {
                    Some(true) => x.simplify(),
                    Some(false) => y.simplify(),
                    None => Sym::Cond(Box::new(t), b(x), b(y)),
                }
            }
            Sym::Eq(x, y, same) => Sym::Eq(b(x), b(y), *same),
            Sym::Query(v) => Sym::Query(b(v)),
            Sym::Json(v) => Sym::Json(b(v)),
            Sym::Encode(v) => Sym::Encode(b(v)),
            Sym::Axios(v) => Sym::Axios(b(v)),
            Sym::Parsed(v) => Sym::Parsed(b(v)),
            Sym::Field(v, k) => field(&v.simplify(), k),
            Sym::Index(o, k) => index(o.simplify(), k.simplify()),
            Sym::Header(v, k) => header(&v.simplify(), k),
            other => other.clone(),
        }
    }

    /// Whether the value is truthy, if that is known.
    pub fn truthy(&self) -> Option<bool> {
        match self {
            Sym::Str(s) => Some(!s.is_empty()),
            Sym::Num(n) => Some(*n != 0.0),
            Sym::Bool(b) => Some(*b),
            Sym::Null | Sym::Undef => Some(false),
            Sym::Obj(_) | Sym::Arr(_) | Sym::Func(_) | Sym::Element(_) | Sym::Axios(_) => {
                Some(true)
            }
            Sym::Query(_) | Sym::Json(_) => Some(true),
            Sym::Concat(_) | Sym::Encode(_) => self.text().map(|t| !t.is_empty()),
            Sym::Cond(t, a, b) => match t.truthy()? {
                true => a.truthy(),
                false => b.truthy(),
            },
            Sym::Eq(a, b, same) => {
                let (a, b) = (a.text()?, b.text()?);
                Some((a == b) == *same)
            }
            Sym::Param(..)
            | Sym::Attr(_)
            | Sym::Unknown
            | Sym::Field(..)
            | Sym::Header(..)
            | Sym::Parsed(_)
            | Sym::Index(..) => None,
        }
    }

    /// The value as JavaScript turns it into a string, if it is known.
    pub fn text(&self) -> Option<String> {
        let t = match self {
            Sym::Str(s) => s.clone(),
            Sym::Num(n) => number_text(*n),
            Sym::Bool(b) => b.to_string(),
            Sym::Null => "null".to_owned(),
            Sym::Undef => "undefined".to_owned(),
            Sym::Concat(items) => {
                let mut out = String::new();
                for item in items {
                    out.push_str(&item.text()?);
                    if out.len() > MAX_TEXT {
                        return None;
                    }
                }
                out
            }
            Sym::Cond(t, a, b) => match t.truthy()? {
                true => a.text()?,
                false => b.text()?,
            },
            Sym::Query(v) => query(v)?,
            Sym::Json(v) => match &**v {
                Sym::Parsed(text) => text.text()?,
                other => serde_json::to_string(&json(other, 0)?).ok()?,
            },
            Sym::Encode(v) => encode(&v.text()?),
            Sym::Arr(items) => {
                let mut parts = Vec::new();
                for item in items {
                    parts.push(match item {
                        Sym::Null | Sym::Undef => String::new(),
                        other => other.text()?,
                    });
                }
                parts.join(",")
            }
            Sym::Obj(_) => "[object Object]".to_owned(),
            _ => return None,
        };
        if t.len() > MAX_TEXT { None } else { Some(t) }
    }
}

/// A property of a value: of an object, through conditions; `undefined` when the object has
/// none; a [`Sym::Field`] while the value is a parameter.
pub fn field(v: &Sym, key: &str) -> Sym {
    match v {
        Sym::Obj(entries) => entries
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map_or(Sym::Undef, |(_, v)| v.clone()),
        Sym::Cond(t, a, b) => {
            Sym::Cond(t.clone(), Box::new(field(a, key)), Box::new(field(b, key)))
        }
        Sym::Undef | Sym::Null => Sym::Undef,
        Sym::Param(..) | Sym::Field(..) => Sym::Field(Box::new(v.clone()), key.to_owned()),
        _ => Sym::Unknown,
    }
}

/// `object[key]`: a property, an element, or a [`Sym::Index`] while the key is not known.
pub fn index(object: Sym, key: Sym) -> Sym {
    match (&object, &key) {
        (Sym::Arr(items), Sym::Num(n)) if *n >= 0.0 && n.fract() == 0.0 => {
            items.get(*n as usize).cloned().unwrap_or(Sym::Undef)
        }
        (Sym::Obj(_) | Sym::Cond(..), Sym::Str(k)) => field(&object, k),
        (Sym::Obj(_), Sym::Num(n)) => field(&object, &number_text(*n)),
        (Sym::Obj(_) | Sym::Arr(_) | Sym::Param(..) | Sym::Field(..), k) if k.has_any_param() => {
            Sym::Index(Box::new(object), Box::new(key))
        }
        (Sym::Param(..) | Sym::Field(..), Sym::Str(k)) => field(&object, k),
        _ => Sym::Unknown,
    }
}

/// A header of a headers value (an object, an array of pairs), whatever its case.
pub fn header(v: &Sym, name: &str) -> Sym {
    match v {
        Sym::Obj(entries) => entries
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map_or(Sym::Undef, |(_, v)| v.clone()),
        Sym::Arr(pairs) => {
            for p in pairs.iter().rev() {
                if let Sym::Arr(kv) = p
                    && let (Some(k), Some(v)) = (kv.first(), kv.get(1))
                    && k.text().is_some_and(|k| k.eq_ignore_ascii_case(name))
                {
                    return v.clone();
                }
            }
            Sym::Undef
        }
        Sym::Cond(t, a, b) => Sym::Cond(
            t.clone(),
            Box::new(header(a, name)),
            Box::new(header(b, name)),
        ),
        Sym::Undef | Sym::Null => Sym::Undef,
        Sym::Param(..) | Sym::Field(..) => Sym::Header(Box::new(v.clone()), name.to_owned()),
        _ => Sym::Unknown,
    }
}

/// A number as JavaScript writes it: whole numbers without a fraction.
pub fn number_text(n: f64) -> String {
    if n == n.trunc() && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

/// The value as JSON, if every part of it is known.
fn json(v: &Sym, depth: usize) -> Option<serde_json::Value> {
    if depth > 32 {
        return None;
    }
    Some(match v {
        Sym::Str(_) | Sym::Concat(_) | Sym::Encode(_) | Sym::Query(_) | Sym::Cond(..) => match v {
            Sym::Cond(t, a, b) => {
                return json(if t.truthy()? { a } else { b }, depth + 1);
            }
            _ => serde_json::Value::String(v.text()?),
        },
        Sym::Num(n) if n.fract() == 0.0 && n.abs() < 9e15 => {
            serde_json::Value::Number(serde_json::Number::from(*n as i64))
        }
        Sym::Num(n) => serde_json::Number::from_f64(*n).map(serde_json::Value::Number)?,
        Sym::Bool(b) => serde_json::Value::Bool(*b),
        Sym::Null => serde_json::Value::Null,
        Sym::Obj(entries) => {
            let mut map = serde_json::Map::new();
            for (k, value) in entries {
                if matches!(value, Sym::Undef | Sym::Func(_)) {
                    continue;
                }
                map.insert(k.clone(), json(value, depth + 1)?);
            }
            serde_json::Value::Object(map)
        }
        Sym::Arr(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|i| match i {
                    Sym::Undef | Sym::Func(_) => Some(serde_json::Value::Null),
                    other => json(other, depth + 1),
                })
                .collect::<Option<Vec<_>>>()?,
        ),
        _ => return None,
    })
}

/// An object as `URLSearchParams` writes it: names and values encoded as a form encodes them.
fn query(v: &Sym) -> Option<String> {
    match v {
        Sym::Obj(entries) => {
            let mut parts = Vec::new();
            for (k, value) in entries {
                if matches!(value, Sym::Func(_)) {
                    continue;
                }
                parts.push(format!(
                    "{}={}",
                    form_encode(k),
                    form_encode(&value.text()?)
                ));
            }
            Some(parts.join("&"))
        }
        Sym::Str(s) => Some(s.trim_start_matches('?').to_owned()),
        Sym::Null | Sym::Undef => Some(String::new()),
        other => other.text(),
    }
}

/// `encodeURIComponent`.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `application/x-www-form-urlencoded`, as `URLSearchParams` writes it.
fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"*-._".contains(&b) {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn s(v: &str) -> Sym {
        Sym::Str(v.to_owned())
    }

    #[test]
    fn concatenation_and_numbers_read_as_javascript_writes_them() {
        let v = Sym::Concat(vec![s("/static/js/chunk."), Sym::Num(3.0), s(".js")]);
        assert_eq!(v.text().as_deref(), Some("/static/js/chunk.3.js"));
        assert_eq!(number_text(2.5), "2.5");
    }

    #[test]
    fn a_query_is_written_as_url_search_params_writes_it() {
        let v = Sym::Query(Box::new(Sym::Obj(vec![
            ("q".to_owned(), s("a b&c")),
            ("page".to_owned(), Sym::Num(2.0)),
        ])));
        assert_eq!(v.text().as_deref(), Some("q=a+b%26c&page=2"));
    }

    #[test]
    fn a_condition_resolves_only_when_its_test_does() {
        let v = Sym::Cond(
            Box::new(Sym::Param(1, 0)),
            Box::new(s("a")),
            Box::new(s("b")),
        );
        assert_eq!(v.text(), None);
        let w = v.subst(1, &[Sym::Null]);
        assert_eq!(w.text().as_deref(), Some("b"));
    }

    #[test]
    fn json_leaves_out_undefined_and_needs_every_value() {
        let v = Sym::Json(Box::new(Sym::Obj(vec![
            ("a".to_owned(), Sym::Num(1.0)),
            ("b".to_owned(), Sym::Undef),
        ])));
        assert_eq!(v.text().as_deref(), Some("{\"a\":1}"));
        let w = Sym::Json(Box::new(Sym::Obj(vec![("a".to_owned(), Sym::Unknown)])));
        assert_eq!(w.text(), None);
    }

    #[test]
    fn a_value_past_the_node_cap_is_not_known() {
        let big = Sym::Arr(vec![Sym::Num(1.0); MAX_NODES + 1]);
        assert_eq!(big.bounded(), Sym::Unknown);
    }
}
