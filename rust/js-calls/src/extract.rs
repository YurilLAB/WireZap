//! The Adaptive Spider's reader of scripts: the endpoints a script uses where it uses them
//! (`fetch`, `axios`, jQuery, `XMLHttpRequest.open`, `location` assignments, `window.open`), the
//! path-like string literals it holds, and its source map.
//!
//! It reads the text as the crawler holds it, in UTF-16 code units, one linear pass with a hand
//! scanner. Each literal is checked against the context that comes before it: at most
//! [`CONTEXT`] units, read backwards from the literal, so a long or hostile script costs time in
//! proportion to its length and nothing more.
//!
//! It replaces the Java class `JsExtractor`, and gives the same findings, in the same order, for
//! any text. The Java code's character classes come from the JVM that ran it (whitespace, letters,
//! identifier characters and the word characters of a regular expression's `\b`, which Java 19
//! changed): the JVM that runs the crawl sends them in [`JavaChars`], so the findings stay those
//! of that JVM.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};

/// The longest literal read, in code units. A longer one is counted, not read.
pub const MAX_LITERAL: usize = 2048;
/// How much text before a literal tells how the script uses it.
const CONTEXT: usize = 80;
/// How far an options or settings object is read for its method.
const OPTIONS_WINDOW: usize = 600;
/// The longest regular expression literal skipped; a longer run is read as before.
const MAX_REGEX: usize = 4096;
/// The method of a call that names one where the script cannot be read.
pub const UNKNOWN: &str = "UNKNOWN";

const METHODS: [&str; 7] = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

/// Words a regular expression may follow; after any other word a slash divides.
const BEFORE_REGEX: [&str; 14] = [
    "return",
    "typeof",
    "case",
    "in",
    "of",
    "delete",
    "void",
    "throw",
    "new",
    "else",
    "do",
    "instanceof",
    "yield",
    "await",
];

const fn unit(c: u8) -> u16 {
    c as u16
}

const NL: u16 = unit(b'\n');
const CR: u16 = unit(b'\r');
const SLASH: u16 = unit(b'/');
const STAR: u16 = unit(b'*');
const BACKSLASH: u16 = unit(b'\\');
const SINGLE: u16 = unit(b'\'');
const DOUBLE: u16 = unit(b'"');
const BACKTICK: u16 = unit(b'`');
const PLUS: u16 = unit(b'+');
const COMMA: u16 = unit(b',');
const COLON: u16 = unit(b':');
const EQUALS: u16 = unit(b'=');
const GREATER: u16 = unit(b'>');
const OPEN_PAREN: u16 = unit(b'(');
const CLOSE_PAREN: u16 = unit(b')');
const OPEN_BRACE: u16 = unit(b'{');
const CLOSE_BRACE: u16 = unit(b'}');
const OPEN_BRACKET: u16 = unit(b'[');
const CLOSE_BRACKET: u16 = unit(b']');
const QUESTION: u16 = unit(b'?');

/// A set of the 65,536 UTF-16 code units.
#[derive(Clone)]
pub struct UnitSet(Box<[u8; UnitSet::BYTES]>);

impl UnitSet {
    const BYTES: usize = 0x10000 / 8;

    fn empty() -> Self {
        Self(Box::new([0; Self::BYTES]))
    }

    fn with(test: impl Fn(u16) -> bool) -> Self {
        let mut set = Self::empty();
        for c in 0..=u16::MAX {
            if test(c) {
                set.insert(c);
            }
        }
        set
    }

    fn insert(&mut self, c: u16) {
        self.0[usize::from(c >> 3)] |= 1 << (c & 7);
    }

    #[inline]
    fn contains(&self, c: u16) -> bool {
        self.0[usize::from(c >> 3)] & (1 << (c & 7)) != 0
    }
}

/// The character classes of the JVM whose findings these are.
#[derive(Clone)]
pub struct JavaChars {
    /// `Character.isWhitespace(char)`.
    whitespace: UnitSet,
    /// `Character.isJavaIdentifierPart(char)`.
    identifier_part: UnitSet,
    /// `Character.isJavaIdentifierStart(char)`.
    identifier_start: UnitSet,
    /// `Character.isLetter(char)`.
    letter: UnitSet,
    /// `Character.isLetterOrDigit(char)`.
    letter_or_digit: UnitSet,
    /// `Character.getType(char) == NON_SPACING_MARK`.
    non_spacing_mark: UnitSet,
    /// `Character.isLetterOrDigit(int)` above U+FFFF, as sorted inclusive ranges.
    supplementary_letter_or_digit: Vec<(u32, u32)>,
    /// Whether `\b` counts every letter and digit as part of a word, as Java 18 and older do,
    /// rather than ASCII letters, digits and `_` alone.
    unicode_word: bool,
    /// The code points whose `toUpperCase(Locale.ROOT)` is made of the letters A to Z alone.
    upper: HashMap<u32, Box<str>>,
}

/// The tag that starts the tables and the answer to them.
pub const MAGIC: &[u8; 4] = b"WZJX";
/// The version of the protocol `wirezap-js-calls extract` speaks.
pub const VERSION: u32 = 1;

impl JavaChars {
    /// Classes that follow Java's definitions for ASCII and approximate them elsewhere, for tests
    /// and fuzzing. A crawl uses the classes its JVM sends.
    #[must_use]
    pub fn approximate() -> Self {
        let char_of = |c: u16| char::from_u32(u32::from(c));
        let letter = |c: u16| char_of(c).is_some_and(char::is_alphabetic);
        let digit = |c: u16| char_of(c).is_some_and(|ch| ch.is_ascii_digit() || ch.is_numeric());
        let mut upper = HashMap::new();
        for c in b'a'..=b'z' {
            let up: Box<str> = char::from(c.to_ascii_uppercase()).to_string().into();
            upper.insert(u32::from(c), up.clone());
            upper.insert(u32::from(c.to_ascii_uppercase()), up);
        }
        upper.insert(0x131, "I".into());
        upper.insert(0x17f, "S".into());
        Self {
            whitespace: UnitSet::with(java_whitespace),
            identifier_part: UnitSet::with(|c| {
                letter(c) || digit(c) || c == unit(b'_') || c == unit(b'$')
            }),
            identifier_start: UnitSet::with(|c| letter(c) || c == unit(b'_') || c == unit(b'$')),
            letter: UnitSet::with(letter),
            letter_or_digit: UnitSet::with(|c| letter(c) || digit(c)),
            non_spacing_mark: UnitSet::empty(),
            supplementary_letter_or_digit: Vec::new(),
            unicode_word: false,
            upper,
        }
    }

    /// Reads the tables the JVM sends: [`MAGIC`], the version, a flag byte (bit 0: Unicode word
    /// characters in `\b`), six sets of 8,192 bytes (whitespace, identifier part, identifier
    /// start, letter, letter or digit, non-spacing mark; bit `c & 7` of byte `c >> 3` holds code
    /// unit `c`), the supplementary letters and digits as a count and inclusive ranges, and the
    /// upper-case letters as a count and, for each, a code point, a length and its letters. Numbers
    /// are little-endian `u32`.
    ///
    /// # Errors
    ///
    /// When the input ends early or does not hold the tables of this version.
    pub fn read(input: &mut impl Read) -> io::Result<Self> {
        let mut magic = [0; 4];
        input.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(invalid("not the tables of a WireZap reader of scripts"));
        }
        if read_u32(input)? != VERSION {
            return Err(invalid("tables of another version"));
        }
        let mut flags = [0; 1];
        input.read_exact(&mut flags)?;
        let mut set = || -> io::Result<UnitSet> {
            let mut set = UnitSet::empty();
            input.read_exact(&mut set.0[..])?;
            Ok(set)
        };
        let whitespace = set()?;
        let identifier_part = set()?;
        let identifier_start = set()?;
        let letter = set()?;
        let letter_or_digit = set()?;
        let non_spacing_mark = set()?;
        let ranges = read_u32(input)?;
        if ranges > 0x10_0000 {
            return Err(invalid("too many ranges"));
        }
        let mut supplementary_letter_or_digit = Vec::new();
        let mut previous = 0xffff;
        for _ in 0..ranges {
            let start = read_u32(input)?;
            let end = read_u32(input)?;
            if start <= previous || end < start || end > 0x10_ffff {
                return Err(invalid("ranges out of order"));
            }
            supplementary_letter_or_digit.push((start, end));
            previous = end;
        }
        let entries = read_u32(input)?;
        if entries > 0x11_0000 {
            return Err(invalid("too many upper-case letters"));
        }
        let mut upper = HashMap::new();
        for _ in 0..entries {
            let cp = read_u32(input)?;
            let mut length = [0; 1];
            input.read_exact(&mut length)?;
            let mut letters = vec![0; usize::from(length[0])];
            input.read_exact(&mut letters)?;
            if letters.is_empty() || !letters.iter().all(u8::is_ascii_uppercase) {
                return Err(invalid("upper case beyond A to Z"));
            }
            let text =
                String::from_utf8(letters).map_err(|_| invalid("upper case beyond A to Z"))?;
            upper.insert(cp, text.into_boxed_str());
        }
        Ok(Self {
            whitespace,
            identifier_part,
            identifier_start,
            letter,
            letter_or_digit,
            non_spacing_mark,
            supplementary_letter_or_digit,
            unicode_word: flags[0] & 1 != 0,
            upper,
        })
    }

    #[inline]
    fn is_whitespace(&self, c: u16) -> bool {
        self.whitespace.contains(c)
    }

    #[inline]
    fn is_identifier_part(&self, c: u16) -> bool {
        self.identifier_part.contains(c)
    }

    fn letter_or_digit(&self, cp: u32) -> bool {
        match u16::try_from(cp) {
            Ok(c) => self.letter_or_digit.contains(c),
            Err(_) => self
                .supplementary_letter_or_digit
                .binary_search_by(|&(start, end)| {
                    if end < cp {
                        std::cmp::Ordering::Less
                    } else if start > cp {
                        std::cmp::Ordering::Greater
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .is_ok(),
        }
    }

    fn non_spacing_mark(&self, cp: u32) -> bool {
        // Above U+FFFF the mark's base is never looked for (see `bound`), so its type does not
        // change a boundary.
        u16::try_from(cp).is_ok_and(|c| self.non_spacing_mark.contains(c))
    }

    /// `Pattern.Bound.isWord` of the JVM.
    fn is_word(&self, cp: u32) -> bool {
        if self.unicode_word {
            cp == u32::from(b'_') || self.letter_or_digit(cp)
        } else {
            u8::try_from(cp).is_ok_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        }
    }
}

/// `Character.isWhitespace(char)`, for the approximate classes.
fn java_whitespace(c: u16) -> bool {
    matches!(
        c,
        0x09..=0x0d | 0x1c..=0x20 | 0x1680 | 0x2000..=0x2006 | 0x2008..=0x200a | 0x2028 | 0x2029
            | 0x205f | 0x3000
    )
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

fn read_u32(input: &mut impl Read) -> io::Result<u32> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

/// What a script led to, in the order the crawl is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// An address to request with GET, and the labels the crawl records for it.
    Link {
        reference: Vec<u16>,
        labels: &'static str,
    },
    /// An address noted and not requested, with the method it needs and why it is not requested.
    Note {
        reference: Vec<u16>,
        method: String,
        reason: String,
    },
}

/// The reading of one script.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The findings, in order.
    pub findings: Vec<Finding>,
    /// The string literals too long to read (over [`MAX_LITERAL`] code units).
    pub long_literals: u32,
}

/// Reads one script.
#[must_use]
pub fn extract(js: &[u16], chars: &JavaChars) -> Reading {
    let mut reader = Reader {
        js,
        chars,
        seen: HashSet::new(),
        reading: Reading::default(),
    };
    reader.run();
    reader.reading
}

struct Reader<'a> {
    js: &'a [u16],
    chars: &'a JavaChars,
    seen: HashSet<Vec<u16>>,
    reading: Reading,
}

impl Reader<'_> {
    fn run(&mut self) {
        let js = self.js;
        let n = js.len();
        let mut i = 0;
        // The last character that is not blank or in a comment, and the word it ends if it is
        // part of one: they tell a regular expression from a division.
        let mut last: u16 = 0;
        let mut last_at: Option<usize> = None;
        let mut word_start: Option<usize> = None;
        let mut word_end: Option<usize> = None;
        while i < n {
            let c = js[i];
            if c == SLASH && js.get(i + 1) == Some(&SLASH) {
                let end = index_of(js, NL, i).unwrap_or(n);
                if let Some(url) = source_map(&js[i..end.min(i + MAX_LITERAL)]) {
                    self.reading.findings.push(Finding::Link {
                        reference: url.to_vec(),
                        labels: "source map",
                    });
                }
                i = end;
                continue;
            }
            if c == SLASH && js.get(i + 1) == Some(&STAR) {
                i = index_of_pair(js, STAR, SLASH, i + 2).map_or(n, |end| end + 2);
                continue;
            }
            if c != SINGLE && c != DOUBLE && c != BACKTICK {
                if c == SLASH && self.regex_may_start(last, last_at, word_start, word_end) {
                    // A regular expression is skipped whole: /["'&<>]/ would open a string that
                    // never closes, and \/\// would read as a comment to the end of the line,
                    // which in a minified script is the rest of the file.
                    if let Some(end) = self.regex_end(i) {
                        i = end;
                        last = CLOSE_PAREN;
                        last_at = end.checked_sub(1);
                        continue;
                    }
                }
                if !self.chars.is_whitespace(c) {
                    if self.chars.is_identifier_part(c) {
                        if word_end.is_none_or(|e| e + 1 != i) {
                            word_start = Some(i);
                        }
                        word_end = Some(i);
                    }
                    last = c;
                    last_at = Some(i);
                }
                i += 1;
                continue;
            }
            last = c;
            last_at = Some(i);
            let start_of_content = i + 1;
            let mut j = start_of_content;
            let mut closed = false;
            while j < n {
                let d = js[j];
                if d == BACKSLASH {
                    j += 2;
                    continue;
                }
                if d == c {
                    closed = true;
                    break;
                }
                if (d == NL || d == CR) && c != BACKTICK {
                    break;
                }
                j += 1;
            }
            let end_of_content = j.min(n);
            let length = end_of_content - start_of_content;
            if closed && length > MAX_LITERAL {
                self.reading.long_literals += 1;
            }
            if closed && length <= MAX_LITERAL {
                let mut k = end_of_content + 1;
                while k < n && k - end_of_content < CONTEXT && self.chars.is_whitespace(js[k]) {
                    k += 1;
                }
                // '/api/v1/exhibits/' + id: only the start of an address the script completes.
                let prefix = k < n && js[k] == PLUS;
                self.literal(
                    &js[start_of_content..end_of_content],
                    &js[i.saturating_sub(CONTEXT)..i],
                    c == BACKTICK,
                    prefix,
                    i,
                    k,
                );
            }
            i = n.min(end_of_content + 1);
        }
    }

    /// Whether a slash here can open a regular expression: at the start, after an opening bracket,
    /// a separator, an assignment, a logical operator or an arrow, or after a keyword such as
    /// `return`. After a name, a number, a closing parenthesis, a string or an arithmetic operator
    /// it divides.
    fn regex_may_start(
        &self,
        last: u16,
        last_at: Option<usize>,
        word_start: Option<usize>,
        word_end: Option<usize>,
    ) -> bool {
        if last == 0 || b"(,=:[!&|?{};".iter().any(|&b| unit(b) == last) {
            return true;
        }
        if last == GREATER {
            return last_at
                .and_then(|at| at.checked_sub(1))
                .is_some_and(|before| self.js[before] == EQUALS);
        }
        if !self.chars.is_identifier_part(last) {
            return false;
        }
        match (word_start, word_end) {
            (Some(start), Some(end)) if end >= start => {
                let word = &self.js[start..=end];
                BEFORE_REGEX.iter().any(|w| equals(word, w))
            }
            _ => false,
        }
    }

    /// The index after the regular expression literal that opens at `start` and its flags, or
    /// `None` if none closes on the line (the slash divides after all).
    fn regex_end(&self, start: usize) -> Option<usize> {
        let js = self.js;
        let n = js.len().min(start + MAX_REGEX);
        let mut in_class = false;
        let mut j = start + 1;
        while j < n {
            let d = js[j];
            if d == BACKSLASH {
                j += 2;
                continue;
            }
            if d == NL || d == CR {
                return None;
            }
            if in_class {
                in_class = d != CLOSE_BRACKET;
            } else if d == OPEN_BRACKET {
                in_class = true;
            } else if d == SLASH {
                j += 1;
                while j < js.len() && self.chars.letter.contains(js[j]) {
                    j += 1;
                }
                return Some(j);
            }
            j += 1;
        }
        None
    }

    fn literal(
        &mut self,
        value: &[u16],
        context: &[u16],
        template: bool,
        prefix: bool,
        start: usize,
        after: usize,
    ) {
        let filled;
        let mut value = value;
        if template && has_substitution(value) {
            // An address the script completes with its own values: fetch(`/api/users/${id}`).
            // Where a call asks for it, it is read with each value filled in: the route exists
            // whatever the value, and a parameter in a path is attack surface.
            filled = match fill_template(value) {
                Some(f) => f,
                None => return,
            };
            if prefix
                || !pathlike(&filled)
                || starts_with(&filled, "//")
                || !(self.call_context(context).is_some() || xhr_context(context).is_some())
            {
                return;
            }
            value = &filled;
        }
        if prefix {
            if pathlike(value) && !starts_with(value, "//") && self.seen.insert(value.to_vec()) {
                self.reading.findings.push(Finding::Note {
                    reference: value.to_vec(),
                    method: "GET".to_owned(),
                    reason: "address completed by the script".to_owned(),
                });
            }
            return;
        }
        if let Some(group) = self.call_context(context) {
            let mut method = group.map_or_else(|| "GET".to_owned(), str::to_ascii_uppercase);
            if self.options_call(context) {
                // fetch, axios and $.ajax read unless the options after the address say otherwise.
                method = self
                    .argument_method(after, ajax_call(context))
                    .unwrap_or("GET")
                    .to_owned();
            }
            let method = if reads(&method) { "GET" } else { &method };
            self.report(value, method);
            return;
        }
        if let Some(letters) = xhr_context(context) {
            let method: String = letters
                .iter()
                .map(|&c| char::from(u8::try_from(c).unwrap_or(b'?')).to_ascii_uppercase())
                .collect();
            self.report(value, &method);
            return;
        }
        if self.assign_context(context) {
            self.report(value, "GET");
            return;
        }
        if href_context(context)
            && (pathlike(value) || relative(value))
            && !starts_with(value, "//")
        {
            // Relative values too: link.href = 'lamp-room' resolves against the page.
            self.report(value, "GET");
            return;
        }
        if pathlike(value) && !starts_with(value, "//") {
            let mut method = "GET";
            if url_key(context) {
                // $.ajax({url: '/x', type: 'POST'}), axios({url: '/x', method: 'delete'}).
                let named = match self.enclosing_brace(start.checked_sub(1)) {
                    None => Some(UNKNOWN),
                    Some(brace) => {
                        self.object_method(brace, self.js.len().min(start + OPTIONS_WINDOW), true)
                    }
                };
                method = match named {
                    Some(m) if !reads(m) => m,
                    _ => "GET",
                };
            }
            self.report(value, method);
        }
    }

    /// The method the options after a call's address name: `None` when there are none or they
    /// name no method (the call reads), [`UNKNOWN`] when they are not an object the script shows
    /// here or its method is not a literal.
    fn argument_method(&self, after: usize, ajax: bool) -> Option<&'static str> {
        let js = self.js;
        let n = js.len();
        if after >= n || js[after] != COMMA {
            return None;
        }
        let p = self.skip_blanks(after + 1, n.min(after + 1 + CONTEXT));
        if p >= n || js[p] == CLOSE_PAREN {
            return None;
        }
        if js[p] != OPEN_BRACE {
            return Some(UNKNOWN);
        }
        self.object_method(p, n.min(p + OPTIONS_WINDOW), ajax)
    }

    /// The opening brace of the object literal that holds the position, or `None`.
    fn enclosing_brace(&self, from: Option<usize>) -> Option<usize> {
        let from = from?;
        let stop = from.saturating_sub(OPTIONS_WINDOW);
        let mut depth = 0_u32;
        let mut i = from;
        loop {
            let c = self.js[i];
            if c == CLOSE_BRACE || c == CLOSE_BRACKET || c == CLOSE_PAREN {
                depth += 1;
            } else if c == OPEN_BRACE || c == OPEN_BRACKET || c == OPEN_PAREN {
                if depth == 0 {
                    return (c == OPEN_BRACE).then_some(i);
                }
                depth -= 1;
            }
            if i == stop {
                return None;
            }
            i -= 1;
        }
    }

    /// The method an object literal names in its own `method` property (or `type`, as jQuery
    /// calls it): `None` when it names none, [`UNKNOWN`] when the value is not a string literal,
    /// when the object spreads another one in and names none itself, or when it does not end
    /// before `end`. One linear pass; nested objects, calls and strings are stepped over.
    fn object_method(&self, brace: usize, end: usize, type_key: bool) -> Option<&'static str> {
        let js = self.js;
        let mut depth = 0_i64;
        let mut key = false;
        let mut spread = false;
        let mut found = None;
        let mut i = brace;
        while i < end {
            let c = js[i];
            if c == SINGLE || c == DOUBLE || c == BACKTICK {
                let Some(close) = closing(js, i, end) else {
                    return Some(UNKNOWN);
                };
                if depth == 1 && key && is_method_key(&js[i + 1..close], type_key) {
                    let colon = self.skip_blanks(close + 1, end);
                    if colon < end && js[colon] == COLON {
                        let v = self.method_value(colon + 1, end);
                        if v == Some(UNKNOWN) {
                            return Some(UNKNOWN);
                        }
                        found = v.or(found);
                    }
                }
                key = false;
                i = close + 1;
                continue;
            }
            if c == SLASH && i + 1 < end && js[i + 1] == SLASH {
                i = index_of(js, NL, i).map_or(end, |line| line + 1);
                continue;
            }
            if c == SLASH && i + 1 < end && js[i + 1] == STAR {
                i = index_of_pair(js, STAR, SLASH, i + 2).map_or(end, |close| close + 2);
                continue;
            }
            if c == OPEN_BRACE || c == OPEN_BRACKET || c == OPEN_PAREN {
                depth += 1;
                key = depth == 1;
                i += 1;
                continue;
            }
            if c == CLOSE_BRACE || c == CLOSE_BRACKET || c == CLOSE_PAREN {
                depth -= 1;
                if depth <= 0 {
                    return if spread && found.is_none() {
                        Some(UNKNOWN)
                    } else {
                        found
                    };
                }
                key = false;
                i += 1;
                continue;
            }
            if depth == 1 {
                if c == COMMA {
                    key = true;
                    i += 1;
                    continue;
                }
                if key && starts_with_at(js, i, "...") {
                    spread = true;
                    key = false;
                    i += 3;
                    continue;
                }
                if key && self.chars.identifier_start.contains(c) {
                    let mut j = i;
                    while j < end && self.chars.is_identifier_part(js[j]) {
                        j += 1;
                    }
                    if is_method_key(&js[i..j], type_key) {
                        let colon = self.skip_blanks(j, end);
                        if colon >= end || js[colon] != COLON {
                            // {method}, or method() {...}: set where this pass does not read.
                            return Some(UNKNOWN);
                        }
                        let v = self.method_value(colon + 1, end);
                        if v == Some(UNKNOWN) {
                            return Some(UNKNOWN);
                        }
                        found = v.or(found);
                    }
                    key = false;
                    // Java's identifier starts are identifier parts, so j > i.
                    i = j.max(i + 1);
                    continue;
                }
                if !self.chars.is_whitespace(c) {
                    key = false;
                }
            }
            i += 1;
        }
        Some(UNKNOWN)
    }

    /// The HTTP method a property's value names; `None` for a string that is no method (a
    /// `type: 'json'` of something else), [`UNKNOWN`] for anything but a string literal.
    fn method_value(&self, from: usize, end: usize) -> Option<&'static str> {
        let js = self.js;
        let p = self.skip_blanks(from, end);
        if p >= end {
            return Some(UNKNOWN);
        }
        let q = js[p];
        if q != SINGLE && q != DOUBLE && q != BACKTICK {
            return Some(UNKNOWN);
        }
        let Some(close) = closing(js, p, end) else {
            return Some(UNKNOWN);
        };
        let value = &js[p + 1..close];
        if q == BACKTICK && has_substitution(value) {
            return Some(UNKNOWN);
        }
        self.upper_method(trim(value))
    }

    /// `METHODS.contains(value.toUpperCase(Locale.ROOT))`, as the method that is.
    fn upper_method(&self, value: &[u16]) -> Option<&'static str> {
        let mut upper = String::new();
        let mut i = 0;
        while i < value.len() {
            let (cp, width) = code_point_at(value, i);
            upper.push_str(self.chars.upper.get(&cp)?);
            if upper.len() > 7 {
                return None;
            }
            i += width;
        }
        METHODS.iter().find(|m| **m == upper).copied()
    }

    fn skip_blanks(&self, from: usize, end: usize) -> usize {
        let mut p = from;
        while p < end && self.chars.is_whitespace(self.js[p]) {
            p += 1;
        }
        p
    }

    fn report(&mut self, url: &[u16], method: &str) {
        if url.is_empty() || has_substitution(url) || url.len() > MAX_LITERAL {
            return;
        }
        if !self.seen.insert(url.to_vec()) {
            return;
        }
        let reference = url.to_vec();
        let finding = if graphql(url) {
            Finding::Note {
                reference,
                method: "POST".to_owned(),
                reason: "graphql endpoint".to_owned(),
            }
        } else if method == "GET" {
            Finding::Link {
                reference,
                labels: "",
            }
        } else if method == UNKNOWN {
            Finding::Note {
                reference,
                method: method.to_owned(),
                reason: "api call not made (its method is set where the script was not read)"
                    .to_owned(),
            }
        } else {
            Finding::Note {
                reference,
                method: method.to_owned(),
                reason: format!("api call not made ({method})"),
            }
        };
        self.reading.findings.push(finding);
    }

    /// Whether Java's `\b` holds before the ASCII letter at `at`: a word character is always on
    /// its right, so it holds unless one is on its left. As in `Pattern.Bound.check`, a
    /// non-spacing mark counts as one when a letter or digit comes before it.
    fn bound(&self, s: &[u16], at: usize) -> bool {
        if at == 0 {
            return true;
        }
        let (cp, _) = code_point_before(s, at);
        let left = self.chars.is_word(cp)
            || (self.chars.non_spacing_mark(cp) && self.has_base_character(s, at - 1));
        !left
    }

    /// `Pattern.hasBaseCharacter`.
    fn has_base_character(&self, s: &[u16], from: usize) -> bool {
        let mut x = from;
        loop {
            let (cp, _) = code_point_at(s, x);
            if self.chars.letter_or_digit(cp) {
                return true;
            }
            if !self.chars.non_spacing_mark(cp) || x == 0 {
                return false;
            }
            x -= 1;
        }
    }

    /// The method a call names: `Some(None)` for a call that names none in its own name, and
    /// `Some(Some(name))` for one that does (`axios.post`, `$.getJSON`).
    fn call_context(&self, context: &[u16]) -> Option<Option<&'static str>> {
        const NAMES: [(&str, Option<&str>, bool); 17] = [
            ("fetch", None, true),
            ("axios", None, true),
            ("axios.get", Some("get"), true),
            ("axios.head", Some("head"), true),
            ("axios.options", Some("options"), true),
            ("axios.delete", Some("delete"), true),
            ("axios.post", Some("post"), true),
            ("axios.put", Some("put"), true),
            ("axios.patch", Some("patch"), true),
            ("axios.request", Some("request"), true),
            ("$.get", Some("get"), false),
            ("$.getJSON", Some("getJSON"), false),
            ("$.post", Some("post"), false),
            ("$.ajax", Some("ajax"), false),
            ("window.open", None, true),
            ("location.assign", None, true),
            ("location.replace", None, true),
        ];
        // No name ends another, so at most one is written before the parenthesis.
        let p = call_open(context)?;
        for (name, group, word) in NAMES {
            if let Some(start) = ends_with_at(context, p, name)
                && (!word || self.bound(context, start))
            {
                return Some(group);
            }
        }
        None
    }

    /// `fetch`, `axios`, `axios.request` or `$.ajax` called: their options may name the method.
    fn options_call(&self, context: &[u16]) -> bool {
        let Some(p) = call_open(context) else {
            return false;
        };
        ["fetch", "axios", "axios.request"].iter().any(|name| {
            ends_with_at(context, p, name).is_some_and(|start| self.bound(context, start))
        }) || ends_with_at(context, p, "$.ajax").is_some()
    }

    /// `location = ` or `location.href = `.
    fn assign_context(&self, context: &[u16]) -> bool {
        match_ends(context).any(|q| {
            let p = skip_space_back(context, q);
            if p == 0 || context[p - 1] != EQUALS {
                return false;
            }
            let p = skip_space_back(context, p - 1);
            ["location.href", "location"].iter().any(|name| {
                ends_with_at(context, p, name).is_some_and(|start| self.bound(context, start))
            })
        })
    }
}

/// The ends where a pattern that finishes with `\s*+$` can match in Java: the end of the text,
/// or just before a final line terminator that `\s` does not take (U+0085, U+2028 or U+2029).
fn match_ends(s: &[u16]) -> impl Iterator<Item = usize> + '_ {
    let n = s.len();
    [Some(n), n.checked_sub(1), n.checked_sub(2)]
        .into_iter()
        .flatten()
        .filter(move |&q| dollar(s, q) && (q == n || !is_space(s[q])))
}

/// Java's `$` without MULTILINE at `q`: the end of the text, or before a line terminator that
/// ends it.
fn dollar(s: &[u16], q: usize) -> bool {
    let n = s.len();
    if q == n {
        return true;
    }
    if q + 2 == n {
        return s[q] == CR && s[q + 1] == NL;
    }
    if q + 1 == n {
        let c = s[q];
        if c == NL {
            return !(q > 0 && s[q - 1] == CR);
        }
        return c == CR || c == 0x85 || c == 0x2028 || c == 0x2029;
    }
    false
}

/// `\s` in a Java regular expression: ASCII blanks only.
#[inline]
fn is_space(c: u16) -> bool {
    matches!(c, 0x09..=0x0d | 0x20)
}

fn skip_space_back(s: &[u16], mut p: usize) -> usize {
    while p > 0 && is_space(s[p - 1]) {
        p -= 1;
    }
    p
}

/// Where the name of a call ends: `name \s*+ ( \s*+ $`.
fn call_open(context: &[u16]) -> Option<usize> {
    match_ends(context).find_map(|q| {
        let p = skip_space_back(context, q);
        (p > 0 && context[p - 1] == OPEN_PAREN).then(|| skip_space_back(context, p - 1))
    })
}

/// `$.ajax(`.
fn ajax_call(context: &[u16]) -> bool {
    call_open(context).is_some_and(|p| ends_with_at(context, p, "$.ajax").is_some())
}

/// `.open(\s*['"](letters)['"]\s*,\s*$`: the method an `XMLHttpRequest` opens with.
fn xhr_context(context: &[u16]) -> Option<&[u16]> {
    match_ends(context).find_map(|q| {
        let p = skip_space_back(context, q);
        if p == 0 || context[p - 1] != COMMA {
            return None;
        }
        let p = skip_space_back(context, p - 1);
        if p == 0 || !is_quote(context[p - 1]) {
            return None;
        }
        let close = p - 1;
        let mut open = close;
        while open > 0 && is_ascii_letter(context[open - 1]) {
            open -= 1;
        }
        if open == close || open == 0 || !is_quote(context[open - 1]) {
            return None;
        }
        let p = skip_space_back(context, open - 1);
        if p == 0 || context[p - 1] != OPEN_PAREN {
            return None;
        }
        let p = skip_space_back(context, p - 1);
        ends_with_at(context, p, ".open").map(|_| &context[open..close])
    })
}

/// A link the script builds: `element.href = '...'` or `setAttribute('href', '...')`.
fn href_context(context: &[u16]) -> bool {
    match_ends(context).any(|q| {
        let p = skip_space_back(context, q);
        if p == 0 {
            return false;
        }
        if context[p - 1] == EQUALS {
            let p = skip_space_back(context, p - 1);
            return ends_with_at(context, p, ".href").is_some();
        }
        if context[p - 1] != COMMA {
            return false;
        }
        let p = skip_space_back(context, p - 1);
        if p == 0 || !is_quote(context[p - 1]) {
            return false;
        }
        let Some(start) = ends_with_at(context, p - 1, "href") else {
            return false;
        };
        if start == 0 || !is_quote(context[start - 1]) {
            return false;
        }
        let p = skip_space_back(context, start - 1);
        ends_with_at(context, p, ".setAttribute(").is_some()
    })
}

/// The address as a property of a settings object: `{url: '/x', type: 'POST'}`.
fn url_key(context: &[u16]) -> bool {
    match_ends(context).any(|q| {
        let p = skip_space_back(context, q);
        if p == 0 || context[p - 1] != COLON {
            return false;
        }
        let p = skip_space_back(context, p - 1);
        let mut ends = vec![p];
        if p > 0 && is_quote(context[p - 1]) {
            ends.push(p - 1);
        }
        ends.into_iter().any(|e| {
            let Some(start) = ends_with_at(context, e, "url") else {
                return false;
            };
            let mut starts = vec![start];
            if start > 0 && is_quote(context[start - 1]) {
                starts.push(start - 1);
            }
            starts.into_iter().any(|s| {
                s == 0 || {
                    let before = context[s - 1];
                    before == OPEN_BRACE || before == COMMA || is_space(before)
                }
            })
        })
    })
}

/// `^//[#@]\s*+sourceMappingURL\s*+=\s*+(\S++)`.
fn source_map(line: &[u16]) -> Option<&[u16]> {
    let n = line.len();
    let mut p = 2;
    if p >= n || (line[p] != unit(b'#') && line[p] != unit(b'@')) {
        return None;
    }
    p += 1;
    while p < n && is_space(line[p]) {
        p += 1;
    }
    if !starts_with_at(line, p, "sourceMappingURL") {
        return None;
    }
    p += "sourceMappingURL".len();
    while p < n && is_space(line[p]) {
        p += 1;
    }
    if p >= n || line[p] != EQUALS {
        return None;
    }
    p += 1;
    while p < n && is_space(line[p]) {
        p += 1;
    }
    let start = p;
    while p < n && !is_space(line[p]) {
        p += 1;
    }
    (p > start).then(|| &line[start..p])
}

/// `(?i)/(?:graphql|gql)(?:[/?]|$)`, anywhere in the address.
fn graphql(url: &[u16]) -> bool {
    (0..url.len()).any(|p| {
        url[p] == SLASH
            && ["graphql", "gql"].iter().any(|word| {
                let q = p + 1 + word.len();
                starts_with_ignoring_case(url, p + 1, word)
                    && ((q < url.len() && (url[q] == SLASH || url[q] == QUESTION))
                        || dollar(url, q))
            })
    })
}

/// A character of a path segment: `[A-Za-z0-9_\-.~%]`.
fn path_char(c: u16) -> bool {
    u8::try_from(c).is_ok_and(|b| b.is_ascii_alphanumeric() || b"_-.~%".contains(&b))
}

/// A character of a query: a path character, `=` or `&`.
fn query_char(c: u16) -> bool {
    path_char(c) || c == EQUALS || c == unit(b'&')
}

/// `[C]++(?:/[C]*+)*+(?:\?[Q]*+)?` from `i` to the end, `C` a path and `Q` a query character.
fn path_rest(v: &[u16], mut i: usize) -> bool {
    let n = v.len();
    let first = i;
    while i < n && path_char(v[i]) {
        i += 1;
    }
    if i == first {
        return false;
    }
    while i < n && v[i] == SLASH {
        i += 1;
        while i < n && path_char(v[i]) {
            i += 1;
        }
    }
    if i < n && v[i] == QUESTION {
        i += 1;
        while i < n && query_char(v[i]) {
            i += 1;
        }
    }
    i == n
}

/// A whole address: `https?://\S++`, or a path from the root with an optional query.
fn pathlike(v: &[u16]) -> bool {
    for scheme in ["http://", "https://"] {
        if starts_with(v, scheme) {
            let rest = &v[scheme.len()..];
            if !rest.is_empty() && !rest.iter().any(|&c| is_space(c)) {
                return true;
            }
        }
    }
    v.first() == Some(&SLASH) && path_rest(v, 1)
}

/// A relative path with an optional query: `lamp-room`, `exhibits/7?view=full`.
fn relative(v: &[u16]) -> bool {
    path_rest(v, 0)
}

fn reads(method: &str) -> bool {
    matches!(method, "GET" | "GETJSON" | "HEAD" | "OPTIONS")
}

fn is_method_key(name: &[u16], type_key: bool) -> bool {
    equals(name, "method") || (type_key && equals(name, "type"))
}

/// A template literal with its substitutions filled: `` `/api/users/${id}/orders` `` is
/// `/api/users/1/orders`, and `` `${API}/users` `` is `/users` (a substitution the address starts
/// with is the base the script keeps). `None` if a substitution does not close.
#[must_use]
pub fn fill_template(template: &[u16]) -> Option<Vec<u16>> {
    let n = template.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0;
    while i < n {
        if !starts_with_at(template, i, "${") {
            out.push(template[i]);
            i += 1;
            continue;
        }
        let mut depth = 0_i64;
        let mut j = i + 1;
        while j < n {
            let c = template[j];
            if c == OPEN_BRACE {
                depth += 1;
            } else if c == CLOSE_BRACE {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            j += 1;
        }
        if j >= n {
            return None;
        }
        i = j + 1;
        if out.is_empty() && i < n && template[i] == SLASH {
            continue;
        }
        out.push(unit(b'1'));
    }
    Some(out)
}

/// The index of the quote that closes the string starting at `open`, or `None`.
fn closing(js: &[u16], open: usize, end: usize) -> Option<usize> {
    let q = js[open];
    let mut j = open + 1;
    while j < end {
        let d = js[j];
        if d == BACKSLASH {
            j += 2;
            continue;
        }
        if d == q {
            return Some(j);
        }
        if (d == NL || d == CR) && q != BACKTICK {
            return None;
        }
        j += 1;
    }
    None
}

/// `String.trim()`: code units up to U+0020 at either end.
fn trim(v: &[u16]) -> &[u16] {
    let mut start = 0;
    let mut end = v.len();
    while start < end && v[start] <= 0x20 {
        start += 1;
    }
    while end > start && v[end - 1] <= 0x20 {
        end -= 1;
    }
    &v[start..end]
}

fn is_quote(c: u16) -> bool {
    c == SINGLE || c == DOUBLE
}

fn is_ascii_letter(c: u16) -> bool {
    u8::try_from(c).is_ok_and(|b| b.is_ascii_alphabetic())
}

/// `Character.codePointAt(seq, i)`.
fn code_point_at(s: &[u16], i: usize) -> (u32, usize) {
    let high = s[i];
    if (0xd800..0xdc00).contains(&high)
        && let Some(&low) = s.get(i + 1)
        && (0xdc00..0xe000).contains(&low)
    {
        return (
            0x10000 + ((u32::from(high) - 0xd800) << 10) + (u32::from(low) - 0xdc00),
            2,
        );
    }
    (u32::from(high), 1)
}

/// `Character.codePointBefore(seq, i)`.
fn code_point_before(s: &[u16], i: usize) -> (u32, usize) {
    let low = s[i - 1];
    if (0xdc00..0xe000).contains(&low) && i >= 2 {
        let high = s[i - 2];
        if (0xd800..0xdc00).contains(&high) {
            return (
                0x10000 + ((u32::from(high) - 0xd800) << 10) + (u32::from(low) - 0xdc00),
                2,
            );
        }
    }
    (u32::from(low), 1)
}

fn equals(s: &[u16], ascii: &str) -> bool {
    s.len() == ascii.len() && s.iter().zip(ascii.bytes()).all(|(&c, b)| c == unit(b))
}

fn starts_with_at(s: &[u16], at: usize, ascii: &str) -> bool {
    s.get(at..at + ascii.len())
        .is_some_and(|part| equals(part, ascii))
}

fn starts_with(s: &[u16], ascii: &str) -> bool {
    starts_with_at(s, 0, ascii)
}

fn starts_with_ignoring_case(s: &[u16], at: usize, lower: &str) -> bool {
    s.get(at..at + lower.len()).is_some_and(|part| {
        part.iter()
            .zip(lower.bytes())
            .all(|(&c, b)| u8::try_from(c).is_ok_and(|c| c.to_ascii_lowercase() == b))
    })
}

/// Where `ascii` starts if `s[..end]` ends with it.
fn ends_with_at(s: &[u16], end: usize, ascii: &str) -> Option<usize> {
    let start = end.checked_sub(ascii.len())?;
    equals(&s[start..end], ascii).then_some(start)
}

/// Whether the text holds `${`, the start of a template's substitution.
fn has_substitution(s: &[u16]) -> bool {
    s.windows(2)
        .any(|w| w[0] == unit(b'$') && w[1] == OPEN_BRACE)
}

fn index_of(s: &[u16], c: u16, from: usize) -> Option<usize> {
    s.get(from..)?
        .iter()
        .position(|&d| d == c)
        .map(|p| p + from)
}

fn index_of_pair(s: &[u16], first: u16, second: u16, from: usize) -> Option<usize> {
    let rest = s.get(from..)?;
    rest.windows(2)
        .position(|w| w[0] == first && w[1] == second)
        .map(|p| p + from)
}

/// The longest script read in one request, in code units: Java's longest string.
const MAX_SCRIPT: u32 = i32::MAX as u32;
/// The most scripts in one request.
const MAX_SCRIPTS: u32 = 1 << 24;
/// The code units of a script in each chunk but the last.
pub const CHUNK: usize = 8192;
/// A chunk of one byte per code unit, all of them up to U+00FF.
const LATIN_1: u8 = 0;
/// A chunk of UTF-16, two bytes per code unit.
const UTF_16: u8 = 1;

/// `wirezap-js-calls extract`: reads the tables, answers [`MAGIC`] and [`VERSION`], then answers
/// each request until the input ends. A request is a count of scripts and each script as its
/// length in code units and its chunks of [`CHUNK`] units (the last one shorter): a byte 0 and one
/// byte per unit when all of them are up to U+00FF, or a byte 1 and the units in UTF-16. The answer
/// gives, for each script in order, the long literals, the number of findings and each finding as
/// its kind (1 a link, 2 a note), its address, its method (empty for a link) and its labels or
/// reason, each text a length and UTF-16 code units. Numbers are little-endian `u32`. Each script
/// is read as it arrives, and the answer is written once the whole request is read, so a caller
/// that writes it all and then reads cannot block on a full pipe.
///
/// # Errors
///
/// When the input or output fails, or the input is not a request of this protocol.
pub fn serve(input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
    let chars = JavaChars::read(input)?;
    output.write_all(MAGIC)?;
    output.write_all(&VERSION.to_le_bytes())?;
    output.flush()?;
    let mut chunk = Vec::with_capacity(2 * CHUNK);
    let mut answer = Vec::new();
    loop {
        let mut count = [0; 4];
        match input.read(&mut count[..1])? {
            0 => return Ok(()),
            _ => input.read_exact(&mut count[1..])?,
        }
        let count = u32::from_le_bytes(count);
        if count > MAX_SCRIPTS {
            return Err(invalid("too many scripts in one request"));
        }
        answer.clear();
        for _ in 0..count {
            let script = read_script(input, &mut chunk)?;
            write_reading(&mut answer, &extract(&script, &chars))?;
        }
        output.write_all(&answer)?;
        output.flush()?;
    }
}

/// One script of a request: its length, then its chunks.
fn read_script(input: &mut impl Read, chunk: &mut Vec<u8>) -> io::Result<Vec<u16>> {
    let length = read_u32(input)?;
    if length > MAX_SCRIPT {
        return Err(invalid("script over the size limit"));
    }
    let length = usize::try_from(length).map_err(|_| invalid("script too long"))?;
    let mut units = Vec::with_capacity(length);
    while units.len() < length {
        let n = (length - units.len()).min(CHUNK);
        let mut kind = [0; 1];
        input.read_exact(&mut kind)?;
        match kind[0] {
            LATIN_1 => {
                chunk.resize(n, 0);
                input.read_exact(chunk)?;
                units.extend(chunk.iter().map(|&b| u16::from(b)));
            }
            UTF_16 => {
                chunk.resize(2 * n, 0);
                input.read_exact(chunk)?;
                units.extend(
                    chunk
                        .chunks_exact(2)
                        .map(|b| u16::from_le_bytes([b[0], b[1]])),
                );
            }
            _ => return Err(invalid("unknown chunk")),
        }
    }
    Ok(units)
}

fn write_reading(output: &mut impl Write, reading: &Reading) -> io::Result<()> {
    output.write_all(&reading.long_literals.to_le_bytes())?;
    write_len(output, reading.findings.len())?;
    for finding in &reading.findings {
        match finding {
            Finding::Link { reference, labels } => {
                output.write_all(&[1])?;
                write_units(output, reference)?;
                write_text(output, "")?;
                write_text(output, labels)?;
            }
            Finding::Note {
                reference,
                method,
                reason,
            } => {
                output.write_all(&[2])?;
                write_units(output, reference)?;
                write_text(output, method)?;
                write_text(output, reason)?;
            }
        }
    }
    Ok(())
}

fn write_len(output: &mut impl Write, len: usize) -> io::Result<()> {
    let len = u32::try_from(len).map_err(|_| invalid("answer too long"))?;
    output.write_all(&len.to_le_bytes())
}

fn write_units(output: &mut impl Write, units: &[u16]) -> io::Result<()> {
    write_len(output, units.len())?;
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    output.write_all(&bytes)
}

fn write_text(output: &mut impl Write, text: &str) -> io::Result<()> {
    let units: Vec<u16> = text.encode_utf16().collect();
    write_units(output, &units)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn found(js: &str) -> Vec<String> {
        extract(&units(js), &JavaChars::approximate())
            .findings
            .into_iter()
            .map(|f| match f {
                Finding::Link { reference, labels } => {
                    let r = String::from_utf16_lossy(&reference);
                    if labels.is_empty() {
                        format!("GET {r}")
                    } else {
                        format!("GET {r} ({labels})")
                    }
                }
                Finding::Note {
                    reference, method, ..
                } => format!("NOTE {method} {}", String::from_utf16_lossy(&reference)),
            })
            .collect()
    }

    fn filled(t: &str) -> Option<String> {
        fill_template(&units(t)).map(|f| String::from_utf16_lossy(&f))
    }

    #[test]
    fn calls_name_their_method_in_their_options() {
        assert_eq!(
            found("fetch('/api/a'); fetch('/api/b', {method: 'DELETE'}); fetch('/api/c', opts)"),
            ["GET /api/a", "NOTE DELETE /api/b", "NOTE UNKNOWN /api/c"]
        );
        assert_eq!(
            found("$.ajax({url: '/x', type: 'POST'}); axios({url: '/y', method: 'delete'})"),
            ["NOTE POST /x", "NOTE DELETE /y"]
        );
        assert_eq!(
            found("axios.post('/p'); $.getJSON('/j')"),
            ["NOTE POST /p", "GET /j"]
        );
    }

    #[test]
    fn xhr_location_and_links_are_read() {
        assert_eq!(found("x.open('PUT', '/u')"), ["NOTE PUT /u"]);
        assert_eq!(found("location.href = '/home'"), ["GET /home"]);
        assert_eq!(found("a.href = 'lamp-room'"), ["GET lamp-room"]);
        assert_eq!(found("a.setAttribute('href', 'x/y')"), ["GET x/y"]);
        assert_eq!(found("var p = '/plain/path?q=1'"), ["GET /plain/path?q=1"]);
        assert_eq!(found("fetch('/graphql')"), ["NOTE POST /graphql"]);
    }

    #[test]
    fn a_word_before_the_name_is_no_call() {
        assert_eq!(found("prefetch('/a')"), ["GET /a"]);
        assert_eq!(found("prefetch('/a', {method: 'POST'})"), ["GET /a"]);
        assert_eq!(found("fetch('/a', {method: 'POST'})"), ["NOTE POST /a"]);
    }

    #[test]
    fn prefixes_templates_and_source_maps() {
        assert_eq!(
            found("fetch('/api/v1/exhibits/' + id)"),
            ["NOTE GET /api/v1/exhibits/"]
        );
        assert_eq!(
            found("fetch(`/api/users/${id}/orders`)"),
            ["GET /api/users/1/orders"]
        );
        assert_eq!(found("var t = `/api/${id}`"), Vec::<String>::new());
        assert_eq!(
            found("//# sourceMappingURL=app.js.map\n"),
            ["GET app.js.map (source map)"]
        );
    }

    #[test]
    fn regular_expressions_and_comments_are_skipped() {
        assert_eq!(found("var r = /[\"'&<>]/g; fetch('/a')"), ["GET /a"]);
        assert_eq!(found("x = a / 2; y = '/b' / 3"), ["GET /b"]);
        assert_eq!(
            found("/* fetch('/no') */ // fetch('/no2')\nfetch('/yes')"),
            ["GET /yes"]
        );
        assert_eq!(found("return /\\/\\//.test(s) && fetch('/c')"), ["GET /c"]);
    }

    #[test]
    fn each_address_is_told_once_and_long_literals_are_counted() {
        assert_eq!(found("fetch('/a'); fetch('/a'); var x = '/a'"), ["GET /a"]);
        let long = format!("var x = '{}'; var y = '/b'", "a".repeat(MAX_LITERAL + 1));
        let reading = extract(&units(&long), &JavaChars::approximate());
        assert_eq!(reading.long_literals, 1);
        assert_eq!(reading.findings.len(), 1);
    }

    #[test]
    fn templates_are_filled() {
        assert_eq!(filled("/a/${b}/c").as_deref(), Some("/a/1/c"));
        assert_eq!(filled("${base}/users").as_deref(), Some("/users"));
        assert_eq!(filled("/a/${x{y}z}/b").as_deref(), Some("/a/1/b"));
        assert_eq!(filled("/plain").as_deref(), Some("/plain"));
        assert_eq!(filled("/a/${never"), None);
    }

    #[test]
    fn java_line_terminators_end_a_pattern() {
        // `$` matches before a final U+2028, which `\s` does not take.
        assert_eq!(
            found("fetch(\u{2028}'/a', {method: 'PUT'})"),
            ["NOTE PUT /a"]
        );
        assert_eq!(
            found("var u = 'https://h/graphql\u{2028}'"),
            ["NOTE POST https://h/graphql\u{2028}"]
        );
        assert_eq!(
            found("var u = 'https://h/graphql\u{2029}x'"),
            ["GET https://h/graphql\u{2029}x"]
        );
    }

    /// The character classes as JsExtractor sends them: these, with A-Z for a-z.
    fn tables(chars: &JavaChars) -> Vec<u8> {
        let mut tables = Vec::new();
        tables.extend_from_slice(MAGIC);
        tables.extend_from_slice(&VERSION.to_le_bytes());
        tables.push(0);
        for set in [
            &chars.whitespace,
            &chars.identifier_part,
            &chars.identifier_start,
            &chars.letter,
            &chars.letter_or_digit,
            &chars.non_spacing_mark,
        ] {
            tables.extend_from_slice(&set.0[..]);
        }
        tables.extend_from_slice(&0_u32.to_le_bytes());
        tables.extend_from_slice(&26_u32.to_le_bytes());
        for c in b'a'..=b'z' {
            tables.extend_from_slice(&u32::from(c).to_le_bytes());
            tables.push(1);
            tables.push(c.to_ascii_uppercase());
        }
        tables
    }

    #[test]
    fn the_protocol_answers_each_script_in_order() {
        let chars = JavaChars::approximate();
        let mut input = tables(&chars);
        input.extend_from_slice(&2_u32.to_le_bytes());
        for (script, kind) in [
            ("fetch('/a')", LATIN_1),
            ("x.open('post', '/b\u{e9}\u{2028}')", UTF_16),
        ] {
            let u = units(script);
            input.extend_from_slice(&u32::try_from(u.len()).unwrap_or(0).to_le_bytes());
            input.push(kind);
            for c in u {
                if kind == LATIN_1 {
                    input.push(u8::try_from(c).unwrap_or(b'?'));
                } else {
                    input.extend_from_slice(&c.to_le_bytes());
                }
            }
        }
        let mut output = Vec::new();
        assert!(serve(&mut input.as_slice(), &mut output).is_ok());
        assert_eq!(&output[..4], MAGIC);
        let mut answer = &output[8..];
        let mut next = || {
            let (head, rest) = answer.split_at(4);
            answer = rest;
            u32::from_le_bytes([head[0], head[1], head[2], head[3]])
        };
        assert_eq!(next(), 0, "long literals of the first script");
        assert_eq!(next(), 1, "findings of the first script");
        let reading = |js: &str| {
            let mut out = Vec::new();
            assert!(write_reading(&mut out, &extract(&units(js), &chars)).is_ok());
            out
        };
        let first = reading("fetch('/a')");
        let second = reading("x.open('post', '/b\u{e9}\u{2028}')");
        assert_eq!(&output[8..], [first, second].concat().as_slice());
    }

    /// A request as JsExtractor writes it: each chunk in Latin-1 when it can be, else UTF-16.
    fn request(scripts: &[Vec<u16>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(scripts.len()).unwrap_or(0).to_le_bytes());
        for script in scripts {
            out.extend_from_slice(&u32::try_from(script.len()).unwrap_or(0).to_le_bytes());
            for chunk in script.chunks(CHUNK) {
                if chunk.iter().all(|&u| u <= 0xff) {
                    out.push(LATIN_1);
                    out.extend(chunk.iter().map(|&u| u.to_le_bytes()[0]));
                } else {
                    out.push(UTF_16);
                    out.extend(chunk.iter().flat_map(|u| u.to_le_bytes()));
                }
            }
        }
        out
    }

    /// Pieces of scripts the reader looks for, and pieces that end or hide what it looks for.
    const PIECES: &[&str] = &[
        "fetch('/api/a')",
        "$.ajax({url: '/b', type: 'POST'})",
        "x.open('PUT', '/c')",
        "location.href = '/next'",
        "var p = '/static/app.js'",
        "window.open(`/t/${id}`)",
        "axios.get(\"https://h/v1/items?page=2\")",
        "fetch('/f', {method: 'patch'})",
        "fetch(",
        "axios.get(",
        "axios(",
        "$.ajax({url: ",
        "$.post(",
        "$.get(",
        ".open(",
        "x.open('POST', ",
        "new XMLHttpRequest()",
        "location.href = ",
        "location = ",
        "window.open(",
        "navigator.sendBeacon(",
        "{method: 'put'}",
        "{type: 'DELETE'}",
        "{ method: m }",
        ", {",
        "}",
        "url:",
        "href:",
        "'",
        "\"",
        "`",
        "${id}",
        "${",
        "\\",
        "\\'",
        "/",
        "//",
        "/*",
        "*/",
        "/[a-z]+/g",
        "\n",
        "\r",
        "\u{2028}",
        "\u{2029}",
        "\u{85}",
        " ",
        "\t",
        ";",
        ",",
        "(",
        ")",
        "=",
        "+",
        "api",
        "/api/v1/",
        "/users/",
        "?q=1",
        "#top",
        "./a",
        "../b",
        "http://h/",
        "https://h/x.js",
        "//h/",
        "graphql",
        "query { a }",
        "sourceMappingURL=",
        "//# sourceMappingURL=a.map",
        "x",
        "post",
        "\u{e9}",
        "\u{17f}",
        "\u{4e2d}",
        "\u{1f600}",
        "\u{301}",
        "if",
        "return",
        "typeof",
        "=>",
    ];

    /// One script of random pieces, with now and then a unit of any value, a lone surrogate
    /// among them, or a run long enough to make a literal too long to read.
    fn random_script(state: &mut u64) -> Vec<u16> {
        let mut next = || {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *state
        };
        let mut script = Vec::new();
        let pieces = next() % 80;
        for _ in 0..pieces {
            let roll = next();
            match roll % 50 {
                0 => script.push(u16::try_from(next() % 0x1_0000).unwrap_or(0)),
                1 => script.push(0xd800 + u16::try_from(next() % 0x800).unwrap_or(0)),
                2 => {
                    let run = usize::try_from(next() % 5000).unwrap_or(0);
                    script.extend(std::iter::repeat_n(u16::from(b'a'), run));
                }
                _ => {
                    let piece = PIECES[usize::try_from(roll % 1009).unwrap_or(0) % PIECES.len()];
                    script.extend(piece.encode_utf16());
                }
            }
        }
        script
    }

    /// What the fuzz target checks, on scripts made the same way on every run: and that each
    /// reading is the same twice, and the same through the protocol, many scripts to a request.
    #[test]
    fn random_scripts_are_read_alike_each_time_and_through_the_protocol() -> io::Result<()> {
        let mut input = tables(&JavaChars::approximate());
        // The classes the program reads from those tables, to compare like with like.
        let chars = JavaChars::read(&mut input.as_slice())?;
        let mut state = 0x5eed_2026_1222_u64;
        let mut expected = Vec::new();
        let quotes = [u16::from(b'\''), u16::from(b'"'), u16::from(b'`')];
        let mut found = 0_usize;
        for page in 0..4000 {
            let scripts: Vec<Vec<u16>> =
                (0..=page % 5).map(|_| random_script(&mut state)).collect();
            for script in &scripts {
                let reading = extract(script, &chars);
                assert_eq!(reading, extract(script, &chars));
                for finding in &reading.findings {
                    let (Finding::Link { reference, .. } | Finding::Note { reference, .. }) =
                        finding;
                    assert!(!reference.is_empty() && reference.len() <= MAX_LITERAL);
                }
                // A literal too long to read began at a quote.
                let opened = script.iter().filter(|u| quotes.contains(u)).count();
                assert!(usize::try_from(reading.long_literals).unwrap_or(usize::MAX) <= opened);
                found += reading.findings.len();
                assert!(write_reading(&mut expected, &reading).is_ok());
            }
            input.extend(request(&scripts));
        }
        // The pieces lead the reader to addresses: a test of nothing would find none.
        assert!(found > 10_000, "{found}");
        let mut output = Vec::new();
        serve(&mut input.as_slice(), &mut output)?;
        assert_eq!(&output[..4], MAGIC);
        assert_eq!(&output[8..], expected.as_slice());
        Ok(())
    }
}
