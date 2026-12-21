//! Finds the requests a web page's scripts build, without running them.
//!
//! A crawler that reads scripts as text finds the addresses written whole in them. A modern page
//! builds most of its requests: through a wrapper around `fetch` (`api.get("/users")`), from
//! pieces a minifier left (`"/api" + "/users"`), in chunks a loop loads
//! (`"/static/js/chunk." + i + ".js"`), and in a handler that reads the address from the element
//! clicked (`fetch(button.dataset.call)`). This crate parses a script and evaluates what it can of
//! those expressions: constants and the strings joined from them, the parameters of functions
//! that end in a request (their summaries, which a later script of the same site can use), loops
//! with bounds written as numbers, and the attributes a handler reads, which the crawler then
//! fills in from the page's elements.
//!
//! Nothing is run: the analysis reads the syntax tree, and what it cannot evaluate is left out.

pub mod analyze;
pub mod extract;
pub mod sym;

use serde::{Deserialize, Serialize};
pub use sym::Sym;

/// What a request does in the browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    /// A request a script sends (`fetch`, `XMLHttpRequest`, axios, jQuery, `sendBeacon`).
    Fetch,
    /// A page the script goes to (`location.assign`, `location.href = ...`, `window.open`).
    Navigate,
    /// A script the script loads (`<script src>` it makes, `import()`, a worker).
    Script,
}

/// A request the analysis built whole.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    pub kind: Kind,
    /// The method, in capitals.
    pub method: String,
    /// The address as the script writes it: absolute, or relative to the page.
    pub url: String,
    /// The body's media type, empty if the script sets none.
    pub content_type: String,
    /// The body, empty for none; `None` when the script sends one the analysis could not build.
    pub body: Option<String>,
}

/// A piece of a template: text, or the value of one of the element's attributes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Part {
    Text(String),
    Attr(String),
}

/// A request a handler builds from the attributes of the element it acts on: the crawler fills it
/// in for each element of the page that has them.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Dataset {
    pub kind: Kind,
    pub url: Vec<Part>,
    /// Empty for `GET`.
    pub method: Vec<Part>,
    pub content_type: Vec<Part>,
    pub body: Vec<Part>,
}

/// A request a function builds from its parameters, before they are known.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Template {
    pub kind: Kind,
    pub method: Sym,
    pub url: Sym,
    pub content_type: Sym,
    pub body: Sym,
}

/// What a function a script names does with its parameters: the requests it builds and the value
/// it returns. Its parameters are numbered from 0, under the function id 0.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// The name other scripts call it by: `load`, `api.get`.
    pub name: String,
    pub templates: Vec<Template>,
    pub returns: Option<Sym>,
}

/// What one script was found to build.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Analysis {
    pub requests: Vec<Request>,
    pub datasets: Vec<Dataset>,
    /// The functions the script names that build requests or addresses, for the next scripts.
    pub summaries: Vec<Summary>,
    /// Whether a limit ended the analysis before the end of the script.
    pub truncated: bool,
    /// The syntax errors the parser recovered from, or that ended the parse.
    pub parse_errors: usize,
}

/// The limits of one analysis.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The longest script read, in bytes.
    pub max_source: usize,
    /// The deepest nesting of brackets read: deeper scripts are not parsed.
    pub max_nesting: usize,
    /// The steps of evaluation, over the whole script.
    pub max_steps: u64,
    /// The iterations of one loop that are followed.
    pub max_loop: u32,
    /// The requests and templates reported, each.
    pub max_results: usize,
    /// The summaries a request may carry from earlier scripts.
    pub max_known: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_source: 8 * 1024 * 1024,
            max_nesting: 1000,
            max_steps: 4_000_000,
            max_loop: 64,
            max_results: 2000,
            max_known: 400,
        }
    }
}

/// Analyses one script, with the summaries earlier scripts of the same site gave.
pub fn analyze(source: &str, known: &[Summary], limits: &Limits) -> Analysis {
    analyze::run(source, known, limits)
}
