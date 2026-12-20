//! The analysis: a first pass records what every name is bound to, scope by scope; a second walks
//! the script and evaluates the requests it builds, following functions through their summaries.

use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpression, ArrayExpressionElement, ArrowFunctionBody, ArrowFunctionExpression,
    AssignmentExpression, AssignmentOperator, AssignmentTarget, BinaryOperator, BindingPattern,
    CallExpression, ChainElement, Class, ClassElement, Declaration, ExportDefaultDeclarationKind,
    Expression, ForStatement, ForStatementInit, ForStatementLeft, FormalParameters, Function,
    FunctionBody, LogicalOperator, MemberExpression, NewExpression, ObjectExpression,
    ObjectPropertyKind, Program, PropertyKey, SimpleAssignmentTarget, Statement, TemplateLiteral,
    UpdateOperator, VariableDeclaration,
};
use oxc_parser::{ParseOptions, Parser};
use oxc_span::SourceType;

use crate::sym::{MAX_NODES, MAX_TEXT, Sym, field, header};
use crate::{Analysis, Dataset, Kind, Limits, Part, Request, Summary, Template};

/// The first id of a function an earlier script summarised.
const IMPORTED: u32 = 1 << 30;

/// How deep one walk or evaluation goes into the tree; deeper parts are not read.
const MAX_DEPTH: usize = 400;

/// The most summaries one script gives.
const MAX_SUMMARIES: usize = 200;

/// The most templates one function's summary keeps.
const MAX_TEMPLATES: usize = 32;

/// The weight of all the values one analysis keeps at once (see `Sym::size`): what variables were
/// found to hold, the functions' summaries and the requests found. Eight times what a 2.5 MB
/// bundle keeps (redoc's keeps 118,573); past it variables are read again instead of kept, and
/// the rest ends the analysis.
const MAX_KEPT: usize = 1024 * 1024;

/// The weight of a value made or copied that costs one more step of the analysis.
const WEIGHT_PER_STEP: usize = 16;

pub(crate) fn run(source: &str, known: &[Summary], limits: &Limits) -> Analysis {
    if source.len() > limits.max_source {
        return Analysis {
            truncated: true,
            ..Analysis::default()
        };
    }
    if nesting(source) > limits.max_nesting {
        return Analysis {
            truncated: true,
            ..Analysis::default()
        };
    }
    let allocator = Allocator::default();
    let options = ParseOptions {
        allow_return_outside_function: true,
        parse_regular_expression: false,
        ..ParseOptions::default()
    };
    // Most page scripts are classic scripts; a module (import, export) parses as one.
    let mut ret = Parser::new(&allocator, source, SourceType::cjs())
        .with_options(options)
        .parse();
    if !ret.diagnostics.is_empty() {
        let module = Parser::new(&allocator, source, SourceType::mjs())
            .with_options(options)
            .parse();
        if module.diagnostics.len() < ret.diagnostics.len() {
            ret = module;
        }
    }
    let parse_errors = ret.diagnostics.len();
    let mut analysis = Analyzer::new(limits, known).program(&ret.program);
    analysis.parse_errors = parse_errors;
    analysis
}

/// The deepest nesting of brackets outside strings and comments, read without parsing.
fn nesting(source: &str) -> usize {
    let bytes = source.as_bytes();
    let (mut depth, mut deepest, mut i) = (0usize, 0usize, 0usize);
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < bytes.len() && bytes[i] != q && bytes[i] != b'\n' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    deepest
}

#[derive(Clone, Copy)]
enum Binding<'a> {
    /// Declared without a value yet: the one assignment that follows gives it.
    Declared,
    /// An expression, read in the scope it was written in.
    Value(&'a Expression<'a>, usize),
    Func(u32),
    Param(u32, u32),
    /// Assigned more than once, or changed in place: not known.
    Ambiguous,
    /// Taken out of a value by destructuring, `const {op: $} = props`: not known, and never the
    /// browser's own API of that name.
    Part,
}

struct Scope<'a> {
    parent: Option<usize>,
    vars: HashMap<&'a str, Binding<'a>>,
}

#[derive(Clone, Copy)]
enum Body<'a> {
    Block(&'a FunctionBody<'a>),
    Expr(&'a Expression<'a>),
}

struct Func<'a> {
    scope: usize,
    body: Option<Body<'a>>,
}

#[derive(Default)]
struct FuncState {
    started: bool,
    templates: Vec<Template>,
    returns: Vec<Sym>,
}

struct Analyzer<'a> {
    limits: Limits,
    scopes: Vec<Scope<'a>>,
    funcs: Vec<Func<'a>>,
    by_span: HashMap<u32, u32>,
    /// Properties assigned outside an object literal (`api.get = function ...`), by dotted name.
    props: HashMap<String, Binding<'a>>,
    imported: HashMap<String, (u32, Summary)>,
    state: Vec<FuncState>,
    found: Vec<Template>,
    /// The templates pushed, by a 128-bit digest of what they hold.
    seen: HashSet<u128>,
    loop_env: Vec<(&'a str, Sym)>,
    stack: Vec<u32>,
    evaluating: HashSet<(usize, &'a str)>,
    evaluating_props: HashSet<String>,
    /// What a variable was found to hold, with the value's weight.
    memo: HashMap<(usize, &'a str), (Sym, usize)>,
    /// The weight of the values kept: memo, summaries and requests found. At most `MAX_KEPT`.
    kept: usize,
    /// The names of the functions earlier scripts summarised, by id less `IMPORTED`.
    imported_names: Vec<String>,
    steps: u64,
    depth: usize,
    truncated: bool,
}

impl<'a> Analyzer<'a> {
    fn new(limits: &Limits, known: &[Summary]) -> Self {
        let mut imported = HashMap::new();
        let mut imported_names = Vec::new();
        for (k, s) in known.iter().take(limits.max_known).enumerate() {
            imported_names.push(s.name.clone());
            let id = IMPORTED + k as u32;
            let templates: Vec<Template> = s
                .templates
                .iter()
                .take(MAX_TEMPLATES)
                .map(|t| Template {
                    kind: t.kind,
                    method: t.method.renumber(0, id).bounded(),
                    url: t.url.renumber(0, id).bounded(),
                    content_type: t.content_type.renumber(0, id).bounded(),
                    body: t.body.renumber(0, id).bounded(),
                })
                .collect();
            let returns = s.returns.as_ref().map(|r| r.renumber(0, id).bounded());
            if s.name.len() <= 200 {
                imported.insert(
                    s.name.clone(),
                    (
                        id,
                        Summary {
                            name: s.name.clone(),
                            templates,
                            returns,
                        },
                    ),
                );
            }
        }
        Analyzer {
            limits: *limits,
            scopes: vec![Scope {
                parent: None,
                vars: HashMap::new(),
            }],
            funcs: Vec::new(),
            by_span: HashMap::new(),
            props: HashMap::new(),
            imported,
            state: Vec::new(),
            found: Vec::new(),
            seen: HashSet::new(),
            loop_env: Vec::new(),
            stack: Vec::new(),
            evaluating: HashSet::new(),
            evaluating_props: HashSet::new(),
            memo: HashMap::new(),
            kept: 0,
            imported_names,
            steps: 0,
            depth: 0,
            truncated: false,
        }
    }

    fn tick(&mut self) -> bool {
        self.charge(0)
    }

    /// One step, and one more for each `WEIGHT_PER_STEP` of a value copied: the analysis's time
    /// follows what it copies as well as what it reads.
    fn charge(&mut self, weight: usize) -> bool {
        self.steps += 1 + (weight / WEIGHT_PER_STEP) as u64;
        if self.steps > self.limits.max_steps {
            self.truncated = true;
            false
        } else {
            true
        }
    }

    /// Takes `weight` from the values the analysis may keep; `false`, and nothing taken, past it.
    fn keep(&mut self, weight: usize) -> bool {
        if self.kept + weight > MAX_KEPT {
            false
        } else {
            self.kept += weight;
            true
        }
    }

    fn program(mut self, program: &'a Program<'a>) -> Analysis {
        for s in &program.body {
            self.collect_stmt(s, 0);
        }
        for s in &program.body {
            if !self.tick() {
                break;
            }
            self.walk_stmt(s, 0);
        }
        // Functions no walk reached (a method of an object never called): read for what they
        // send with values of their own.
        for fid in 0..self.funcs.len() as u32 {
            if self.truncated {
                break;
            }
            self.summarize(fid);
        }
        let summaries = self.summaries();
        self.finish(summaries)
    }

    // ------------------------------------------------------------------ first pass: bindings

    fn new_scope(&mut self, parent: usize) -> usize {
        self.scopes.push(Scope {
            parent: Some(parent),
            vars: HashMap::new(),
        });
        self.scopes.len() - 1
    }

    fn bind(&mut self, scope: usize, name: &'a str, b: Binding<'a>) {
        let vars = &mut self.scopes[scope].vars;
        match vars.get(name) {
            None | Some(Binding::Declared) => {
                vars.insert(name, b);
            }
            Some(_) => {
                if !matches!(b, Binding::Declared) {
                    vars.insert(name, Binding::Ambiguous);
                }
            }
        }
    }

    fn owner(&self, name: &str, scope: usize) -> usize {
        let mut s = Some(scope);
        while let Some(id) = s {
            if self.scopes[id].vars.contains_key(name) {
                return id;
            }
            s = self.scopes[id].parent;
        }
        0
    }

    fn new_func(
        &mut self,
        span_start: u32,
        params: &'a FormalParameters<'a>,
        body: Option<Body<'a>>,
        parent: usize,
    ) -> u32 {
        let scope = self.new_scope(parent);
        let fid = self.funcs.len() as u32;
        self.funcs.push(Func { scope, body });
        self.state.push(FuncState::default());
        self.by_span.insert(span_start, fid);
        for (i, p) in params.items.iter().enumerate() {
            if let BindingPattern::BindingIdentifier(id) = &p.pattern {
                self.scopes[scope]
                    .vars
                    .insert(id.name.as_str(), Binding::Param(fid, i as u32));
            } else {
                // `function ({url, fetch}) {}`: unknown, though a parameter all the same.
                for id in p.pattern.get_binding_identifiers() {
                    self.scopes[scope]
                        .vars
                        .insert(id.name.as_str(), Binding::Ambiguous);
                }
            }
        }
        if self.depth < MAX_DEPTH {
            self.depth += 1;
            match body {
                Some(Body::Block(b)) => {
                    for s in &b.statements {
                        self.collect_stmt(s, scope);
                    }
                }
                Some(Body::Expr(e)) => self.collect_expr(e, scope),
                None => {}
            }
            self.depth -= 1;
        }
        fid
    }

    fn collect_function(&mut self, f: &'a Function<'a>, scope: usize) -> u32 {
        self.new_func(
            f.span.start,
            &f.params,
            f.body.as_deref().map(Body::Block),
            scope,
        )
    }

    fn collect_arrow(&mut self, f: &'a ArrowFunctionExpression<'a>, scope: usize) -> u32 {
        let body = match &f.body {
            ArrowFunctionBody::FunctionBody(b) => Body::Block(b),
            other => match other.as_expression() {
                Some(e) => Body::Expr(e),
                None => return self.new_func(f.span.start, &f.params, None, scope),
            },
        };
        self.new_func(f.span.start, &f.params, Some(body), scope)
    }

    fn collect_var(&mut self, d: &'a VariableDeclaration<'a>, scope: usize) {
        for decl in &d.declarations {
            match (&decl.id, &decl.init) {
                (BindingPattern::BindingIdentifier(id), Some(init)) => {
                    self.bind(scope, id.name.as_str(), Binding::Value(init, scope));
                    self.collect_expr(init, scope);
                }
                (BindingPattern::BindingIdentifier(id), None) => {
                    self.bind(scope, id.name.as_str(), Binding::Declared);
                }
                (pattern, init) => {
                    for id in pattern.get_binding_identifiers() {
                        self.bind(scope, id.name.as_str(), Binding::Part);
                    }
                    if let Some(init) = init {
                        self.collect_expr(init, scope);
                    }
                }
            }
        }
    }

    fn collect_class(&mut self, c: &'a Class<'a>, scope: usize) {
        if let Some(h) = &c.heritage {
            self.collect_expr(&h.expression, scope);
        }
        for el in &c.body.body {
            match el {
                ClassElement::MethodDefinition(m) => {
                    self.collect_function(&m.value, scope);
                }
                ClassElement::PropertyDefinition(p) => {
                    if let Some(v) = &p.value {
                        self.collect_expr(v, scope);
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_stmt(&mut self, s: &'a Statement<'a>, scope: usize) {
        if self.depth >= MAX_DEPTH {
            self.truncated = true;
            return;
        }
        self.depth += 1;
        match s {
            Statement::VariableDeclaration(d) => self.collect_var(d, scope),
            Statement::FunctionDeclaration(f) => {
                let fid = self.collect_function(f, scope);
                if let Some(id) = &f.id {
                    self.bind(scope, id.name.as_str(), Binding::Func(fid));
                }
            }
            Statement::ClassDeclaration(c) => self.collect_class(c, scope),
            Statement::ExpressionStatement(e) => self.collect_expr(&e.expression, scope),
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.collect_stmt(s, scope);
                }
            }
            Statement::IfStatement(i) => {
                self.collect_expr(&i.test, scope);
                self.collect_stmt(&i.consequent, scope);
                if let Some(a) = &i.alternate {
                    self.collect_stmt(a, scope);
                }
            }
            Statement::ForStatement(f) => {
                match &f.init {
                    Some(ForStatementInit::VariableDeclaration(d)) => self.collect_var(d, scope),
                    Some(init) => {
                        if let Some(e) = init.as_expression() {
                            self.collect_expr(e, scope);
                        }
                    }
                    None => {}
                }
                if let Some(t) = &f.test {
                    self.collect_expr(t, scope);
                }
                if let Some(u) = &f.update {
                    self.collect_expr(u, scope);
                }
                self.collect_stmt(&f.body, scope);
            }
            Statement::ForInStatement(f) => {
                self.collect_left(&f.left, scope);
                self.collect_expr(&f.right, scope);
                self.collect_stmt(&f.body, scope);
            }
            Statement::ForOfStatement(f) => {
                self.collect_left(&f.left, scope);
                self.collect_expr(&f.right, scope);
                self.collect_stmt(&f.body, scope);
            }
            Statement::WhileStatement(w) => {
                self.collect_expr(&w.test, scope);
                self.collect_stmt(&w.body, scope);
            }
            Statement::DoWhileStatement(w) => {
                self.collect_stmt(&w.body, scope);
                self.collect_expr(&w.test, scope);
            }
            Statement::ReturnStatement(r) => {
                if let Some(a) = &r.argument {
                    self.collect_expr(a, scope);
                }
            }
            Statement::ThrowStatement(t) => self.collect_expr(&t.argument, scope),
            Statement::TryStatement(t) => {
                for s in &t.block.body {
                    self.collect_stmt(s, scope);
                }
                if let Some(h) = &t.handler {
                    if let Some(p) = &h.param
                        && let BindingPattern::BindingIdentifier(id) = &p.pattern
                    {
                        self.bind(scope, id.name.as_str(), Binding::Ambiguous);
                    }
                    for s in &h.body.body {
                        self.collect_stmt(s, scope);
                    }
                }
                if let Some(f) = &t.finalizer {
                    for s in &f.body {
                        self.collect_stmt(s, scope);
                    }
                }
            }
            Statement::SwitchStatement(sw) => {
                self.collect_expr(&sw.discriminant, scope);
                for c in &sw.cases {
                    if let Some(t) = &c.test {
                        self.collect_expr(t, scope);
                    }
                    for s in &c.consequent {
                        self.collect_stmt(s, scope);
                    }
                }
            }
            Statement::LabeledStatement(l) => self.collect_stmt(&l.body, scope),
            Statement::WithStatement(w) => {
                self.collect_expr(&w.object, scope);
                self.collect_stmt(&w.body, scope);
            }
            Statement::ExportDeclaration(e) => self.collect_decl(&e.declaration, scope),
            Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    self.collect_function(f, scope);
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => self.collect_class(c, scope),
                other => {
                    if let Some(ex) = other.as_expression() {
                        self.collect_expr(ex, scope);
                    }
                }
            },
            _ => {}
        }
        self.depth -= 1;
    }

    fn collect_decl(&mut self, d: &'a Declaration<'a>, scope: usize) {
        match d {
            Declaration::VariableDeclaration(v) => self.collect_var(v, scope),
            Declaration::FunctionDeclaration(f) => {
                let fid = self.collect_function(f, scope);
                if let Some(id) = &f.id {
                    self.bind(scope, id.name.as_str(), Binding::Func(fid));
                }
            }
            Declaration::ClassDeclaration(c) => self.collect_class(c, scope),
            _ => {}
        }
    }

    fn collect_left(&mut self, left: &'a ForStatementLeft<'a>, scope: usize) {
        if let ForStatementLeft::VariableDeclaration(d) = left {
            for decl in &d.declarations {
                if let BindingPattern::BindingIdentifier(id) = &decl.id {
                    self.bind(scope, id.name.as_str(), Binding::Ambiguous);
                }
            }
        } else if let Some(SimpleAssignmentTarget::AssignmentTargetIdentifier(id)) =
            left.as_simple_assignment_target()
        {
            let owner = self.owner(id.name.as_str(), scope);
            self.scopes[owner]
                .vars
                .insert(id.name.as_str(), Binding::Ambiguous);
        }
    }

    fn collect_assign(&mut self, a: &'a AssignmentExpression<'a>, scope: usize) {
        match &a.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let name = id.name.as_str();
                let owner = self.owner(name, scope);
                if a.operator == AssignmentOperator::Assign {
                    self.bind(owner, name, Binding::Value(&a.right, scope));
                } else {
                    self.scopes[owner].vars.insert(name, Binding::Ambiguous);
                }
            }
            target => {
                if let Some(m) = target.as_member_expression()
                    && let Some(name) = member_name(m)
                {
                    let b = if a.operator == AssignmentOperator::Assign {
                        Binding::Value(&a.right, scope)
                    } else {
                        Binding::Ambiguous
                    };
                    match self.props.get(&name) {
                        None => {
                            self.props.insert(name, b);
                        }
                        Some(_) => {
                            self.props.insert(name, Binding::Ambiguous);
                        }
                    }
                }
            }
        }
        self.collect_expr(&a.right, scope);
    }

    fn collect_expr(&mut self, e: &'a Expression<'a>, scope: usize) {
        if self.depth >= MAX_DEPTH {
            self.truncated = true;
            return;
        }
        self.depth += 1;
        match e {
            Expression::FunctionExpression(f) => {
                self.collect_function(f, scope);
            }
            Expression::ArrowFunctionExpression(f) => {
                self.collect_arrow(f, scope);
            }
            Expression::ClassExpression(c) => self.collect_class(c, scope),
            Expression::AssignmentExpression(a) => self.collect_assign(a, scope),
            Expression::UpdateExpression(u) => {
                if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &u.argument {
                    let owner = self.owner(id.name.as_str(), scope);
                    self.scopes[owner]
                        .vars
                        .insert(id.name.as_str(), Binding::Ambiguous);
                }
            }
            _ => {
                let mut children = Vec::new();
                children_of(e, &mut children);
                for c in children {
                    self.collect_expr(c, scope);
                }
            }
        }
        self.depth -= 1;
    }

    // ------------------------------------------------------------------ second pass: requests

    fn func_of(&self, span_start: u32) -> Option<u32> {
        self.by_span.get(&span_start).copied()
    }

    fn summarize(&mut self, fid: u32) {
        let Some(st) = self.state.get_mut(fid as usize) else {
            return;
        };
        if st.started {
            return;
        }
        st.started = true;
        let (scope, body) = {
            let f = &self.funcs[fid as usize];
            (f.scope, f.body)
        };
        // A function is read once, without the loop it may sit in: its parameters stand for
        // what each call passes.
        let saved_env = std::mem::take(&mut self.loop_env);
        self.stack.push(fid);
        match body {
            Some(Body::Block(b)) => {
                for s in &b.statements {
                    if self.truncated {
                        break;
                    }
                    self.walk_stmt(s, scope);
                }
            }
            Some(Body::Expr(e)) => {
                self.walk_expr(e, scope);
                let v = self.eval(e, scope);
                self.add_return(fid, v);
            }
            None => {}
        }
        self.stack.pop();
        self.loop_env = saved_env;
    }

    fn add_return(&mut self, fid: u32, v: Sym) {
        let v = v.bounded();
        if self
            .state
            .get(fid as usize)
            .is_some_and(|st| st.returns.len() < 8)
        {
            if !self.keep(v.size()) {
                self.truncated = true;
                return;
            }
            if let Some(st) = self.state.get_mut(fid as usize) {
                st.returns.push(v);
            }
        }
    }

    /// The templates and the return value of a function, local or summarised by an earlier
    /// script, under its own id.
    fn summary(&mut self, fid: u32) -> (Vec<Template>, Option<Sym>) {
        if fid >= IMPORTED {
            let name = self.imported_names.get((fid - IMPORTED) as usize);
            return match name.and_then(|n| self.imported.get(n)) {
                Some((id, s)) if *id == fid => (s.templates.clone(), s.returns.clone()),
                _ => (Vec::new(), None),
            };
        }
        self.summarize(fid);
        match self.state.get(fid as usize) {
            Some(st) => (st.templates.clone(), single(&st.returns)),
            None => (Vec::new(), None),
        }
    }

    fn push(&mut self, t: Template) {
        let t = Template {
            kind: t.kind,
            method: t.method.simplify().bounded(),
            url: t.url.simplify().bounded(),
            content_type: t.content_type.simplify().bounded(),
            body: t.body.simplify().bounded(),
        };
        if matches!(t.url, Sym::Unknown | Sym::Undef | Sym::Null) {
            return;
        }
        let weight = template_weight(&t);
        if !self.charge(weight) || !self.seen.insert(digest(&t)) {
            return;
        }
        for &fid in self.stack.clone().iter().rev() {
            if template_has_param(&t, fid)
                && self
                    .state
                    .get(fid as usize)
                    .is_some_and(|st| st.templates.len() < MAX_TEMPLATES)
            {
                if !self.keep(weight) {
                    self.truncated = true;
                    return;
                }
                if let Some(st) = self.state.get_mut(fid as usize) {
                    st.templates.push(t.clone());
                }
            }
        }
        if self.found.len() < self.limits.max_results * 2 && self.keep(weight) {
            self.found.push(t);
        } else {
            self.truncated = true;
        }
    }

    fn walk_stmts(&mut self, stmts: &'a [Statement<'a>], scope: usize) {
        for s in stmts {
            if self.truncated {
                return;
            }
            self.walk_stmt(s, scope);
        }
    }

    fn walk_stmt(&mut self, s: &'a Statement<'a>, scope: usize) {
        if self.depth >= MAX_DEPTH || !self.tick() {
            self.truncated = true;
            return;
        }
        self.depth += 1;
        match s {
            Statement::ExpressionStatement(e) => self.walk_expr(&e.expression, scope),
            Statement::VariableDeclaration(d) => self.walk_var(d, scope),
            Statement::FunctionDeclaration(f) => {
                if let Some(fid) = self.func_of(f.span.start) {
                    self.summarize(fid);
                }
            }
            Statement::ClassDeclaration(c) => self.walk_class(c, scope),
            Statement::BlockStatement(b) => self.walk_stmts(&b.body, scope),
            Statement::IfStatement(i) => {
                self.walk_expr(&i.test, scope);
                self.walk_stmt(&i.consequent, scope);
                if let Some(a) = &i.alternate {
                    self.walk_stmt(a, scope);
                }
            }
            Statement::ForStatement(f) => self.walk_for(f, scope),
            Statement::ForInStatement(f) => {
                self.walk_expr(&f.right, scope);
                self.walk_stmt(&f.body, scope);
            }
            Statement::ForOfStatement(f) => {
                let items = match self.eval(&f.right, scope) {
                    Sym::Arr(items) if items.len() <= self.limits.max_loop as usize => Some(items),
                    _ => None,
                };
                let name = match &f.left {
                    ForStatementLeft::VariableDeclaration(d) if d.declarations.len() == 1 => {
                        match &d.declarations[0].id {
                            BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                match (items, name) {
                    (Some(items), Some(name)) => {
                        for item in items {
                            if self.truncated {
                                break;
                            }
                            self.loop_env.push((name, item));
                            self.walk_stmt(&f.body, scope);
                            self.loop_env.pop();
                        }
                    }
                    _ => {
                        self.walk_expr(&f.right, scope);
                        self.walk_stmt(&f.body, scope);
                    }
                }
            }
            Statement::WhileStatement(w) => {
                self.walk_expr(&w.test, scope);
                self.walk_stmt(&w.body, scope);
            }
            Statement::DoWhileStatement(w) => {
                self.walk_stmt(&w.body, scope);
                self.walk_expr(&w.test, scope);
            }
            Statement::ReturnStatement(r) => {
                if let Some(a) = &r.argument {
                    self.walk_expr(a, scope);
                    if let Some(&fid) = self.stack.last() {
                        let v = self.eval(a, scope);
                        self.add_return(fid, v);
                    }
                }
            }
            Statement::ThrowStatement(t) => self.walk_expr(&t.argument, scope),
            Statement::TryStatement(t) => {
                self.walk_stmts(&t.block.body, scope);
                if let Some(h) = &t.handler {
                    self.walk_stmts(&h.body.body, scope);
                }
                if let Some(f) = &t.finalizer {
                    self.walk_stmts(&f.body, scope);
                }
            }
            Statement::SwitchStatement(sw) => {
                self.walk_expr(&sw.discriminant, scope);
                for c in &sw.cases {
                    if let Some(t) = &c.test {
                        self.walk_expr(t, scope);
                    }
                    self.walk_stmts(&c.consequent, scope);
                }
            }
            Statement::LabeledStatement(l) => self.walk_stmt(&l.body, scope),
            Statement::WithStatement(w) => {
                self.walk_expr(&w.object, scope);
                self.walk_stmt(&w.body, scope);
            }
            Statement::ExportDeclaration(e) => match &e.declaration {
                Declaration::VariableDeclaration(v) => self.walk_var(v, scope),
                Declaration::FunctionDeclaration(f) => {
                    if let Some(fid) = self.func_of(f.span.start) {
                        self.summarize(fid);
                    }
                }
                Declaration::ClassDeclaration(c) => self.walk_class(c, scope),
                _ => {}
            },
            Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    if let Some(fid) = self.func_of(f.span.start) {
                        self.summarize(fid);
                    }
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => self.walk_class(c, scope),
                other => {
                    if let Some(ex) = other.as_expression() {
                        self.walk_expr(ex, scope);
                    }
                }
            },
            _ => {}
        }
        self.depth -= 1;
    }

    fn walk_var(&mut self, d: &'a VariableDeclaration<'a>, scope: usize) {
        for decl in &d.declarations {
            if let Some(init) = &decl.init {
                self.walk_expr(init, scope);
            }
        }
    }

    fn walk_class(&mut self, c: &'a Class<'a>, scope: usize) {
        for el in &c.body.body {
            match el {
                ClassElement::MethodDefinition(m) => {
                    if let Some(fid) = self.func_of(m.value.span.start) {
                        self.summarize(fid);
                    }
                }
                ClassElement::PropertyDefinition(p) => {
                    if let Some(v) = &p.value {
                        self.walk_expr(v, scope);
                    }
                }
                _ => {}
            }
        }
    }

    /// A `for` loop whose bounds are numbers is followed once per value of its variable (up to
    /// {@link Limits#max_loop}); any other is read once.
    fn walk_for(&mut self, f: &'a ForStatement<'a>, scope: usize) {
        if let Some((name, values)) = self.loop_values(f, scope) {
            for v in values {
                if self.truncated {
                    break;
                }
                self.loop_env.push((name, Sym::num(v)));
                self.walk_stmt(&f.body, scope);
                self.loop_env.pop();
            }
            return;
        }
        match &f.init {
            Some(ForStatementInit::VariableDeclaration(d)) => self.walk_var(d, scope),
            Some(init) => {
                if let Some(e) = init.as_expression() {
                    self.walk_expr(e, scope);
                }
            }
            None => {}
        }
        if let Some(t) = &f.test {
            self.walk_expr(t, scope);
        }
        self.walk_stmt(&f.body, scope);
    }

    fn loop_values(
        &mut self,
        f: &'a ForStatement<'a>,
        scope: usize,
    ) -> Option<(&'a str, Vec<f64>)> {
        let (name, start) = match f.init.as_ref()? {
            ForStatementInit::VariableDeclaration(d) if d.declarations.len() == 1 => {
                let decl = &d.declarations[0];
                let BindingPattern::BindingIdentifier(id) = &decl.id else {
                    return None;
                };
                (id.name.as_str(), self.eval(decl.init.as_ref()?, scope))
            }
            init => {
                let Expression::AssignmentExpression(a) = init.as_expression()? else {
                    return None;
                };
                let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left else {
                    return None;
                };
                (id.name.as_str(), self.eval(&a.right, scope))
            }
        };
        let Sym::Num(start) = start else {
            return None;
        };
        let Expression::BinaryExpression(test) = f.test.as_ref()? else {
            return None;
        };
        let (bound, inclusive) = match (&test.left, test.operator, &test.right) {
            (Expression::Identifier(l), BinaryOperator::LessThan, r) if l.name == name => {
                (self.eval(r, scope), false)
            }
            (Expression::Identifier(l), BinaryOperator::LessEqualThan, r) if l.name == name => {
                (self.eval(r, scope), true)
            }
            (l, BinaryOperator::GreaterThan, Expression::Identifier(r)) if r.name == name => {
                (self.eval(l, scope), false)
            }
            (l, BinaryOperator::GreaterEqualThan, Expression::Identifier(r)) if r.name == name => {
                (self.eval(l, scope), true)
            }
            _ => return None,
        };
        let Sym::Num(bound) = bound else {
            return None;
        };
        let increments = match f.update.as_ref()? {
            Expression::UpdateExpression(u) => {
                u.operator == UpdateOperator::Increment
                    && matches!(&u.argument,
                        SimpleAssignmentTarget::AssignmentTargetIdentifier(id) if id.name == name)
            }
            Expression::AssignmentExpression(a) => {
                a.operator == AssignmentOperator::Addition
                    && matches!(&a.left,
                        AssignmentTarget::AssignmentTargetIdentifier(id) if id.name == name)
                    && matches!(&a.right, Expression::NumericLiteral(n) if n.value == 1.0)
            }
            _ => false,
        };
        if !increments || start.fract() != 0.0 || start.abs() > 1e9 || bound.abs() > 1e9 {
            return None;
        }
        let end = if inclusive { bound } else { bound - 1.0 };
        if end < start || end - start + 1.0 > f64::from(self.limits.max_loop) {
            return None;
        }
        let mut values = Vec::new();
        let mut v = start;
        while v <= end {
            values.push(v);
            v += 1.0;
        }
        Some((name, values))
    }

    fn walk_expr(&mut self, e: &'a Expression<'a>, scope: usize) {
        if self.depth >= MAX_DEPTH || !self.tick() {
            self.truncated = true;
            return;
        }
        self.depth += 1;
        match e {
            Expression::FunctionExpression(f) => {
                if let Some(fid) = self.func_of(f.span.start) {
                    self.summarize(fid);
                }
            }
            Expression::ArrowFunctionExpression(f) => {
                if let Some(fid) = self.func_of(f.span.start) {
                    self.summarize(fid);
                }
            }
            Expression::ClassExpression(c) => self.walk_class(c, scope),
            Expression::CallExpression(c) => {
                self.walk_expr(&c.callee, scope);
                for a in &c.arguments {
                    if let Some(ex) = a.as_expression() {
                        self.walk_expr(ex, scope);
                    }
                }
                self.on_call(c, scope);
            }
            Expression::ChainExpression(c) => {
                if let ChainElement::CallExpression(call) = &c.expression {
                    self.walk_expr(&call.callee, scope);
                    for a in &call.arguments {
                        if let Some(ex) = a.as_expression() {
                            self.walk_expr(ex, scope);
                        }
                    }
                    self.on_call(call, scope);
                }
            }
            Expression::NewExpression(n) => {
                for a in &n.arguments {
                    if let Some(ex) = a.as_expression() {
                        self.walk_expr(ex, scope);
                    }
                }
                self.on_new(n, scope);
            }
            Expression::AssignmentExpression(a) => {
                self.walk_expr(&a.right, scope);
                self.on_assign(a, scope);
            }
            Expression::ImportExpression(i) => {
                self.walk_expr(&i.source, scope);
                let url = self.eval(&i.source, scope);
                // A bare specifier (`import("node:fs")`, `import("lodash")`) names a package for
                // a bundler or Node, not an address: `request` leaves it out, here or once a
                // wrapper's parameter is filled.
                self.push(Template {
                    method: Sym::Str(IMPORT.to_owned()),
                    ..nav(Kind::Script, url)
                });
            }
            _ => {
                let mut children = Vec::new();
                children_of(e, &mut children);
                for c in children {
                    self.walk_expr(c, scope);
                }
            }
        }
        self.depth -= 1;
    }

    fn args(&mut self, args: &'a [Argument<'a>], scope: usize) -> Vec<Sym> {
        args.iter()
            .map(|a| match a.as_expression() {
                Some(e) => self.eval(e, scope),
                None => Sym::Unknown,
            })
            .collect()
    }

    fn on_call(&mut self, c: &'a CallExpression<'a>, scope: usize) {
        let name = dotted(&c.callee);
        let n = name.as_deref().unwrap_or("");
        let last = n.rsplit('.').next().unwrap_or("");
        let root = n.split('.').next().unwrap_or("");
        // A minified `$` or a function the script calls `fetch` is not the browser's.
        let n = if self.global_api(root, scope) { n } else { "" };
        match n {
            "fetch" | "window.fetch" | "self.fetch" | "globalThis.fetch" => {
                let a = self.args(&c.arguments, scope);
                let t = fetch_template(arg(&a, 0), arg(&a, 1));
                self.push(t);
                return;
            }
            "location.assign"
            | "location.replace"
            | "window.location.assign"
            | "window.location.replace"
            | "document.location.assign"
            | "document.location.replace"
            | "window.open"
            | "top.location.assign" => {
                let a = self.args(&c.arguments, scope);
                self.push(nav(Kind::Navigate, arg(&a, 0)));
                return;
            }
            "navigator.sendBeacon" | "window.navigator.sendBeacon" => {
                let a = self.args(&c.arguments, scope);
                let body = arg(&a, 1);
                let ct = if matches!(body, Sym::Undef) {
                    Sym::Undef
                } else {
                    Sym::Str("text/plain;charset=UTF-8".to_owned())
                };
                self.push(Template {
                    kind: Kind::Fetch,
                    method: Sym::Str("POST".to_owned()),
                    url: arg(&a, 0),
                    content_type: ct,
                    body,
                });
                return;
            }
            "importScripts" | "self.importScripts" => {
                let a = self.args(&c.arguments, scope);
                for url in a {
                    self.push(nav(Kind::Script, url));
                }
                return;
            }
            "navigator.serviceWorker.register" => {
                let a = self.args(&c.arguments, scope);
                self.push(nav(Kind::Script, arg(&a, 0)));
                return;
            }
            "$.ajax" | "jQuery.ajax" => {
                let a = self.args(&c.arguments, scope);
                let (url, settings) = match arg(&a, 0) {
                    s @ (Sym::Obj(_) | Sym::Cond(..)) => (field(&s, "url"), s),
                    url => (url, arg(&a, 1)),
                };
                self.push(jquery_template(url, &settings));
                return;
            }
            "$.get" | "jQuery.get" | "$.getJSON" | "jQuery.getJSON" | "$.post" | "jQuery.post" => {
                let a = self.args(&c.arguments, scope);
                let post = last == "post";
                let data = match arg(&a, 1) {
                    Sym::Func(_) => Sym::Undef,
                    d => d,
                };
                let settings = Sym::Obj(vec![
                    (
                        "type".to_owned(),
                        Sym::Str(if post { "POST" } else { "GET" }.to_owned()),
                    ),
                    ("data".to_owned(), data),
                ]);
                self.push(jquery_template(arg(&a, 0), &settings));
                return;
            }
            _ => {}
        }
        // axios, an axios instance, or XMLHttpRequest's open.
        if let Some(m) = c.callee.as_member_expression() {
            let object = member_object(m);
            let prop = member_prop(m);
            let target = if root == "axios" && self.global_api(root, scope) {
                Some(Sym::Axios(Box::new(Sym::Str(String::new()))))
            } else {
                match self.eval(object, scope) {
                    ax @ Sym::Axios(_) => Some(ax),
                    _ => None,
                }
            };
            if let (Some(Sym::Axios(base)), Some(prop)) = (target, prop.as_deref()) {
                let a = self.args(&c.arguments, scope);
                if let Some(t) = axios_template(&base, prop, &a) {
                    self.push(t);
                }
                return;
            }
            if prop.as_deref() == Some("open") && c.arguments.len() >= 2 {
                let object_name = dotted(object).unwrap_or_default();
                if object_name != "window" && object_name != "document" {
                    let a = self.args(&c.arguments, scope);
                    let method = arg(&a, 0);
                    let is_method = match method.text() {
                        Some(m) => is_http_method(&m),
                        None => matches!(method, Sym::Param(..) | Sym::Attr(_)),
                    };
                    if is_method {
                        self.push(Template {
                            kind: Kind::Fetch,
                            method,
                            url: arg(&a, 1),
                            content_type: Sym::Undef,
                            body: Sym::Unknown,
                        });
                    }
                    return;
                }
            }
            // A function given every element of an array: [1, 2, 3].forEach(load).
            if matches!(prop.as_deref(), Some("forEach" | "map" | "flatMap"))
                && let Sym::Arr(items) = self.eval(object, scope)
                && items.len() <= self.limits.max_loop as usize
                && let Some(f) = c.arguments.first().and_then(|a| a.as_expression())
                && let Sym::Func(fid) = self.eval(f, scope)
            {
                let (templates, _) = self.summary(fid);
                for (i, item) in items.into_iter().enumerate() {
                    let args = [item, Sym::num(i as f64)];
                    for t in &templates {
                        self.push(subst_template(t, fid, &args));
                    }
                }
                return;
            }
            // f.call(thisArg, ...)
            if prop.as_deref() == Some("call")
                && let Sym::Func(fid) = self.eval(object, scope)
            {
                let a = self.args(&c.arguments, scope);
                let rest: Vec<Sym> = a.into_iter().skip(1).collect();
                self.instantiate(fid, &rest);
                return;
            }
        }
        // A function of this script, or one an earlier script summarised.
        let callee = self.eval(&c.callee, scope);
        let fid = match callee {
            Sym::Func(fid) => Some(fid),
            _ => name.as_deref().and_then(|n| self.imported_fid(n)),
        };
        if let Some(fid) = fid {
            let a = self.args(&c.arguments, scope);
            self.instantiate(fid, &a);
        }
    }

    /// Whether a name the analysis knows as a browser or library API (`fetch`, `$`, `jQuery`,
    /// `axios`) means that API here: it does unless the script declares the name itself, as a
    /// function or as a variable that holds something else. A parameter is taken to be the API, as
    /// in `(function ($) { ... })(jQuery)`; so is a variable the script cannot tell.
    fn global_api(&self, root: &str, scope: usize) -> bool {
        if !matches!(root, "fetch" | "$" | "jQuery" | "axios") {
            return true;
        }
        if self.loop_env.iter().any(|(n, _)| *n == root) {
            return false;
        }
        let mut s = Some(scope);
        while let Some(id) = s {
            if let Some(b) = self.scopes[id].vars.get(root) {
                return match b {
                    Binding::Func(_) | Binding::Part => false,
                    Binding::Value(e, _) => names_api(e),
                    Binding::Param(..) | Binding::Declared | Binding::Ambiguous => true,
                };
            }
            s = self.scopes[id].parent;
        }
        true
    }

    fn imported_fid(&self, name: &str) -> Option<u32> {
        let bare = name
            .strip_prefix("window.")
            .or_else(|| name.strip_prefix("self."))
            .or_else(|| name.strip_prefix("globalThis."))
            .unwrap_or(name);
        self.imported
            .get(name)
            .or_else(|| self.imported.get(bare))
            .map(|(id, _)| *id)
    }

    fn instantiate(&mut self, fid: u32, args: &[Sym]) {
        let (templates, _) = self.summary(fid);
        for t in &templates {
            let weight = template_weight(t) + args.iter().map(Sym::size).sum::<usize>();
            if !self.charge(weight) {
                return;
            }
            self.push(subst_template(t, fid, args));
        }
    }

    fn on_new(&mut self, n: &'a NewExpression<'a>, scope: usize) {
        let name = dotted(&n.callee).unwrap_or_default();
        match name.as_str() {
            "Worker" | "SharedWorker" | "window.Worker" => {
                let a = self.args(&n.arguments, scope);
                self.push(nav(Kind::Script, arg(&a, 0)));
            }
            "EventSource" | "window.EventSource" => {
                let a = self.args(&n.arguments, scope);
                self.push(nav(Kind::Fetch, arg(&a, 0)));
            }
            _ => {}
        }
    }

    fn on_assign(&mut self, a: &'a AssignmentExpression<'a>, scope: usize) {
        if a.operator != AssignmentOperator::Assign {
            return;
        }
        match &a.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) if id.name == "location" => {
                let url = self.eval(&a.right, scope);
                self.push(nav(Kind::Navigate, url));
            }
            target => {
                let Some(m) = target.as_member_expression() else {
                    return;
                };
                let name = member_name(m).unwrap_or_default();
                let prop = member_prop(m).unwrap_or_default();
                let is_location = name == "window.location"
                    || name == "document.location"
                    || name == "top.location"
                    || name == "self.location"
                    || name == "parent.location"
                    || (prop == "href" && name.ends_with("location.href"));
                if is_location {
                    let url = self.eval(&a.right, scope);
                    self.push(nav(Kind::Navigate, url));
                } else if prop == "src" {
                    let element = self.eval(member_object(m), scope);
                    let url = self.eval(&a.right, scope);
                    let kind = match &element {
                        Sym::Element(tag) if tag == "script" => Some(Kind::Script),
                        Sym::Element(tag) if tag == "iframe" => Some(Kind::Navigate),
                        Sym::Element(_) => None,
                        _ if url.text().is_some_and(|u| is_script_path(&u)) => Some(Kind::Script),
                        _ => None,
                    };
                    if let Some(kind) = kind {
                        self.push(nav(kind, url));
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ evaluation

    fn eval(&mut self, e: &'a Expression<'a>, scope: usize) -> Sym {
        if self.depth >= MAX_DEPTH || !self.tick() {
            return Sym::Unknown;
        }
        self.depth += 1;
        let v = self.eval_inner(e, scope);
        self.depth -= 1;
        // A value costs steps by its weight, so the step budget bounds time when the values are
        // large as well as when they are many.
        let weight = v.size();
        if weight > MAX_NODES {
            return Sym::Unknown;
        }
        if self.charge(weight) { v } else { Sym::Unknown }
    }

    // The arms of `eval_inner` that build composite values, apart so that its frame stays small:
    // the evaluation recurses up to `MAX_DEPTH` deep on the caller's stack.

    #[inline(never)]
    fn eval_template(&mut self, t: &'a TemplateLiteral<'a>, scope: usize) -> Sym {
        let mut parts = Vec::new();
        let mut weight = 0;
        for (i, q) in t.quasis.iter().enumerate() {
            match q.value.cooked.and_then(|c| c.as_str()) {
                Some(text) if text.len() <= MAX_TEXT => {
                    parts.push(Sym::Str(text.to_owned()));
                }
                _ => return Sym::Unknown,
            }
            if let Some(ex) = t.expressions.get(i) {
                let v = self.eval(ex, scope);
                weight += v.size();
                if weight > MAX_NODES {
                    return Sym::Unknown;
                }
                parts.push(v);
            }
        }
        concat(parts)
    }

    /// An object literal, built only while it stays within `MAX_NODES`: a bigger one is not known,
    /// and the rest of it is not read.
    #[inline(never)]
    fn eval_object(&mut self, o: &'a ObjectExpression<'a>, scope: usize) -> Sym {
        let mut entries = Vec::new();
        let mut weight = 1;
        for p in &o.properties {
            if let ObjectPropertyKind::ObjectProperty(p) = p
                && let Some(k) = key_name(&p.key, p.computed)
            {
                let v = self.eval(&p.value, scope);
                weight += v.size() + k.len() / crate::sym::TEXT_PER_NODE;
                if weight > MAX_NODES {
                    return Sym::Unknown;
                }
                entries.push((k, v));
            }
        }
        Sym::Obj(entries)
    }

    #[inline(never)]
    fn eval_array(&mut self, a: &'a ArrayExpression<'a>, scope: usize) -> Sym {
        let mut items = Vec::new();
        let mut weight = 1;
        for el in &a.elements {
            let v = match el {
                ArrayExpressionElement::SpreadElement(_) => return Sym::Unknown,
                ArrayExpressionElement::Elision(_) => Sym::Undef,
                other => match other.as_expression() {
                    Some(ex) => self.eval(ex, scope),
                    None => Sym::Unknown,
                },
            };
            weight += v.size();
            if weight > MAX_NODES {
                return Sym::Unknown;
            }
            items.push(v);
        }
        Sym::Arr(items)
    }

    fn eval_inner(&mut self, e: &'a Expression<'a>, scope: usize) -> Sym {
        match e {
            Expression::StringLiteral(s) => match s.value.as_str() {
                Some(v) if v.len() <= MAX_TEXT => Sym::Str(v.to_owned()),
                _ => Sym::Unknown,
            },
            Expression::NumericLiteral(n) => Sym::num(n.value),
            Expression::BooleanLiteral(b) => Sym::Bool(b.value),
            Expression::NullLiteral(_) => Sym::Null,
            Expression::TemplateLiteral(t) => self.eval_template(t, scope),
            Expression::Identifier(id) => self.lookup(id.name.as_str(), scope),
            Expression::ParenthesizedExpression(p) => self.eval(&p.expression, scope),
            Expression::SequenceExpression(s) => match s.expressions.last() {
                Some(last) => self.eval(last, scope),
                None => Sym::Undef,
            },
            Expression::AwaitExpression(a) => self.eval(&a.argument, scope),
            Expression::BinaryExpression(b) => {
                let (l, r) = (self.eval(&b.left, scope), self.eval(&b.right, scope));
                match b.operator {
                    BinaryOperator::Addition => match (&l, &r) {
                        (Sym::Num(x), Sym::Num(y)) => Sym::num(x + y),
                        _ => concat(vec![l, r]),
                    },
                    BinaryOperator::StrictEquality | BinaryOperator::Equality => {
                        Sym::Eq(Box::new(l), Box::new(r), true)
                    }
                    BinaryOperator::StrictInequality | BinaryOperator::Inequality => {
                        Sym::Eq(Box::new(l), Box::new(r), false)
                    }
                    _ => Sym::Unknown,
                }
            }
            Expression::LogicalExpression(l) => {
                let (a, b) = (self.eval(&l.left, scope), self.eval(&l.right, scope));
                match l.operator {
                    LogicalOperator::Or | LogicalOperator::Coalesce => {
                        Sym::Cond(Box::new(a.clone()), Box::new(a), Box::new(b))
                    }
                    LogicalOperator::And => {
                        Sym::Cond(Box::new(a.clone()), Box::new(b), Box::new(a))
                    }
                }
            }
            Expression::ConditionalExpression(c) => {
                let t = self.eval(&c.test, scope);
                let a = self.eval(&c.consequent, scope);
                let b = self.eval(&c.alternate, scope);
                match t.truthy() {
                    Some(true) => a,
                    Some(false) => b,
                    None => Sym::Cond(Box::new(t), Box::new(a), Box::new(b)),
                }
            }
            Expression::ObjectExpression(o) => self.eval_object(o, scope),
            Expression::ArrayExpression(a) => self.eval_array(a, scope),
            Expression::FunctionExpression(f) => {
                self.func_of(f.span.start).map_or(Sym::Unknown, Sym::Func)
            }
            Expression::ArrowFunctionExpression(f) => {
                self.func_of(f.span.start).map_or(Sym::Unknown, Sym::Func)
            }
            Expression::StaticMemberExpression(m) => {
                self.member(&m.object, m.property.name.as_str(), e, scope)
            }
            Expression::ComputedMemberExpression(m) => match self.eval(&m.expression, scope) {
                Sym::Str(k) => self.member(&m.object, &k, e, scope),
                key => {
                    let object = self.eval(&m.object, scope);
                    crate::sym::index(object, key)
                }
            },
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::CallExpression(call) => self.eval_call(call, scope),
                ChainElement::StaticMemberExpression(m) => {
                    self.member(&m.object, m.property.name.as_str(), e, scope)
                }
                _ => Sym::Unknown,
            },
            Expression::CallExpression(c) => self.eval_call(c, scope),
            Expression::NewExpression(n) => {
                let name = dotted(&n.callee).unwrap_or_default();
                match name.as_str() {
                    "URLSearchParams" => {
                        let a = self.args(&n.arguments, scope);
                        Sym::Query(Box::new(arg(&a, 0)))
                    }
                    "Headers" => {
                        let a = self.args(&n.arguments, scope);
                        arg(&a, 0)
                    }
                    "URL" => {
                        let a = self.args(&n.arguments, scope);
                        match arg(&a, 0) {
                            u if u
                                .text()
                                .is_some_and(|t| t.starts_with('/') || t.starts_with("http")) =>
                            {
                                u
                            }
                            _ => Sym::Unknown,
                        }
                    }
                    _ => Sym::Unknown,
                }
            }
            _ => Sym::Unknown,
        }
    }

    fn lookup(&mut self, name: &'a str, scope: usize) -> Sym {
        for (n, v) in self.loop_env.iter().rev() {
            if *n == name {
                return v.clone();
            }
        }
        let mut s = Some(scope);
        while let Some(id) = s {
            if let Some(b) = self.scopes[id].vars.get(name).copied() {
                return match b {
                    Binding::Value(e, at) => {
                        let memoize = self.loop_env.is_empty();
                        if memoize && let Some((v, _)) = self.memo.get(&(id, name)) {
                            // `eval` charges for the copy.
                            return v.clone();
                        }
                        if !self.evaluating.insert((id, name)) {
                            return Sym::Unknown;
                        }
                        let v = self.eval(e, at);
                        self.evaluating.remove(&(id, name));
                        let weight = v.size();
                        // Past the budget a variable is read again each time it is used: the
                        // steps bound that, as they bound any reading.
                        if memoize && !self.truncated && self.keep(weight) {
                            self.memo.insert((id, name), (v.clone(), weight));
                        }
                        v
                    }
                    Binding::Func(f) => Sym::Func(f),
                    Binding::Param(f, i) => Sym::Param(f, i),
                    Binding::Declared | Binding::Ambiguous | Binding::Part => Sym::Unknown,
                };
            }
            s = self.scopes[id].parent;
        }
        if name == "undefined" {
            return Sym::Undef;
        }
        self.prop(name)
    }

    /// A property assigned outside an object literal, by its dotted name.
    fn prop(&mut self, name: &str) -> Sym {
        match self.props.get(name).copied() {
            Some(Binding::Value(e, at)) => {
                if !self.evaluating_props.insert(name.to_owned()) {
                    return Sym::Unknown;
                }
                let v = self.eval(e, at);
                self.evaluating_props.remove(name);
                v
            }
            _ => Sym::Unknown,
        }
    }

    fn member(
        &mut self,
        object: &'a Expression<'a>,
        prop: &str,
        whole: &'a Expression<'a>,
        scope: usize,
    ) -> Sym {
        // el.dataset.callUrl reads the attribute data-call-url.
        if let Expression::StaticMemberExpression(inner) = object
            && inner.property.name == "dataset"
        {
            return Sym::Attr(format!("data-{}", kebab(prop)));
        }
        let object_name = dotted(object).unwrap_or_default();
        if prop == "origin"
            && matches!(
                object_name.as_str(),
                "location" | "window.location" | "document.location" | "self.location"
            )
        {
            // The page's own origin: what follows it is an address on the same site.
            return Sym::Str(String::new());
        }
        match self.eval(object, scope) {
            Sym::Obj(entries) => {
                if let Some((_, v)) = entries.iter().rev().find(|(k, _)| k == prop) {
                    return v.clone();
                }
            }
            p @ (Sym::Param(..) | Sym::Field(..)) => {
                return Sym::Field(Box::new(p), prop.to_owned());
            }
            Sym::Str(s) if prop == "length" => return Sym::num(s.chars().count() as f64),
            Sym::Arr(items) if prop == "length" => return Sym::num(items.len() as f64),
            _ => {}
        }
        match dotted(whole) {
            Some(name) => self.prop(&name),
            None => Sym::Unknown,
        }
    }

    fn eval_call(&mut self, c: &'a CallExpression<'a>, scope: usize) -> Sym {
        let name = dotted(&c.callee).unwrap_or_default();
        let root = name.split('.').next().unwrap_or("");
        let api = if self.global_api(root, scope) {
            name.as_str()
        } else {
            ""
        };
        match api {
            "JSON.stringify" => {
                let a = self.args(&c.arguments, scope);
                return Sym::Json(Box::new(arg(&a, 0)));
            }
            "JSON.parse" => {
                let a = self.args(&c.arguments, scope);
                return Sym::Parsed(Box::new(arg(&a, 0)));
            }
            "encodeURIComponent" | "encodeURI" | "escape" => {
                let a = self.args(&c.arguments, scope);
                return Sym::Encode(Box::new(arg(&a, 0)));
            }
            "String" => {
                let a = self.args(&c.arguments, scope);
                return concat(vec![arg(&a, 0)]);
            }
            "document.createElement" => {
                let a = self.args(&c.arguments, scope);
                return match arg(&a, 0).text() {
                    Some(tag) => Sym::Element(tag.to_ascii_lowercase()),
                    None => Sym::Unknown,
                };
            }
            "$.param" | "jQuery.param" => {
                let a = self.args(&c.arguments, scope);
                return Sym::Query(Box::new(arg(&a, 0)));
            }
            "axios.create" => {
                let a = self.args(&c.arguments, scope);
                let base = match field(&arg(&a, 0), "baseURL") {
                    Sym::Undef => Sym::Str(String::new()),
                    b => b,
                };
                return Sym::Axios(Box::new(base));
            }
            _ => {}
        }
        if let Some(m) = c.callee.as_member_expression()
            && let Some(prop) = member_prop(m)
        {
            let object = member_object(m);
            match prop.as_str() {
                "getAttribute" => {
                    let a = self.args(&c.arguments, scope);
                    return match arg(&a, 0).text() {
                        Some(attr) if attr.len() <= 100 => Sym::Attr(attr.to_ascii_lowercase()),
                        _ => Sym::Unknown,
                    };
                }
                "toString" | "trim" | "valueOf" if c.arguments.is_empty() => {
                    return self.eval(object, scope);
                }
                "concat" => {
                    let base = self.eval(object, scope);
                    if let Sym::Arr(_) = base {
                        return Sym::Unknown;
                    }
                    let mut parts = vec![base];
                    parts.extend(self.args(&c.arguments, scope));
                    return concat(parts);
                }
                "join" => {
                    let base = self.eval(object, scope);
                    let a = self.args(&c.arguments, scope);
                    let sep = match arg(&a, 0) {
                        Sym::Undef => Sym::Str(",".to_owned()),
                        s => s,
                    };
                    if let Sym::Arr(items) = base {
                        let mut parts = Vec::new();
                        for (i, item) in items.into_iter().enumerate() {
                            if i > 0 {
                                parts.push(sep.clone());
                            }
                            parts.push(item);
                        }
                        return concat(parts);
                    }
                    return Sym::Unknown;
                }
                "toLowerCase" | "toUpperCase" => {
                    let base = self.eval(object, scope);
                    return match base.text() {
                        Some(t) if prop == "toLowerCase" => Sym::Str(t.to_lowercase()),
                        Some(t) => Sym::Str(t.to_uppercase()),
                        None => Sym::Unknown,
                    };
                }
                _ => {}
            }
        }
        // A function's return value: function url(p) { return BASE + p; }
        let callee = self.eval(&c.callee, scope);
        let fid = match callee {
            Sym::Func(fid) => Some(fid),
            _ => self.imported_fid(&name),
        };
        if let Some(fid) = fid {
            let (_, returns) = self.summary(fid);
            if let Some(r) = returns {
                let a = self.args(&c.arguments, scope);
                return r.subst(fid, &a);
            }
        }
        Sym::Unknown
    }

    // ------------------------------------------------------------------ results

    /// The summaries of the functions the script names, for the scripts that follow it.
    fn summaries(&mut self) -> Vec<Summary> {
        let mut names: Vec<(String, u32)> = Vec::new();
        let program_vars: Vec<(&'a str, Binding<'a>)> =
            self.scopes[0].vars.iter().map(|(k, v)| (*k, *v)).collect();
        for (name, b) in program_vars {
            match b {
                Binding::Func(fid) => names.push((name.to_owned(), fid)),
                Binding::Value(e, _) => self.named_functions(name, e, &mut names, 0),
                _ => {}
            }
        }
        let props: Vec<(String, Binding<'a>)> =
            self.props.iter().map(|(k, v)| (k.clone(), *v)).collect();
        for (name, b) in props {
            if let Binding::Value(e, _) = b {
                let bare = name
                    .strip_prefix("window.")
                    .or_else(|| name.strip_prefix("self."))
                    .map(str::to_owned);
                self.named_functions(&name, e, &mut names, 0);
                if let Some(bare) = bare {
                    self.named_functions(&bare, e, &mut names, 0);
                }
            }
        }
        names.sort();
        names.dedup();
        let mut out = Vec::new();
        for (name, fid) in names {
            if out.len() >= MAX_SUMMARIES {
                self.truncated = true;
                break;
            }
            let (templates, returns) = self.summary(fid);
            let templates: Vec<Template> = templates
                .iter()
                .map(|t| Template {
                    kind: t.kind,
                    method: t.method.renumber(fid, 0),
                    url: t.url.renumber(fid, 0),
                    content_type: t.content_type.renumber(fid, 0),
                    body: t.body.renumber(fid, 0),
                })
                .filter(|t| !template_has_foreign_param(t))
                .collect();
            // A return value is worth keeping when it is an address built from the parameters.
            let returns = returns
                .filter(|r| r.has_param(fid) && r.size() <= 256)
                .map(|r| r.renumber(fid, 0))
                .filter(|r| !foreign_param(r));
            if !templates.is_empty() || returns.is_some() {
                out.push(Summary {
                    name,
                    templates,
                    returns,
                });
            }
        }
        out
    }

    fn named_functions(
        &self,
        name: &str,
        e: &'a Expression<'a>,
        names: &mut Vec<(String, u32)>,
        depth: usize,
    ) {
        match e {
            Expression::FunctionExpression(f) => {
                if let Some(fid) = self.func_of(f.span.start) {
                    names.push((name.to_owned(), fid));
                }
            }
            Expression::ArrowFunctionExpression(f) => {
                if let Some(fid) = self.func_of(f.span.start) {
                    names.push((name.to_owned(), fid));
                }
            }
            Expression::ObjectExpression(o) if depth < 2 => {
                for p in &o.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = p
                        && let Some(k) = key_name(&p.key, p.computed)
                    {
                        self.named_functions(&format!("{name}.{k}"), &p.value, names, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }

    fn finish(self, summaries: Vec<Summary>) -> Analysis {
        let mut requests = BTreeSet::new();
        let mut datasets = BTreeSet::new();
        for t in &self.found {
            if template_has_any_param(t) {
                continue;
            }
            let attrs = t.url.has_attr()
                || t.method.has_attr()
                || t.content_type.has_attr()
                || t.body.has_attr();
            if attrs {
                if let Some(d) = dataset(t)
                    && datasets.len() < self.limits.max_results
                {
                    datasets.insert(d);
                }
            } else if let Some(r) = request(t)
                && requests.len() < self.limits.max_results
            {
                requests.insert(r);
            }
        }
        Analysis {
            requests: requests.into_iter().collect(),
            datasets: datasets.into_iter().collect(),
            summaries,
            truncated: self.truncated,
            parse_errors: 0,
        }
    }
}

// ---------------------------------------------------------------------- helpers

/// The single value a function returns: the one value all its returns give.
fn single(returns: &[Sym]) -> Option<Sym> {
    let first = returns.first()?;
    if returns.iter().all(|r| r == first) && !matches!(first, Sym::Unknown) {
        Some(first.clone())
    } else {
        None
    }
}

fn arg(args: &[Sym], i: usize) -> Sym {
    args.get(i).cloned().unwrap_or(Sym::Undef)
}

/// Strings joined, with the pieces that are known joined into one.
fn concat(parts: Vec<Sym>) -> Sym {
    let mut out: Vec<Sym> = Vec::new();
    for p in parts {
        let items = match p {
            Sym::Concat(items) => items,
            other => vec![other],
        };
        for item in items {
            let text = match &item {
                Sym::Str(_) | Sym::Num(_) | Sym::Bool(_) | Sym::Null | Sym::Undef => item.text(),
                _ => None,
            };
            match (text, out.last_mut()) {
                (Some(t), Some(Sym::Str(prev))) => prev.push_str(&t),
                (Some(t), _) => out.push(Sym::Str(t)),
                (None, _) => out.push(item),
            }
        }
    }
    // Text longer than any address or body read is not known: `text` would give it up anyway.
    if out
        .iter()
        .any(|p| matches!(p, Sym::Str(t) if t.len() > MAX_TEXT))
    {
        return Sym::Unknown;
    }
    if out.len() == 1
        && let Some(Sym::Str(_)) = out.first()
    {
        return out.remove(0);
    }
    if out.is_empty() {
        return Sym::Str(String::new());
    }
    Sym::Concat(out)
}

/// The weight of a template's values, as `Sym::size` counts it.
fn template_weight(t: &Template) -> usize {
    t.method.size() + t.url.size() + t.content_type.size() + t.body.size()
}

/// A 128-bit digest of a template, to tell templates apart without keeping their text.
fn digest(t: &Template) -> u128 {
    use std::fmt::Write as _;
    use std::hash::{DefaultHasher, Hasher};

    struct Feed(DefaultHasher, DefaultHasher);
    impl std::fmt::Write for Feed {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0.write(s.as_bytes());
            self.1.write(s.as_bytes());
            Ok(())
        }
    }
    let mut second = DefaultHasher::new();
    second.write_u64(0x9e37_79b9_7f4a_7c15);
    let mut feed = Feed(DefaultHasher::new(), second);
    // Writing to a hasher cannot fail.
    let _ = write!(feed, "{t:?}");
    (u128::from(feed.0.finish()) << 64) | u128::from(feed.1.finish())
}

/// The method of a module `import()` loads, which `request` reports as GET.
const IMPORT: &str = "import";

fn nav(kind: Kind, url: Sym) -> Template {
    Template {
        kind,
        method: Sym::Str("GET".to_owned()),
        url,
        content_type: Sym::Undef,
        body: Sym::Undef,
    }
}

/// `m || "GET"`: the method a request without one is sent with.
fn or_get(m: Sym) -> Sym {
    match m {
        Sym::Undef | Sym::Null => Sym::Str("GET".to_owned()),
        Sym::Str(_) => m,
        other => Sym::Cond(
            Box::new(other.clone()),
            Box::new(other),
            Box::new(Sym::Str("GET".to_owned())),
        ),
    }
}

fn fetch_template(url: Sym, options: Sym) -> Template {
    let method = or_get(field(&options, "method"));
    let headers = field(&options, "headers");
    let content_type = match header(&headers, "content-type") {
        Sym::Unknown => Sym::Undef,
        ct => ct,
    };
    Template {
        kind: Kind::Fetch,
        method,
        url,
        content_type,
        body: field(&options, "body"),
    }
}

fn jquery_template(url: Sym, settings: &Sym) -> Template {
    let method = match field(settings, "method") {
        Sym::Undef | Sym::Null => or_get(field(settings, "type")),
        m @ Sym::Str(_) => m,
        m => Sym::Cond(
            Box::new(m.clone()),
            Box::new(m),
            Box::new(or_get(field(settings, "type"))),
        ),
    };
    let data = field(settings, "data");
    let get = method
        .text()
        .is_some_and(|m| m.eq_ignore_ascii_case("GET") || m.eq_ignore_ascii_case("HEAD"));
    let as_text = |d: &Sym| match d {
        Sym::Obj(_) => Sym::Query(Box::new(d.clone())),
        other => other.clone(),
    };
    if get {
        let url = match &data {
            Sym::Undef | Sym::Null => url,
            d => concat(vec![url, Sym::Str("?".to_owned()), as_text(d)]),
        };
        return Template {
            kind: Kind::Fetch,
            method,
            url,
            content_type: Sym::Undef,
            body: Sym::Undef,
        };
    }
    let content_type = match field(settings, "contentType") {
        Sym::Undef if !matches!(data, Sym::Undef | Sym::Null) => {
            Sym::Str("application/x-www-form-urlencoded; charset=UTF-8".to_owned())
        }
        Sym::Unknown => Sym::Undef,
        ct => ct,
    };
    Template {
        kind: Kind::Fetch,
        method,
        url,
        content_type,
        body: as_text(&data),
    }
}

fn axios_template(base: &Sym, prop: &str, a: &[Sym]) -> Option<Template> {
    let (method, url, data, config) = match prop {
        "get" | "delete" | "head" | "options" => (
            Sym::Str(prop.to_ascii_uppercase()),
            arg(a, 0),
            Sym::Undef,
            arg(a, 1),
        ),
        "post" | "put" | "patch" => (
            Sym::Str(prop.to_ascii_uppercase()),
            arg(a, 0),
            arg(a, 1),
            arg(a, 2),
        ),
        "request" => {
            let config = arg(a, 0);
            let method = or_get(field(&config, "method"));
            (
                method,
                field(&config, "url"),
                field(&config, "data"),
                config,
            )
        }
        _ => return None,
    };
    let url = concat(vec![base.clone(), url]);
    let url = match field(&config, "params") {
        Sym::Undef | Sym::Null | Sym::Unknown => url,
        params => concat(vec![
            url,
            Sym::Str("?".to_owned()),
            Sym::Query(Box::new(params)),
        ]),
    };
    let (body, content_type) = match &data {
        Sym::Undef | Sym::Null => (Sym::Undef, Sym::Undef),
        Sym::Obj(_) | Sym::Arr(_) => (
            Sym::Json(Box::new(data.clone())),
            Sym::Str("application/json".to_owned()),
        ),
        Sym::Query(_) => (
            data.clone(),
            Sym::Str("application/x-www-form-urlencoded;charset=utf-8".to_owned()),
        ),
        other => (
            other.clone(),
            Sym::Str("application/x-www-form-urlencoded".to_owned()),
        ),
    };
    let content_type = match header(&field(&config, "headers"), "content-type") {
        Sym::Undef | Sym::Unknown => content_type,
        ct => ct,
    };
    Some(Template {
        kind: Kind::Fetch,
        method,
        url,
        content_type,
        body,
    })
}

fn subst_template(t: &Template, fid: u32, args: &[Sym]) -> Template {
    Template {
        kind: t.kind,
        method: t.method.subst(fid, args),
        url: t.url.subst(fid, args),
        content_type: t.content_type.subst(fid, args),
        body: t.body.subst(fid, args),
    }
}

fn template_has_param(t: &Template, fid: u32) -> bool {
    t.url.has_param(fid)
        || t.method.has_param(fid)
        || t.content_type.has_param(fid)
        || t.body.has_param(fid)
}

fn template_has_any_param(t: &Template) -> bool {
    t.url.has_any_param()
        || t.method.has_any_param()
        || t.content_type.has_any_param()
        || t.body.has_any_param()
}

/// A parameter of another function than the one summarised (id 0): the summary cannot carry it.
fn foreign_param(s: &Sym) -> bool {
    s.has_any_param() && {
        let mut probe = s.clone();
        for i in 0..32 {
            probe = probe.subst(0, &vec![Sym::Undef; i + 1]);
        }
        probe.has_any_param()
    }
}

fn template_has_foreign_param(t: &Template) -> bool {
    foreign_param(&t.url)
        || foreign_param(&t.method)
        || foreign_param(&t.content_type)
        || foreign_param(&t.body)
}

fn is_http_method(m: &str) -> bool {
    matches!(
        m.to_ascii_uppercase().as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    )
}

fn is_script_path(u: &str) -> bool {
    let path = u.split(['?', '#']).next().unwrap_or("");
    path.ends_with(".js") || path.ends_with(".mjs")
}

/// Whether text is usable as an address: no blanks, no script or data URL, no value the analysis
/// filled with `undefined`.
fn usable_url(u: &str) -> bool {
    let lower = u.to_ascii_lowercase();
    !u.is_empty()
        && u.len() <= 2048
        && !u
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>')
        && ![
            "javascript:",
            "data:",
            "blob:",
            "mailto:",
            "tel:",
            "about:",
            "#",
        ]
        .iter()
        .any(|p| lower.starts_with(p))
        && !lower.contains("[object")
        && !lower
            .split(['/', '?', '&', '=', '.', '#'])
            .any(|segment| segment == "undefined" || segment == "nan" || segment == "null")
}

fn request(t: &Template) -> Option<Request> {
    let url = t.url.text()?.trim().to_owned();
    if !usable_url(&url) {
        return None;
    }
    if t.kind != Kind::Fetch {
        if matches!(&t.method, Sym::Str(m) if m == IMPORT) && !module_address(&url) {
            return None;
        }
        return Some(Request {
            kind: t.kind,
            method: "GET".to_owned(),
            url,
            content_type: String::new(),
            body: Some(String::new()),
        });
    }
    let method = match t.method.text() {
        Some(m) if is_http_method(&m) => m.to_ascii_uppercase(),
        Some(_) => return None,
        None if matches!(t.body, Sym::Undef | Sym::Null) => "GET".to_owned(),
        None => return None,
    };
    let get = method == "GET" || method == "HEAD";
    let content_type = if get {
        String::new()
    } else {
        match &t.content_type {
            Sym::Undef | Sym::Null => String::new(),
            ct => ct.text().unwrap_or_default(),
        }
    };
    let body = if get {
        Some(String::new())
    } else {
        match &t.body {
            Sym::Undef | Sym::Null => Some(String::new()),
            b => b.text(),
        }
    };
    Some(Request {
        kind: t.kind,
        method,
        url,
        content_type,
        body,
    })
}

/// The pieces of a value an element's attributes fill in; `false` when a piece is not known.
fn parts(v: &Sym, out: &mut Vec<Part>) -> bool {
    match v {
        Sym::Attr(a) => {
            out.push(Part::Attr(a.clone()));
            true
        }
        Sym::Concat(items) => items.iter().all(|i| parts(i, out)),
        Sym::Cond(t, a, b) => match t.truthy() {
            Some(true) => parts(a, out),
            Some(false) => parts(b, out),
            // The branch where the attribute is set; a branch that gives nothing is the other.
            None => {
                for branch in [a, b] {
                    if matches!(**branch, Sym::Undef | Sym::Null) {
                        continue;
                    }
                    let mut tmp = Vec::new();
                    if parts(branch, &mut tmp) {
                        out.extend(tmp);
                        return true;
                    }
                }
                false
            }
        },
        Sym::Undef | Sym::Null => true,
        other => match other.text() {
            Some(t) => {
                out.push(Part::Text(t));
                true
            }
            None => false,
        },
    }
}

fn merged(v: &Sym) -> Option<Vec<Part>> {
    let mut raw = Vec::new();
    if !parts(v, &mut raw) {
        return None;
    }
    let mut out: Vec<Part> = Vec::new();
    for p in raw {
        match (p, out.last_mut()) {
            (Part::Text(t), Some(Part::Text(prev))) => prev.push_str(&t),
            (Part::Text(t), _) if t.is_empty() => {}
            (p, _) => out.push(p),
        }
    }
    Some(out)
}

fn dataset(t: &Template) -> Option<Dataset> {
    let url = merged(&t.url)?;
    if url.is_empty() || !url.iter().any(|p| matches!(p, Part::Attr(_))) {
        return None;
    }
    if t.kind != Kind::Fetch {
        return Some(Dataset {
            kind: t.kind,
            url,
            method: Vec::new(),
            content_type: Vec::new(),
            body: Vec::new(),
        });
    }
    let method = match &t.method {
        Sym::Str(m) if m.eq_ignore_ascii_case("GET") => Vec::new(),
        m => merged(m)?,
    };
    let content_type = merged(&t.content_type).unwrap_or_default();
    let body = merged(&t.body).unwrap_or_default();
    Some(Dataset {
        kind: t.kind,
        url,
        method,
        content_type,
        body,
    })
}

/// `callUrl` as the attribute `call-url`.
fn kebab(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase() {
            out.push('-');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn key_name(key: &PropertyKey<'_>, computed: bool) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) if !computed => Some(id.name.as_str().to_owned()),
        PropertyKey::StringLiteral(s) => s.value.as_str().map(str::to_owned),
        PropertyKey::NumericLiteral(n) => Some(crate::sym::number_text(n.value)),
        _ => None,
    }
}

/// Whether a variable's value is a browser or library API itself: `window.fetch`, `jQuery`,
/// `require("axios")`, `jQuery.noConflict()`, `window.jQuery || require("jquery")`.
fn names_api(e: &Expression<'_>) -> bool {
    const APIS: [&str; 4] = ["fetch", "$", "jQuery", "axios"];
    let bare = |n: &str| {
        let n = n
            .strip_prefix("window.")
            .or_else(|| n.strip_prefix("self."))
            .or_else(|| n.strip_prefix("globalThis."))
            .unwrap_or(n);
        APIS.contains(&n)
    };
    match e {
        Expression::ParenthesizedExpression(p) => names_api(&p.expression),
        Expression::LogicalExpression(l) => names_api(&l.left) || names_api(&l.right),
        Expression::ConditionalExpression(c) => {
            names_api(&c.consequent) || names_api(&c.alternate)
        }
        Expression::CallExpression(c) => match dotted(&c.callee).as_deref() {
            Some("require") => c.arguments.first().is_some_and(|a| {
                matches!(a, Argument::StringLiteral(s) if matches!(s.value.as_str(), Some("jquery" | "axios")))
            }),
            Some(n) => n
                .rsplit_once('.')
                .is_some_and(|(base, m)| matches!(m, "bind" | "noConflict") && bare(base)),
            None => false,
        },
        _ => dotted(e).is_some_and(|n| bare(&n)),
    }
}

/// Whether the text given to `import()` can be an address: relative, rooted or absolute.
fn module_address(t: &str) -> bool {
    t.starts_with("./")
        || t.starts_with("../")
        || t.starts_with('/')
        || t.starts_with("http://")
        || t.starts_with("https://")
}

/// `a.b.c` for a chain of names; `None` for anything else.
fn dotted(e: &Expression<'_>) -> Option<String> {
    match e {
        Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
        Expression::ThisExpression(_) => Some("this".to_owned()),
        Expression::StaticMemberExpression(m) => Some(format!(
            "{}.{}",
            dotted(&m.object)?,
            m.property.name.as_str()
        )),
        Expression::ComputedMemberExpression(m) => match &m.expression {
            Expression::StringLiteral(s) => {
                Some(format!("{}.{}", dotted(&m.object)?, s.value.as_str()?))
            }
            _ => None,
        },
        Expression::ParenthesizedExpression(p) => dotted(&p.expression),
        _ => None,
    }
}

fn member_name(m: &MemberExpression<'_>) -> Option<String> {
    match m {
        MemberExpression::StaticMemberExpression(s) => Some(format!(
            "{}.{}",
            dotted(&s.object)?,
            s.property.name.as_str()
        )),
        MemberExpression::ComputedMemberExpression(c) => match &c.expression {
            Expression::StringLiteral(s) => {
                Some(format!("{}.{}", dotted(&c.object)?, s.value.as_str()?))
            }
            _ => None,
        },
        MemberExpression::PrivateFieldExpression(_) => None,
    }
}

fn member_object<'b, 'a>(m: &'b MemberExpression<'a>) -> &'b Expression<'a> {
    match m {
        MemberExpression::StaticMemberExpression(s) => &s.object,
        MemberExpression::ComputedMemberExpression(c) => &c.object,
        MemberExpression::PrivateFieldExpression(p) => &p.object,
    }
}

fn member_prop(m: &MemberExpression<'_>) -> Option<String> {
    match m {
        MemberExpression::StaticMemberExpression(s) => Some(s.property.name.as_str().to_owned()),
        MemberExpression::ComputedMemberExpression(c) => match &c.expression {
            Expression::StringLiteral(s) => s.value.as_str().map(str::to_owned),
            _ => None,
        },
        MemberExpression::PrivateFieldExpression(_) => None,
    }
}

/// The expressions directly inside one, for the walks that only pass through it.
fn children_of<'a>(e: &'a Expression<'a>, out: &mut Vec<&'a Expression<'a>>) {
    match e {
        Expression::ArrayExpression(a) => {
            for el in &a.elements {
                if let Some(ex) = el.as_expression() {
                    out.push(ex);
                } else if let ArrayExpressionElement::SpreadElement(s) = el {
                    out.push(&s.argument);
                }
            }
        }
        Expression::ObjectExpression(o) => {
            for p in &o.properties {
                match p {
                    ObjectPropertyKind::ObjectProperty(p) => {
                        if p.computed
                            && let Some(k) = p.key.as_expression()
                        {
                            out.push(k);
                        }
                        out.push(&p.value);
                    }
                    ObjectPropertyKind::SpreadProperty(s) => out.push(&s.argument),
                }
            }
        }
        Expression::AwaitExpression(a) => out.push(&a.argument),
        Expression::BinaryExpression(b) => {
            out.push(&b.left);
            out.push(&b.right);
        }
        Expression::LogicalExpression(l) => {
            out.push(&l.left);
            out.push(&l.right);
        }
        Expression::ConditionalExpression(c) => {
            out.push(&c.test);
            out.push(&c.consequent);
            out.push(&c.alternate);
        }
        Expression::ParenthesizedExpression(p) => out.push(&p.expression),
        Expression::SequenceExpression(s) => out.extend(s.expressions.iter()),
        Expression::TaggedTemplateExpression(t) => {
            out.push(&t.tag);
            out.extend(t.quasi.expressions.iter());
        }
        Expression::TemplateLiteral(t) => out.extend(t.expressions.iter()),
        Expression::UnaryExpression(u) => out.push(&u.argument),
        Expression::YieldExpression(y) => {
            if let Some(a) = &y.argument {
                out.push(a);
            }
        }
        Expression::StaticMemberExpression(m) => out.push(&m.object),
        Expression::ComputedMemberExpression(m) => {
            out.push(&m.object);
            out.push(&m.expression);
        }
        Expression::PrivateFieldExpression(m) => out.push(&m.object),
        Expression::CallExpression(c) => {
            out.push(&c.callee);
            for a in &c.arguments {
                match a.as_expression() {
                    Some(ex) => out.push(ex),
                    None => {
                        if let Argument::SpreadElement(s) = a {
                            out.push(&s.argument);
                        }
                    }
                }
            }
        }
        Expression::NewExpression(n) => {
            out.push(&n.callee);
            out.extend(n.arguments.iter().filter_map(|a| a.as_expression()));
        }
        Expression::ChainExpression(c) => match &c.expression {
            ChainElement::CallExpression(call) => {
                out.push(&call.callee);
                out.extend(call.arguments.iter().filter_map(|a| a.as_expression()));
            }
            other => {
                if let Some(m) = other.as_member_expression() {
                    out.push(member_object(m));
                }
            }
        },
        Expression::AssignmentExpression(a) => out.push(&a.right),
        Expression::ImportExpression(i) => out.push(&i.source),
        _ => {}
    }
}
