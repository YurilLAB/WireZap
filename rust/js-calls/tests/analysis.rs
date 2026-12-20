//! The patterns the analysis follows, each written as a real application writes it, and the ones it
//! must leave alone.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use wirezap_js_calls::{Analysis, Dataset, Kind, Limits, Part, Request, Summary, analyze};

fn run(js: &str) -> Analysis {
    analyze(js, &[], &Limits::default())
}

fn run_with(js: &str, known: &[Summary]) -> Analysis {
    analyze(js, known, &Limits::default())
}

fn urls(a: &Analysis) -> Vec<String> {
    let mut v: Vec<String> = a
        .requests
        .iter()
        .map(|r| format!("{} {}", r.method, r.url))
        .collect();
    v.sort();
    v
}

fn find<'a>(a: &'a Analysis, url: &str) -> &'a Request {
    a.requests
        .iter()
        .find(|r| r.url == url)
        .unwrap_or_else(|| panic!("no request to {url} in {:?}", a.requests))
}

#[test]
fn literal_calls_of_the_common_clients() {
    let a = run(r#"
        fetch('/api/items');
        fetch('/api/items', {method: 'POST', headers: {'Content-Type': 'application/json'},
                             body: JSON.stringify({name: 'lamp', qty: 2, tags: ['a']})});
        var x = new XMLHttpRequest(); x.open('PUT', '/api/items/7'); x.send('a=1');
        $.ajax({url: '/legacy/search', type: 'GET', data: {q: 'a b', page: 2}});
        $.post('/legacy/save', {id: 3});
        axios.get('/v2/users', {params: {active: true}});
        axios.post('/v2/users', {name: 'Ada'});
        navigator.sendBeacon('/telemetry', 'ping');
        new EventSource('/events');
    "#);
    assert_eq!(
        urls(&a),
        vec![
            "GET /api/items",
            "GET /events",
            "GET /legacy/search?q=a+b&page=2",
            "GET /v2/users?active=true",
            "POST /api/items",
            "POST /legacy/save",
            "POST /telemetry",
            "POST /v2/users",
            "PUT /api/items/7",
        ]
    );
    let post = a
        .requests
        .iter()
        .find(|r| r.method == "POST" && r.url == "/api/items");
    let post = post.unwrap_or_else(|| panic!("no POST /api/items"));
    assert_eq!(post.content_type, "application/json");
    assert_eq!(
        post.body.as_deref(),
        Some(r#"{"name":"lamp","qty":2,"tags":["a"]}"#)
    );
    let save = find(&a, "/legacy/save");
    assert_eq!(save.body.as_deref(), Some("id=3"));
    assert!(
        save.content_type
            .starts_with("application/x-www-form-urlencoded")
    );
    let users = a
        .requests
        .iter()
        .find(|r| r.method == "POST" && r.url == "/v2/users");
    assert_eq!(
        users.and_then(|r| r.body.as_deref()),
        Some(r#"{"name":"Ada"}"#)
    );
    // XMLHttpRequest's body is sent by another call: not known, so not made up.
    assert_eq!(find(&a, "/api/items/7").body, None);
}

#[test]
fn addresses_joined_from_constants_templates_and_encoded_values() {
    let a = run(r#"
        const API = '/api' + '/v3';
        let BUILD = 'c0ffee';
        const user = 'ada lovelace';
        fetch(API + '/users/' + encodeURIComponent(user));
        fetch(`${API}/builds/${BUILD}/status`);
        fetch(['/a', 'b', 'c'].join('/'));
        fetch('/x'.concat('/y', '/z'));
        fetch(new URL('/abs', location.href));
        fetch(location.origin + '/same-site');
    "#);
    assert_eq!(
        urls(&a),
        vec![
            "GET /a/b/c",
            "GET /abs",
            "GET /api/v3/builds/c0ffee/status",
            "GET /api/v3/users/ada%20lovelace",
            "GET /same-site",
            "GET /x/y/z",
        ]
    );
}

#[test]
fn a_wrapper_is_followed_through_its_parameters() {
    let a = run(r#"
        function request(path, options) {
            return fetch('/api' + path, Object.assign({credentials: 'include'}, options));
        }
        function http(path, opts) { return fetch('/svc' + path, opts); }
        const client = {
            get: (path, query) => fetch(path + (query ? '?' + new URLSearchParams(query) : '')),
            post(path, data) {
                return fetch(path, {method: 'POST', headers: {'content-type': 'application/json'},
                                    body: JSON.stringify(data)});
            },
        };
        http('/orders', {method: 'PATCH', body: 'status=paid'});
        client.get('/search', {q: 'lamp'});
        client.get('/plain');
        client.post('/notes', {text: 'hi'});
    "#);
    let found = urls(&a);
    assert!(found.contains(&"PATCH /svc/orders".to_owned()), "{found:?}");
    assert!(
        found.contains(&"GET /search?q=lamp".to_owned()),
        "{found:?}"
    );
    assert!(found.contains(&"GET /plain".to_owned()), "{found:?}");
    assert!(found.contains(&"POST /notes".to_owned()), "{found:?}");
    assert_eq!(find(&a, "/notes").body.as_deref(), Some(r#"{"text":"hi"}"#));
    assert_eq!(find(&a, "/svc/orders").body.as_deref(), Some("status=paid"));
}

#[test]
fn a_function_that_returns_an_address_is_followed() {
    let a = run(r#"
        var BASE = '/api/v1';
        function url(p) { return BASE + p; }
        const item = (id) => `${BASE}/items/${id}`;
        fetch(url('/users'));
        fetch(item(42));
    "#);
    assert_eq!(urls(&a), vec!["GET /api/v1/items/42", "GET /api/v1/users"]);
}

#[test]
fn chunks_a_loop_loads_are_listed_once_each() {
    let a = run(r#"
        var VERSION = '9f8e7d';
        function load(n) {
            var s = document.createElement('script');
            s.src = '/static/js/chunk.' + n + '.' + VERSION + '.js';
            document.head.appendChild(s);
        }
        for (var i = 1; i <= 3; i++) load(i);
        [7, 8].forEach(function (n) { import('/static/js/page-' + n + '.js'); });
        var chunks = {"12": "aa11", "34": "bb22"};
        ['12', '34'].forEach(function (id) { load2(id); });
        function load2(id) { var s = document.createElement('script'); s.src = '/c/' + id + '.' + chunks[id] + '.js'; }
        new Worker('/workers/sync.js');
    "#);
    let scripts: Vec<String> = a
        .requests
        .iter()
        .filter(|r| r.kind == Kind::Script)
        .map(|r| r.url.clone())
        .collect();
    assert_eq!(
        scripts,
        vec![
            "/c/12.aa11.js",
            "/c/34.bb22.js",
            "/static/js/chunk.1.9f8e7d.js",
            "/static/js/chunk.2.9f8e7d.js",
            "/static/js/chunk.3.9f8e7d.js",
            "/static/js/page-7.js",
            "/static/js/page-8.js",
            "/workers/sync.js",
        ]
    );
}

#[test]
fn a_loop_too_long_or_without_number_bounds_is_not_followed() {
    let a = run(r#"
        function load(n) { var s = document.createElement('script'); s.src = '/c/' + n + '.js'; }
        for (var i = 0; i < 100000; i++) load(i);
        for (var j = 0; j < pages.length; j++) load(j);
    "#);
    assert!(a.requests.is_empty(), "{:?}", a.requests);
}

#[test]
fn summaries_carry_a_wrapper_to_the_scripts_that_use_it() {
    let main = run(r#"
        window.api = {
            get: function (u, p) { return fetch(u + (p ? '?' + new URLSearchParams(p) : '')); },
            send: function (u, type, body) {
                return fetch(u, {method: 'POST', headers: {'Content-Type': type}, body: body});
            }
        };
    "#);
    let names: Vec<&str> = main.summaries.iter().map(|s| s.name.as_str()).collect();
    assert!(
        names.contains(&"api.get") && names.contains(&"window.api.send"),
        "{names:?}"
    );
    let chunk = run_with(
        r#"(function () {
            api.get('/reports/' + 'weekly', {team: 'ops'});
            window.api.send('/import', 'application/xml', '<doc/>');
            api.token().then(function (t) { return api.get('/me', null); });
        })();"#,
        &main.summaries,
    );
    assert_eq!(
        urls(&chunk),
        vec!["GET /me", "GET /reports/weekly?team=ops", "POST /import"]
    );
    let import = find(&chunk, "/import");
    assert_eq!(import.content_type, "application/xml");
    assert_eq!(import.body.as_deref(), Some("<doc/>"));
}

#[test]
fn a_handler_that_reads_the_element_gives_a_template() {
    let a = run(r#"
        document.querySelectorAll('[data-href]').forEach(function (el) {
            el.addEventListener('click', function () { location.assign(el.dataset.href); });
        });
        document.addEventListener('click', function (e) {
            var b = e.target.closest('button[data-endpoint]');
            if (!b) return;
            fetch('/api/' + b.dataset.endpoint, {
                method: b.getAttribute('data-verb'),
                headers: b.dataset.type ? {'Content-Type': b.dataset.type} : {},
                body: b.dataset.verb === 'GET' ? undefined : b.dataset.payload
            });
        });
        $('.row').on('click', function () { window.location.href = this.dataset.detailUrl; });
    "#);
    assert!(a.requests.is_empty(), "{:?}", a.requests);
    let mut d = a.datasets.clone();
    d.sort();
    assert_eq!(
        d,
        vec![
            Dataset {
                kind: Kind::Fetch,
                url: vec![
                    Part::Text("/api/".to_owned()),
                    Part::Attr("data-endpoint".to_owned())
                ],
                method: vec![Part::Attr("data-verb".to_owned())],
                content_type: vec![Part::Attr("data-type".to_owned())],
                body: vec![Part::Attr("data-payload".to_owned())],
            },
            Dataset {
                kind: Kind::Navigate,
                url: vec![Part::Attr("data-detail-url".to_owned())],
                method: vec![],
                content_type: vec![],
                body: vec![],
            },
            Dataset {
                kind: Kind::Navigate,
                url: vec![Part::Attr("data-href".to_owned())],
                method: vec![],
                content_type: vec![],
                body: vec![],
            },
        ]
    );
}

#[test]
fn an_axios_instance_keeps_its_base_url() {
    let a = run(r#"
        const http = axios.create({baseURL: '/api/v4', timeout: 5000});
        http.get('/projects', {params: {page: 1}});
        http.delete('/projects/3');
        http.request({method: 'put', url: '/projects/3', data: {name: 'x'}});
    "#);
    assert_eq!(
        urls(&a),
        vec![
            "DELETE /api/v4/projects/3",
            "GET /api/v4/projects?page=1",
            "PUT /api/v4/projects/3",
        ]
    );
}

#[test]
fn navigation_and_modules() {
    let a = run(r#"
        if (expired) { window.location = '/session/expired'; }
        document.location.href = '/home';
        window.open('/help/' + 'faq', '_blank');
        export function track() { fetch('/collect', {method: 'POST', body: 'e=1'}); }
    "#);
    assert_eq!(
        urls(&a),
        vec![
            "GET /help/faq",
            "GET /home",
            "GET /session/expired",
            "POST /collect"
        ]
    );
}

#[test]
fn names_a_script_declares_itself_are_not_the_browsers() {
    // Minified bundles name their own variables `$` or `fetch`: swagger-ui's `$` is a map.
    let a = run(r#"
        function render(f) { let $ = f.getIn(['op']), T = $.get('responses'); return T; }
        function fetch(key) { return cache[key]; }
        fetch('settings');
        const axios = makeClient(); axios.get('/not/axios');
        import('node:fs'); import('lodash'); import('child_process');
        const load = (m) => import(m); load('node:crypto');
        const {op: $} = props.toObject(); $.get('summary');
        function client({fetch}) { fetch('/injected'); }
    "#);
    assert_eq!(urls(&a), vec!["GET /injected"]);
    // The usual ways a script takes the real one under its own name still count.
    let a = run(r#"
        (function ($) { $.get('/plugin/data.json'); })(jQuery);
        var jq = jQuery.noConflict(); var $ = jQuery.noConflict(); $.post('/legacy/save', {id: 1});
        const axios = require('axios'); axios.get('/v2/items');
        const fetch = window.fetch.bind(window); fetch('/bound');
        function plugin() { var jQuery = window.jQuery || require('jquery'); jQuery.get('/or'); }
        plugin();
        import('./chunk-3.js'); import('/static/admin.mjs');
        const page = (name) => import('./pages/' + name + '.js'); page('settings');
    "#);
    assert_eq!(
        urls(&a),
        vec![
            "GET ./chunk-3.js",
            "GET ./pages/settings.js",
            "GET /bound",
            "GET /or",
            "GET /plugin/data.json",
            "GET /static/admin.mjs",
            "GET /v2/items",
            "POST /legacy/save",
        ]
    );
}

#[test]
fn what_is_not_known_is_left_out() {
    let a = run(r#"
        fetch(userInput);
        fetch('/api/users/' + id);
        fetch(cond ? '/a' : someUrl);
        var u = '/first'; u = '/second'; fetch(u);
        var v = '/x'; v += '/y'; fetch(v);
        function f(p) { return fetch(p); }
        f();
        fetch(undefined);
        fetch('/q?x=' + undefined);
        fetch('javascript:alert(1)');
        fetch('/has space');
        fetch(Math.random() > 0.5 ? '/a' : '/b', {method: m});
    "#);
    assert!(a.requests.is_empty(), "{:?}", a.requests);
    assert!(a.datasets.is_empty(), "{:?}", a.datasets);
}

#[test]
fn a_write_whose_body_is_not_known_says_so() {
    let a = run(r#"fetch('/api/save', {method: 'POST', body: JSON.stringify(form.values)});"#);
    assert_eq!(a.requests.len(), 1);
    assert_eq!(a.requests[0].method, "POST");
    assert_eq!(a.requests[0].body, None);
}

#[test]
fn hostile_input_ends_within_its_limits() {
    // Nesting past the limit is not parsed.
    let deep = format!("{}1{}", "(".repeat(5000), ")".repeat(5000));
    assert!(run(&deep).truncated);
    // A long chain of additions is read within the depth limit, without a stack overflow.
    let chain = format!("fetch('/a'{});", " + 'b'".repeat(20000));
    let a = run(&chain);
    assert!(a.requests.len() <= 1);
    // A self-referencing value and mutual recursion end.
    let a = run(
        "var a = a + '/x'; fetch(a); function f(x) { return g(x); } function g(x) { return f(x); } fetch(f('/y'));",
    );
    assert!(a.requests.is_empty(), "{:?}", a.requests);
    // A value that doubles itself stays under the node cap.
    let mut js = String::from("var s0 = '/a';\n");
    for i in 1..40 {
        js.push_str(&format!("var s{i} = s{} + s{};\n", i - 1, i - 1));
    }
    js.push_str("fetch(s39);");
    let a = run(&js);
    assert!(a.requests.is_empty());
    // Not JavaScript at all.
    let a = run("<html><body>not a script</body></html> ]]> {{{");
    assert!(a.parse_errors > 0);
    // Over the size limit.
    let small = Limits {
        max_source: 10,
        ..Limits::default()
    };
    assert!(analyze("fetch('/a'); fetch('/b');", &[], &small).truncated);
}

#[test]
fn large_values_are_not_known_and_cost_their_size() {
    let big = "x".repeat(8000);
    // Text joined past what any address or body holds is not known; the rest of the script is.
    let a = run(&format!(
        "var a = '{big}'; var b = a + a; fetch(b); fetch(`${{a}}${{a}}`); fetch('/still/' + 'read');"
    ));
    assert_eq!(urls(&a), vec!["GET /still/read"]);
    // An object of more than 64 KiB of text is not known, field by field included.
    let fields: Vec<String> = (0..20).map(|i| format!("k{i}: a")).collect();
    let a = run(&format!(
        "var a = '{big}'; var o = {{api: '/api', {}}}; fetch(o.api); fetch('/after');",
        fields.join(", ")
    ));
    assert_eq!(urls(&a), vec!["GET /after"]);
    // Below that it is, whatever the length of its other fields.
    let a = run(&format!(
        "var a = '{big}'; var o = {{api: '/api', k: a, l: a}}; fetch(o.api + '/items');"
    ));
    assert_eq!(urls(&a), vec!["GET /api/items"]);
}

#[test]
fn many_large_values_end_the_analysis_early_without_losing_what_came_first() {
    let big = "y".repeat(8000);
    let mut js = format!("var a = '{big}'; fetch('/first');");
    // Each variable is read: kept while the budget allows, then read again each time. None makes
    // an address (8 KB is past any URL), but each costs steps by its size.
    for i in 0..3000 {
        js.push_str(&format!(
            "var v{i} = a + '{i}'; fetch(v{i}); fetch(v{i} + v{i});"
        ));
    }
    js.push_str("fetch('/last');");
    let a = run(&js);
    // Past the budget of kept values the large ones are dropped and the analysis says so; the
    // small requests on either side of them are still found.
    assert!(a.truncated);
    assert_eq!(urls(&a), vec!["GET /first", "GET /last"]);
    // A script as long, whose values are small, is read to its end.
    let mut js = String::from("var a = '/p'; fetch('/first');");
    for i in 0..3000 {
        js.push_str(&format!("var v{i} = a + '/{i}'; fetch(v{i});"));
    }
    js.push_str("fetch('/last');");
    let a = run(&js);
    assert!(!a.truncated);
    assert_eq!(a.requests.len(), 2000, "the reported requests are capped");
    let all = urls(&a);
    assert!(all.contains(&"GET /first".to_owned()));
}

#[test]
fn the_step_budget_ends_a_long_analysis() {
    let mut js = String::new();
    for i in 0..2000 {
        js.push_str(&format!("fetch('/p/{i}');\n"));
    }
    let tight = Limits {
        max_steps: 500,
        ..Limits::default()
    };
    let a = analyze(&js, &[], &tight);
    assert!(a.truncated);
    assert!(a.requests.len() < 2000);
}

#[test]
fn summaries_round_trip_as_json() {
    let main = run("var api = {get: function (u) { return fetch('/v1' + u); }};");
    let text = serde_json::to_string(&main.summaries).unwrap_or_default();
    let back: Vec<Summary> = serde_json::from_str(&text).unwrap_or_default();
    assert_eq!(back, main.summaries);
    let chunk = run_with("api.get('/ping');", &back);
    assert_eq!(urls(&chunk), vec!["GET /v1/ping"]);
}
