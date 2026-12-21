//! Literal labels are independent of the matcher's rules. Offsets count Java UTF-16 units.
pub struct Case {
    pub group: &'static str,
    pub text: String,
    expected: Vec<(&'static str, usize, usize)>,
    pub masked: String,
    pub prior: &'static str,
}

impl Case {
    fn plain(group: &'static str, text: &str) -> Self {
        Self {
            group,
            text: text.to_owned(),
            expected: Vec::new(),
            masked: text.to_owned(),
            prior: "",
        }
    }

    fn after(mut self, prior: &'static str) -> Self {
        self.prior = prior;
        self
    }

    fn mark(mut self, kind: &'static str, value: &str, following: &str) -> Self {
        let start = self.text.encode_utf16().count();
        let end = start + value.encode_utf16().count();
        self.text.push_str(value);
        self.text.push_str(following);
        self.masked.push_str("[REDACTED]");
        self.masked.push_str(following);
        self.expected.push((kind, start, end));
        self
    }

    pub fn labels(&self, repeats: usize) -> Vec<String> {
        let width = self.text.encode_utf16().count();
        let mut labels = Vec::with_capacity(self.expected.len() * repeats);
        for line in 0..repeats {
            let base = line * width;
            for &(kind, start, end) in &self.expected {
                labels.push(format!("{kind}:{}:{}", base + start, base + end));
            }
        }
        labels
    }
}

pub fn corpus() -> Vec<Case> {
    let mut cases = Vec::new();
    for (field, kind) in [
        ("password", "SECRET"),
        ("client_secret", "SECRET"),
        ("apiKey", "SECRET"),
        ("access_token", "SECRET"),
        ("sessionId", "SECRET"),
        ("token", "SECRET"),
        ("Authorization", "AUTHORIZATION"),
        ("Cookie", "COOKIE"),
    ] {
        for (open, close) in [("{\"", "\"}"), ("🔒 {\\\"", "\\\"}")] {
            let q = &close[..close.len() - 1];
            let prefix = format!("{open}{field}{q}: ");
            for literal in ["true", "false", "null"] {
                cases.push(Case::plain(
                    "json_literals",
                    &format!("{prefix}{literal}, {q}n{q}: 1}}"),
                ));
                cases.push(Case::plain(
                    "json_literals",
                    &format!("{prefix}{literal} }}"),
                ));
                cases.push(
                    Case::plain("quoted_literals", &format!("{prefix}{q}"))
                        .mark(kind, literal, close),
                );
            }
            cases.push(
                Case::plain("mixed", &format!("{prefix}null, {q}password{q}:{q}")).mark(
                    "SECRET",
                    "sample-42",
                    close,
                ),
            );
        }
    }
    for name in ["password", "session_id", "token", "clientSecret"] {
        for value in ["null", "true", "false", "NULL42", "null.more"] {
            cases.push(
                Case::plain("raw_literals", &format!("?{name}=")).mark("SECRET", value, "&page=3"),
            );
        }
        for value in [
            r#"a\"bc def"#,
            r#"a\\b\"c"#,
            r#"🔒\" next"#,
            r#"a\"b\"c"#,
            r#"prefix\\tail"#,
        ] {
            cases.push(
                Case::plain("quoted_values", &format!("{{\"{name}\":\"")).mark(
                    "SECRET",
                    value,
                    "\",\"note\":\"public\"}",
                ),
            );
        }
        cases.push(
            Case::plain("quoted_values", &format!(r#"{{\"{name}\":\""#)).mark(
                "SECRET",
                r#"part\\\"two words"#,
                r#"\"}"#,
            ),
        );
        cases.push(Case::plain("quoted_values", &format!("{name}='")).mark(
            "SECRET",
            r#"one\'s sample"#,
            "' next",
        ));
    }
    for name in [
        "code_verifier",
        "codeVerifier",
        "client_assertion",
        "clientAssertion",
        "device_code",
    ] {
        for pseudo in [
            "A".repeat(43),
            "example-only-0452".into(),
            "synth_123.π".into(),
        ] {
            cases.push(Case::plain("auth_fields", &format!("?{name}=")).mark(
                "SECRET",
                &pseudo,
                "&public=on",
            ));
            cases.push(
                Case::plain("auth_fields", &format!("{{\"{name}\":\""))
                    .mark("SECRET", &pseudo, "\"}"),
            );
            cases.push(
                Case::plain("auth_fields", &format!(r#"🔒 {{\"{name}\":\""#))
                    .mark("SECRET", &pseudo, r#"\"}"#),
            );
        }
        for suffix in [
            "_type=example",
            "_length=994",
            "=[REDACTED]",
            " field",
            "=\"\"",
        ] {
            cases.push(Case::plain("auth_controls", &format!("{name}{suffix}")));
        }
        cases.push(Case::plain(
            "auth_controls",
            &format!("{{\"{name}\":null}}"),
        ));
    }
    for public in [
        "code_challenge",
        "code_challenge_method",
        "client_id",
        "grant_type",
        "token_type",
        "device_model",
        "verification_uri",
        "expires_in",
        "response_type",
        "stateful",
    ] {
        cases.push(Case::plain(
            "auth_controls",
            &format!("{public}=example-only-0452"),
        ));
    }
    for v in [
        "::",
        "::1",
        "::0001",
        "0::1",
        "0:0:0:0:0:0:0:1",
        "0000:0:0:0:0:0:0:0001",
        "0:0::0:1",
        "0:0:0:0:0:0:0:0",
        "0::",
        "127.0.0.1",
        "0.0.0.0",
        "12:34:56",
        "00:1a:2b:3c:4d:5e",
        "2001:::2",
        "::10000",
        "::::",
        "abc::de::ff",
        "::FFFF:[REDACTED]",
        "127.255.1.2",
        "255.255.256.1",
        "192.0.2.999",
        "1.2.3.4.5",
        "192..2.1",
        "192.0.2.",
        "192.a.2.1",
        "1.0000.1.2",
        "2001:db8:0:0:0:0:0:0:1",
    ] {
        cases.push(Case::plain("address_controls", &format!("example [{v}]")));
    }
    for v in [
        "::2",
        "::ff",
        "::ffff",
        "::1234:5678",
        "::0:0:2",
        "::ffff:abcd:1234",
        "1::",
        "1::1",
        "2001:db8::1",
        "2001:db8:0:0:0:0:0:1",
        "fe80::11",
        "0:0:0:0:0:0:1:0",
        "0:0:0:0:0:0:0:2",
    ] {
        for (before, after) in [
            ("Host: [", "]:443"),
            ("🔒 peer ", "."),
            ("{\"local\":\"", "\"}"),
        ] {
            cases.push(Case::plain("ipv6", before).mark("IP_ADDRESS", v, after));
        }
    }
    for address in ["10.0.0.1", "192.0.2.5", "203.0.113.42"] {
        for label in [
            "version ",
            "build ",
            "Chrome/",
            "WireZap ",
            "ProductVersion=",
            "X-Version: ",
        ] {
            cases.push(Case::plain("versions", &format!("{label}{address}")));
        }
        for (label, after) in [
            ("Host: ", ":443"),
            ("peer ", "."),
            ("[::ffff:", "]"),
            ("[::FFFF:", "]"),
            ("origin::ffff:", "\n"),
            ("/hosts/", "/"),
        ] {
            cases.push(Case::plain("ipv4", label).mark("IP_ADDRESS", address, after));
        }
    }
    for prefix in ["", "review: ", "🔒\t", "details\n    "] {
        for control in [
            "password=[REDACTED]",
            "Basic authentication",
            "Bearer tokens",
            "Cookie: sid=[REDACTED]",
            "Authorization: [REDACTED]",
            "no@email",
            "broken=abc123 mistoken=abc123",
            "user@localhost",
            "tag=2.18.0",
            "not_an_api_key_name=abc",
        ] {
            cases.push(Case::plain("ordinary_text", &format!("{prefix}{control}")));
        }
        for (label, kind, value) in [
            ("Basic ", "CREDENTIAL", "sampleX2="),
            ("Bearer ", "CREDENTIAL", "example-1234"),
            ("Cookie: ", "COOKIE", "sid=sample; x=on"),
            ("Authorization: ", "AUTHORIZATION", "Bearer example-1234"),
            ("password=", "SECRET", "sample-23"),
            ("", "EMAIL", "sample@example.org"),
            ("?u%3D", "EMAIL", "sample%40example.org"),
            ("", "TOKEN", "eyJexample.eyJexample.not_a_real_signature"),
            (
                "",
                "PRIVATE_KEY",
                "-----BEGIN PRIVATE KEY-----\nEXAMPLE\n-----END PRIVATE KEY-----",
            ),
        ] {
            cases
                .push(Case::plain("existing", &format!("{prefix}{label}")).mark(kind, value, "\n"));
        }
        cases.push(
            Case::plain("mixed", &format!("{prefix}Cookie: sid=[REDACTED]; "))
                .mark("COOKIE", "theme=dark", "\nContact ")
                .mark("EMAIL", "alex@example.org", " from ")
                .mark("IP_ADDRESS", "192.0.2.3", "."),
        );
    }
    check_boundaries(&mut cases);
    mixed_reports(&mut cases);
    for (prior, shown) in [
        ("José", "JOSE"),
        ("José", "JOSÉ"),
        ("Amina", "ＡＭＩＮＡ"),
        ("Amina", "Ami\u{200b}na"),
        ("Amina", r#"Ami\u006ea"#),
        ("alex@example.org", "alex%40example.org"),
        ("alex@example.org", "alex%2540example.org"),
        ("alex@example.org", "ALEX@EXAMPLE.ORG"),
        ("alex@example.org", "alex&#64;example.org"),
        ("alex@example.org", "alex@\nexample.org"),
    ] {
        cases.push(
            Case::plain("history", "Before [REDACTED]\nOther form ")
                .after(prior)
                .mark("REDACTED_FORM", shown, ".\nKeep this note."),
        );
    }
    // Recheck each distinct report with the labelled passages replaced by the reviewer's
    // marker. No text beside a removed passage should suddenly become a new suggestion.
    let masked: std::collections::BTreeSet<_> = cases
        .iter()
        .filter(|c| !c.expected.is_empty())
        .map(|c| (c.masked.clone(), c.prior))
        .collect();
    cases.extend(
        masked
            .iter()
            .map(|(text, prior)| Case::plain("masked", text).after(prior)),
    );
    cases
}

// Multiline examples mix public and private values, repeated text, Unicode and prior edits.
// Label the private occurrence even when the same bytes also occur in a public field.
fn mixed_reports(cases: &mut Vec<Case>) {
    for (private, public) in [
        ("device_code", "device_model"),
        ("code_verifier", "code_challenge"),
        ("client_assertion", "client_assertion_type"),
    ] {
        for newline in ["\n", "\r\n"] {
            for value in ["synthetic-value.42", r#"abc\"déf🔒"#, "false"] {
                let start = format!(
                    "Report 🔒{newline}Chrome/123.0.0.5{newline}\
                     {{\"{public}\":\"{value}\",\"token\":false,\"{private}\":\""
                );
                for ip in ["::cafe", "2001:db8::32", "192.0.2.45"] {
                    cases.push(
                        Case::plain("documents", &start)
                            .mark("SECRET", value, &format!("\"}}{newline}Peer ["))
                            .mark("IP_ADDRESS", ip, &format!("] [::1]{newline}Contact "))
                            .mark(
                                "EMAIL",
                                "owner%40example.org",
                                &format!("{newline}Cookie: id=[REDACTED]; "),
                            )
                            .mark("COOKIE", "pref=demo", &format!("{newline}Authorization: "))
                            .mark("AUTHORIZATION", "Bearer example-1234", newline),
                    );
                }
            }
        }
    }
}

// Exercise the guards used to skip unnecessary searches, including every name family and
// the shortest supported token formats. Keep positive and negative examples side by side.
fn check_boundaries(cases: &mut Vec<Case>) {
    for name in [
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "client-secret",
        "secret_key",
        "secretKeyBase",
        "APIKEY",
        "accessKey",
        "access-token",
        "refresh_token",
        "authToken",
        "id_token",
        "token",
        "sessionid",
        "JSESSIONID",
        "PHPSESSID",
        "private_key",
        "dbPassword",
    ] {
        for prefix in ["", "🔑 ", "\\r\\n"] {
            cases.push(
                Case::plain("field_names", &format!("{prefix}{name}="))
                    .mark("SECRET", "f1x", "&page=2"),
            );
            cases.push(Case::plain(
                "near_names",
                &format!("{prefix}{name}_length=163"),
            ));
        }
    }
    for token in ["eyJaaaa.eyJbbbb", "xoxb-1234567890"] {
        cases.push(Case::plain("token_limits", "key ").mark("TOKEN", token, "."));
        cases.push(Case::plain("token_limits", &token[1..]));
        cases.push(Case::plain("token_limits", &token[..token.len() - 1]));
    }
    for header in ["Cookie", "Set-Cookie"] {
        for value in ["'pref'=example; theme=dark", r#"sid="example"; theme=dark"#] {
            cases.push(
                Case::plain("header_quotes", &format!("{header}: ")).mark("COOKIE", value, "\r\n"),
            );
        }
    }
    for newline in ["\n", "\r\n", "\r"] {
        cases.push(
            Case::plain("host_lines", &format!("See{newline}hosts/")).mark(
                "IP_ADDRESS",
                "192.0.2.1",
                "/status",
            ),
        );
        for product in ["Chrome", "Firefox", "Microsoft-IIS"] {
            cases.push(Case::plain(
                "product_lines",
                &format!("Notice{newline}{product}/120.0.1.4"),
            ));
            cases.push(
                Case::plain("host_lines", &format!("Notice{newline}/api/{product}/")).mark(
                    "IP_ADDRESS",
                    "192.0.2.5",
                    "/",
                ),
            );
        }
    }
    for (name, kind) in [
        ("Authorization", "AUTHORIZATION"),
        ("Proxy-Authorization", "AUTHORIZATION"),
        ("Cookie", "COOKIE"),
        ("Set-Cookie", "COOKIE"),
        ("password", "SECRET"),
    ] {
        for value in [
            r#"one\"two three"#,
            r#"one\\two\\"#,
            r#"one\ntwo"#,
            r#"one\\next"#,
        ] {
            cases.push(
                Case::plain("json_escapes", &format!("{{\"{name}\":\"")).mark(
                    kind,
                    value,
                    "\", \"public\":true}",
                ),
            );
        }
        cases.push(
            Case::plain("json_escapes", &format!(r#"{{\"{name}\":\""#)).mark(
                kind,
                r#"one\\\"two three"#,
                r#"\", \"public\":true}"#,
            ),
        );
        for value in ["null", "false", "true"] {
            cases.push(Case::plain("raw_fields", &format!("{name}: ")).mark(kind, value, "\r\n"));
        }
    }
}

// Both versions should highlight exactly the same passages on the timed workloads.
pub fn workloads() -> Vec<Case> {
    vec![
        Case::plain(
            "prose",
            "This note is intended for the project team. Please review the attachment.\n",
        ),
        Case::plain(
            "versions",
            " Chrome/120.0.0.0 WireZap 2.18.0.1 Version: 4.0.0.0 build 3.1.2.8\n",
        ),
        Case::plain("addresses", "Server: ")
            .mark("IP_ADDRESS", "10.2.3.4", ":443 from [")
            .mark("IP_ADDRESS", "2001:db8::23", "] and ")
            .mark("IP_ADDRESS", "192.0.2.17", "\n"),
        Case::plain("structured", "{\"token\":\"")
            .mark("SECRET", "sample_1234", "\", \"owner\":\"")
            .mark("EMAIL", "sam@example.org", "\", \"message\":\"receipt\"}\n"),
        Case::plain("headers", "Cookie: sid=[REDACTED]; ")
            .mark("COOKIE", "theme=dark", "\r\nAuthorization: ")
            .mark("AUTHORIZATION", "Bearer synthetic-1234", "\r\n"),
        Case::plain("long_segments", "1."),
        Case::plain("mixed_separators", "1.:"),
        Case::plain("history", "Contact [REDACTED]. Another spelling is ")
            .after("alex@example.org")
            .mark("REDACTED_FORM", "ALEX%40EXAMPLE.ORG", " in this report.\n"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_count_utf16_units() {
        let case = Case::plain("text", "🔒 ").mark("SECRET", "a🔑b", ".");
        assert_eq!(case.labels(2), ["SECRET:3:7", "SECRET:11:15"]);
        assert_eq!(case.masked, "🔒 [REDACTED].");
    }

    #[test]
    fn every_report_is_distinct_and_its_masked_control_is_present() {
        let cases = corpus();
        let mut seen = std::collections::BTreeMap::new();
        for case in &cases {
            let other = seen.insert((&case.text, case.prior), case.expected.is_empty());
            assert!(other.is_none(), "duplicate report in {}", case.group);
        }
        for case in &cases {
            assert_eq!(
                seen.get(&(&case.masked, case.prior)),
                Some(&true),
                "{}",
                case.group
            );
        }
    }
}
