use std::time::Instant;

use shrike_core::{Bytes, FieldRef};

use super::*;

fn field(kind: LocationKind, name: &str, decoded: &str) -> Field {
    Field {
        kind,
        name: Bytes::copy_from_slice(name.as_bytes()),
        raw: Bytes::copy_from_slice(decoded.as_bytes()),
        decoded: Bytes::copy_from_slice(decoded.as_bytes()),
    }
}

/// A parameter as the normaliser writes it: its name field, then its value.
fn param(name_kind: LocationKind, kind: LocationKind, name: &str, value: &str) -> [Field; 2] {
    [field(name_kind, name, name), field(kind, name, value)]
}

fn query(name: &str, value: &str) -> [Field; 2] {
    param(LocationKind::QueryName, LocationKind::Query, name, value)
}

fn hits(fields: &[Field]) -> Vec<(Rule, LocationKind, String, Range<usize>)> {
    let cx = EngineCx::new(Instant::now(), &[]);
    scan(fields, 0, &cx, None)
        .into_iter()
        .map(|h| {
            let f = &fields[h.field];
            (
                h.rule,
                f.kind,
                String::from_utf8_lossy(&f.name).into_owned(),
                h.range,
            )
        })
        .collect()
}

/// `labels.SCRIPT_FILE`, with the spans Python's `re.search` gives for the
/// same values (computed with the training pipeline's pattern).
#[test]
fn script_extension_is_labels_script_file() {
    for (value, span) in [
        ("shell.php", Some(5..9)),
        ("SHELL.PHP", Some(5..9)),
        ("x.php7", Some(1..6)),
        ("x.php77", None),
        ("x.php:aaa", Some(1..9)),
        ("x.php:", Some(1..6)),
        ("x.php:a-b", None),
        ("x.php\n", Some(1..5)),
        ("x.php\n\n", None),
        ("x.phtml", Some(1..7)),
        ("x.phar", Some(1..6)),
        ("x.jsp", Some(1..5)),
        ("x.jspx", Some(1..6)),
        ("x.asp", Some(1..5)),
        ("x.aspx", Some(1..6)),
        ("x.ashx", Some(1..6)),
        ("x.asmx", Some(1..6)),
        ("x.cfm", Some(1..5)),
        ("x.cfml", Some(1..6)),
        ("x.cgi", Some(1..5)),
        ("x.sh", Some(1..4)),
        ("x.shtml", None),
        ("x.php.jpg", None),
        ("x.jpg", None),
        ("php", None),
        (".php", Some(0..4)),
        ("x.pHp5:Z_9", Some(1..10)),
        ("../../wp-config.php", Some(15..19)),
        ("../../etc/passwd", None),
        ("x.php ", None),
        ("a:b.php", Some(3..7)),
        ("x.php:sh", Some(1..8)),
        ("x.ph", None),
        ("x.sh:1:2", None),
        ("x.php::a", None),
        ("", None),
    ] {
        assert_eq!(script_extension(value.as_bytes()), span, "{value:?}");
    }
}

/// `labels.FILE_NAME`: ASCII case ignored, whole name.
#[test]
fn file_name_parameter_is_labels_file_name() {
    for (name, yes) in [
        ("filename", true),
        ("FileName", true),
        ("file_name", true),
        ("fileName", true),
        ("name", true),
        ("n", true),
        ("N", true),
        ("newname", true),
        ("new_name", true),
        ("targetname", true),
        ("target_name", true),
        ("dest", true),
        ("destination", true),
        ("name\n", true),
        ("dst", false),
        ("filenames", false),
        ("file-name", false),
        ("path", false),
        ("page", false),
        ("", false),
    ] {
        assert_eq!(is_file_name_parameter(name.as_bytes()), yes, "{name:?}");
    }
}

/// R2 flags an uploaded file whose name is a server-side script's, whatever
/// the part is called and whatever the file holds.
#[test]
fn r2_flags_a_script_upload() {
    let fields = [
        field(LocationKind::MultipartName, "upload", "upload"),
        field(LocationKind::MultipartFilename, "upload", "shell.php"),
    ];
    assert_eq!(
        hits(&fields),
        [(
            Rule::ScriptUpload,
            LocationKind::MultipartFilename,
            "upload".to_owned(),
            5..9
        )]
    );
}

/// R2 does not flag an upload of an ordinary file.
#[test]
fn r2_ignores_an_image_upload() {
    let fields = [
        field(LocationKind::MultipartName, "avatar", "avatar"),
        field(LocationKind::MultipartFilename, "avatar", "me.jpg"),
        field(LocationKind::MultipartName, "f", "f"),
        field(LocationKind::MultipartFilename, "f", "shell.php.jpg"),
    ];
    assert_eq!(hits(&fields), []);
}

/// R2 flags a file-name parameter (`filename`, elFinder's `name=x.php:aaa`)
/// whose value is a script's name, in a query, a form, a JSON body or a
/// multipart text part.
#[test]
fn r2_flags_a_script_name_in_a_file_name_parameter() {
    let mut fields = Vec::new();
    fields.extend(query("filename", "x.php"));
    fields.extend(param(
        LocationKind::FormName,
        LocationKind::Form,
        "name",
        "x.php:aaa",
    ));
    fields.extend(param(
        LocationKind::JsonName,
        LocationKind::Json,
        "cmd.target_name",
        "run.sh",
    ));
    // The JSON name is the key, not the path: `cmd.target_name` above has
    // the key `target_name`.
    fields[4] = field(LocationKind::JsonName, "cmd.target_name", "target_name");
    fields.extend(param(
        LocationKind::MultipartName,
        LocationKind::Multipart,
        "newName",
        "x.ASPX",
    ));
    assert_eq!(
        hits(&fields),
        [
            (
                Rule::ScriptUpload,
                LocationKind::Query,
                "filename".to_owned(),
                1..5
            ),
            (
                Rule::ScriptUpload,
                LocationKind::Form,
                "name".to_owned(),
                1..9
            ),
            (
                Rule::ScriptUpload,
                LocationKind::Json,
                "cmd.target_name".to_owned(),
                3..6
            ),
            (
                Rule::ScriptUpload,
                LocationKind::Multipart,
                "newName".to_owned(),
                1..6
            ),
        ]
    );
}

/// R2 reads a script name only in a parameter that names a file: Mutillidae's
/// `page=home.php` is not an upload. Nor is a header or a cookie.
#[test]
fn r2_ignores_a_script_name_in_other_parameters() {
    let mut fields = Vec::new();
    fields.extend(query("page", "home.php"));
    fields.extend(param(
        LocationKind::CookieName,
        LocationKind::Cookie,
        "filename",
        "x.php",
    ));
    fields.push(field(LocationKind::Header, "X-File-Name", "x.php"));
    fields.push(field(LocationKind::Path, "", "/upload/x.php"));
    assert_eq!(hits(&fields), []);
}

/// `dest=http://interact.sh` is not R2 by itself: in a URL, `.sh` ends a host
/// name, not a file name. A URL whose path ends in a script name still is.
#[test]
fn r2_ignores_a_url_without_a_script_path() {
    for value in [
        "http://interact.sh",
        "https://interact.sh/",
        "//interact.sh",
        "http://x.interact.sh:8080?a=b",
        "gopher://evil.sh#x",
    ] {
        assert_eq!(hits(&query("dest", value)), [], "{value:?}");
    }
    assert_eq!(
        hits(&query("dest", "http://evil.test/shell.php")),
        [(
            Rule::ScriptUpload,
            LocationKind::Query,
            "dest".to_owned(),
            22..26
        )]
    );
    // Without a scheme, a host name cannot be told from a file name.
    assert_eq!(hits(&query("dest", "interact.sh")).len(), 1);
}

/// `filename=../../wp-config.php` is R2 because the name ends in a script
/// extension; R2 is not a traversal rule, so `../../etc/passwd` is not R2.
#[test]
fn r2_flags_traversal_only_with_a_script_extension() {
    assert_eq!(
        hits(&query("filename", "../../wp-config.php")),
        [(
            Rule::ScriptUpload,
            LocationKind::Query,
            "filename".to_owned(),
            15..19
        )]
    );
    assert_eq!(hits(&query("filename", "../../etc/passwd")), []);
    assert_eq!(hits(&query("filename", "../../wp-config.php.bak")), []);
}

/// R3 flags a parameter name that is a loader variable, `LD_` or `DYLD_`
/// prefixed or on the fixed list, in a query, form, JSON or multipart body.
#[test]
fn r3_flags_a_loader_variable_name() {
    let mut fields = Vec::new();
    fields.extend(query("LD_DEBUG", "all"));
    fields.extend(param(
        LocationKind::FormName,
        LocationKind::Form,
        "PHPRC",
        "/tmp",
    ));
    fields.extend(param(
        LocationKind::JsonName,
        LocationKind::Json,
        "env.DYLD_INSERT_LIBRARIES",
        "x.dylib",
    ));
    fields[4] = field(
        LocationKind::JsonName,
        "env.DYLD_INSERT_LIBRARIES",
        "DYLD_INSERT_LIBRARIES",
    );
    fields.extend(param(
        LocationKind::MultipartName,
        LocationKind::Multipart,
        "NODE_OPTIONS",
        "--require /tmp/x",
    ));
    assert_eq!(
        hits(&fields),
        [
            (
                Rule::LoaderVariable,
                LocationKind::QueryName,
                "LD_DEBUG".to_owned(),
                0..8
            ),
            (
                Rule::LoaderVariable,
                LocationKind::FormName,
                "PHPRC".to_owned(),
                0..5
            ),
            (
                Rule::LoaderVariable,
                LocationKind::JsonName,
                "env.DYLD_INSERT_LIBRARIES".to_owned(),
                0..21
            ),
            (
                Rule::LoaderVariable,
                LocationKind::MultipartName,
                "NODE_OPTIONS".to_owned(),
                0..12
            ),
        ]
    );
}

/// R3 matches in exact case, leaves ordinary environment names alone, and
/// does not read cookies, headers or values.
#[test]
fn r3_ignores_other_names() {
    for name in [
        "ld_debug",
        "Ld_Preload",
        "phprc",
        "PATH",
        "ENV",
        "HOME",
        "IFS",
        "SHELL",
        "TERM",
        "LD",
        "XLD_DEBUG",
        "PHPRC2",
        "--config",
    ] {
        assert!(!is_loader_variable(name.as_bytes()), "{name:?}");
        assert_eq!(hits(&query(name, "1")), [], "{name:?}");
    }
    let fields = [
        field(LocationKind::CookieName, "LD_PRELOAD", "LD_PRELOAD"),
        field(LocationKind::Header, "LD_PRELOAD", "x"),
        field(LocationKind::QueryName, "env", "env"),
        field(LocationKind::Query, "env", "LD_PRELOAD"),
    ];
    assert_eq!(hits(&fields), []);
}

/// Decision 0019: R3 matches every loader name that `labels.PAYLOAD_NAME`
/// matches, in its upper-case form. PAYLOAD_NAME is
/// `^(?:LD_[A-Z_]+|PHPRC|BASH_ENV|PERL5OPT|PYTHONPATH|NODE_OPTIONS|GCONV_PATH)$|^--?[a-z]`
/// (ASCII case ignored); its argument branch (`-x`, `--opt`) is not part of
/// R3.
#[test]
fn r3_covers_labels_payload_name() {
    for name in [
        "PHPRC",
        "BASH_ENV",
        "PERL5OPT",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "GCONV_PATH",
        "LD_PRELOAD",
        "LD_DEBUG",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_BIND_NOW",
        "LD_A",
        "LD__",
    ] {
        assert!(is_loader_variable(name.as_bytes()), "{name}");
    }
    // Every name of the fixed list, and nothing else that is not prefixed.
    for name in LOADER_NAMES {
        assert!(is_loader_variable(name.as_bytes()), "{name}");
        assert_eq!(name, name.to_ascii_uppercase());
    }
    let mut sorted = LOADER_NAMES.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 28);
}

#[test]
fn excluded_fields_are_skipped() {
    let mut fields = Vec::new();
    fields.extend(query("LD_DEBUG", "all"));
    fields.extend(query("filename", "x.php"));
    let excluded = [
        FieldRef::new(LocationKind::QueryName, &b"LD_DEBUG"[..]).unwrap(),
        FieldRef::new(LocationKind::Query, &b"filename"[..]).unwrap(),
    ];
    let cx = EngineCx::new(Instant::now(), &excluded);
    assert_eq!(scan(&fields, 0, &cx, None), []);
}

#[test]
fn findings_are_capped() {
    let fields: Vec<Field> = (0..100)
        .map(|i| {
            let name = format!("LD_X{i}");
            field(LocationKind::QueryName, &name, &name)
        })
        .collect();
    let cx = EngineCx::new(Instant::now(), &[]);
    let found = scan(&fields, 0, &cx, None);
    assert_eq!(found.len(), MAX_FINDINGS);
    assert_eq!(decision(&fields, &found).findings.len(), MAX_FINDINGS);
}

/// A match is a `block` decision (recorded as `would_block` in mode
/// `detect`) named by the first rule that matched, with one finding per
/// matching field naming the parameter and its kind.
#[test]
fn decision_names_the_rule_and_the_parameter() {
    let mut fields = Vec::new();
    fields.extend(query("filename", "x.php"));
    fields.extend(query("LD_PRELOAD", "/tmp/x.so"));
    let cx = EngineCx::new(Instant::now(), &[]);
    let d = decision(&fields, &scan(&fields, 0, &cx, None));
    assert_eq!(d.verdict, Verdict::Block);
    assert_eq!(d.score, Score::ONE);
    assert_eq!(d.reason.as_str(), "rules.script_upload");
    assert_eq!(d.reason.engine(), KIND);
    let found: Vec<_> = d
        .findings
        .iter()
        .map(|f| (f.class(), f.field().kind(), f.field().name().clone()))
        .collect();
    assert_eq!(
        found,
        [
            (
                "script_upload",
                LocationKind::Query,
                Bytes::from_static(b"filename")
            ),
            (
                "loader_variable",
                LocationKind::QueryName,
                Bytes::from_static(b"LD_PRELOAD")
            ),
        ]
    );
    let pass = decision(&fields, &[]);
    assert_eq!(pass.verdict, Verdict::Pass);
    assert_eq!(pass.reason.as_str(), "rules.pass");
    assert!(pass.findings.is_empty());
}

#[test]
fn reasons_belong_to_the_kind() {
    for r in [REDIRECT_FETCH, SCRIPT_UPLOAD, LOADER_VARIABLE, PASS] {
        assert_eq!(r.engine(), KIND);
    }
    for rule in [Rule::ScriptUpload, Rule::LoaderVariable] {
        assert_eq!(rule.reason().as_str(), format!("rules.{}", rule.class()));
    }
    // R1's classes add the kind of match to the rule's name.
    for (rule, class) in [
        (Rule::RedirectInternal, "redirect_fetch_internal"),
        (Rule::RedirectExternal, "redirect_fetch_external"),
    ] {
        assert_eq!(rule.reason(), REDIRECT_FETCH);
        assert_eq!(rule.class(), class);
    }
}

#[test]
fn config_has_no_settings() {
    assert!(RulesEngine::from_spec(&json!({})).is_ok());
    assert!(RulesEngine::from_spec(&Value::Null).is_ok());
    let err = RulesEngine::from_spec(&json!({"mode": "block", "r3": false})).unwrap_err();
    let mut paths: Vec<&str> = err.issues().iter().map(|i| i.path.as_str()).collect();
    paths.sort_unstable();
    assert_eq!(paths, ["/mode", "/r3"]);
    assert!(RulesEngine::from_spec(&json!([])).is_err());
    let f = RulesFactory;
    assert_eq!(f.kind(), "rules");
    assert!(shrike_core::is_valid_engine_kind(f.kind()));
    assert_eq!(f.config_schema()["additionalProperties"], false);
    assert_eq!(RulesEngine::default().health(), Health::Ready);
}

// --- R1 -----------------------------------------------------------------

/// The vendored list (`third_party/publicsuffix`), as the package installs it.
fn vendored() -> PublicSuffixList {
    psl::read(&vendored_path()).unwrap()
}

fn vendored_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../third_party/publicsuffix/public_suffix_list.dat")
}

/// The vendored list is the pinned file, unmodified (its README records
/// the version; MPL-2.0 file-level terms need it separate and unchanged).
#[test]
fn vendored_list_is_the_pinned_file() {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(vendored_path()).unwrap();
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest,
        "1e517643606d13f3eff2f0b10e76e2617a257784f0737cd1e75e11134b6b52c7"
    );
    let list = vendored();
    assert_eq!(list.version(), Some("2026-12-23_14-22-00_UTC"));
    assert_eq!(
        list.commit(),
        Some("fb7b2f6c14cfb03225337305b59adbc9a0fadc1e")
    );
    assert!(list.len() > 9_000, "{}", list.len());
    assert_eq!(list.registrable_domain("a.shop.co.uk"), Some("shop.co.uk"));
    assert_eq!(
        list.registrable_domain("x.y.github.io"),
        Some("y.github.io")
    );
    assert!(list.is_public_name("shop.example.com"));
    assert!(list.is_public_name("xn--80aswg.xn--p1ai"));
    assert!(!list.is_public_name("shop.test"));
    assert!(!list.is_public_name("intranet.local"));
}

/// R1's hits on `fields` for a request whose `Host` is `host`.
fn r1_hits(list: &PublicSuffixList, host: &str, fields: &[Field]) -> Vec<(Rule, String, String)> {
    let host = r1::Host::parse(host.as_bytes());
    let cx = EngineCx::new(Instant::now(), &[]);
    let input = R1Input {
        psl: list,
        host: host.as_ref(),
    };
    scan(fields, 0, &cx, Some(input))
        .into_iter()
        .filter(|h| h.rule.reason() == REDIRECT_FETCH)
        .map(|h| {
            let f = &fields[h.field];
            (
                h.rule,
                String::from_utf8_lossy(&f.name).into_owned(),
                String::from_utf8_lossy(&f.decoded[h.range]).into_owned(),
            )
        })
        .collect()
}

fn one(list: &PublicSuffixList, host: &str, name: &str, value: &str) -> Option<Rule> {
    let hits = r1_hits(list, host, &query(name, value));
    assert!(hits.len() <= 1, "{hits:?}");
    hits.first().map(|h| h.0)
}

/// From a public `Host`: internal, metadata and non-web-scheme URLs in all
/// 19 names, and other sites in all but `url`.
#[test]
fn r1_from_a_public_host() {
    let l = vendored();
    let host = "www.shop.example.com";
    let internal = Some(Rule::RedirectInternal);
    let external = Some(Rule::RedirectExternal);
    for (name, value, want) in [
        ("next", "http://169.254.169.254/latest/meta-data/", internal),
        ("url", "http://169.254.169.254/latest/meta-data/", internal),
        ("redirect", "http://localhost:8080/admin", internal),
        ("dest", "http://127.1/", internal),
        ("image_url", "http://0x7f000001/", internal),
        ("go", "http://[::1]/", internal),
        ("target", "http://10.0.0.7/", internal),
        (
            "view",
            "http://metadata.google.internal/computeMetadata/v1/",
            internal,
        ),
        ("url", "file:///etc/passwd", internal),
        ("rurl", "gopher://127.0.0.1:6379/_", internal),
        ("return", "javascript:alert(1)", internal),
        // #265: encoded and look-alike internal hosts, also under `url`.
        ("url", "http://127%2e0%2e0%2e1/", internal),
        ("url", "http://%6c%6f%63%61%6c%68%6f%73%74/", internal),
        ("url", "http://ｌｏｃａｌｈｏｓｔ:8080/", internal),
        ("url", "http://169。254。169。254/latest/", internal),
        ("url", "http://ⓜⓔⓣⓐⓓⓐⓣⓐ.google.internal/", internal),
        ("next", "https://ｅｖｉｌ．ｃｏｍ/", external),
        ("next", "https://login%2eexample.com/", None),
        ("url", "http://127%252e0%252e0%252e1/", None),
        ("next", "https://evil.com/", external),
        ("NEXT", "//evil.com", external),
        ("returnTo", "/\\evil.com", external),
        ("returnto", "https://evil.com", external),
        ("redirect_uri", "https://app.partner.io/callback", external),
        ("continue", "http://93.184.216.34/", external),
        // `url` takes other sites: a commenter's website, an oEmbed target.
        ("url", "https://evil.com/", None),
        // The same site: another subdomain of one registrable domain.
        ("next", "https://login.example.com/sso", None),
        ("next", "https://EXAMPLE.com./", None),
        // Not a URL, or not one of the 19 names.
        ("next", "/account/orders", None),
        ("next", "evil.com", None),
        ("next", "mailto:a@example.com", None),
        ("website", "https://evil.com/", None),
        ("page_url", "http://127.0.0.1/", None),
    ] {
        assert_eq!(one(&l, host, name, value), want, "{name}={value}");
    }
    // Registrable domains follow the list: co.uk is a public suffix.
    assert_eq!(
        one(&l, "shop.co.uk", "next", "https://other.co.uk/"),
        external
    );
    assert_eq!(
        one(&l, "shop.co.uk", "next", "https://pay.shop.co.uk/"),
        None
    );
    // A global address is a public Host.
    assert_eq!(
        one(&l, "93.184.216.34", "next", "http://192.168.1.1/"),
        internal
    );
}

/// The lab's `.test` hosts are not public names (`.test` is not in the
/// list), so internal targets are not flagged there; other sites still are.
#[test]
fn r1_from_a_test_host() {
    let l = vendored();
    for host in ["shop.test", "lab.test:8080"] {
        assert_eq!(one(&l, host, "next", "http://127.0.0.1/"), None, "{host}");
        assert_eq!(one(&l, host, "url", "file:///etc/passwd"), None, "{host}");
        assert_eq!(
            one(&l, host, "next", "http://169.254.169.254/"),
            None,
            "{host}"
        );
        assert_eq!(
            one(&l, host, "next", "https://interact.sh/"),
            Some(Rule::RedirectExternal)
        );
        assert_eq!(
            one(&l, host, "next", "http://other.test/"),
            Some(Rule::RedirectExternal)
        );
    }
    // Registrable domains of unlisted suffixes use the list's implicit `*`.
    assert_eq!(one(&l, "shop.test", "next", "http://api.shop.test/"), None);
    assert_eq!(
        one(&l, "lab.test", "next", "http://api.shop.test/"),
        Some(Rule::RedirectExternal)
    );
}

/// Behind a reverse proxy the rule reads the `Host` the connector passes
/// (the proxy's upstream name or address), never `X-Forwarded-Host`: an
/// intranet upstream `Host` is not public, so private targets pass.
#[test]
fn r1_behind_a_reverse_proxy() {
    let l = vendored();
    for host in ["10.0.0.5:8080", "app.internal", "backend", "[fd00::5]:443"] {
        assert_eq!(one(&l, host, "next", "http://10.0.0.9/"), None, "{host}");
        assert_eq!(
            one(&l, host, "next", "http://169.254.169.254/"),
            None,
            "{host}"
        );
        assert_eq!(
            one(&l, host, "next", "https://evil.com/"),
            Some(Rule::RedirectExternal),
            "{host}"
        );
    }
}

/// The name is the last key segment, in every parameter kind R1 reads.
#[test]
fn r1_names_and_kinds() {
    let l = vendored();
    let host = "shop.example.com";
    let value = "https://evil.com/";
    let mut fields = Vec::new();
    fields.extend(param(
        LocationKind::FormName,
        LocationKind::Form,
        "user[redirect]",
        value,
    ));
    fields.extend(param(
        LocationKind::JsonName,
        LocationKind::Json,
        "a.b[0].next",
        value,
    ));
    fields.extend(param(
        LocationKind::MultipartName,
        LocationKind::Multipart,
        "return_to",
        value,
    ));
    fields.extend(query("next[]", value));
    fields.push(field(LocationKind::Header, "Referer", value));
    fields.push(field(LocationKind::Cookie, "next", value));
    let names: Vec<String> = r1_hits(&l, host, &fields)
        .into_iter()
        .map(|h| h.1)
        .collect();
    assert_eq!(
        names,
        ["user[redirect]", "a.b[0].next", "return_to", "next[]"]
    );
}

/// A field can match R2 and R1 at once: two findings.
#[test]
fn r1_and_r2_on_one_field() {
    let l = vendored();
    let fields = query("dest", "https://evil.com/shell.php");
    let host = r1::Host::parse(b"shop.example.com");
    let cx = EngineCx::new(Instant::now(), &[]);
    let rules: Vec<Rule> = scan(
        &fields,
        0,
        &cx,
        Some(R1Input {
            psl: &l,
            host: host.as_ref(),
        }),
    )
    .into_iter()
    .map(|h| h.rule)
    .collect();
    assert_eq!(rules, [Rule::ScriptUpload, Rule::RedirectExternal]);
}

/// Without a `Host` there is no public host and no site to compare.
#[test]
fn r1_without_a_host() {
    let l = vendored();
    let fields = query("next", "https://evil.com/");
    let cx = EngineCx::new(Instant::now(), &[]);
    assert_eq!(
        scan(
            &fields,
            0,
            &cx,
            Some(R1Input {
                psl: &l,
                host: None
            })
        ),
        []
    );
}
