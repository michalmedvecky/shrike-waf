//! Resource and write commands against a real daemon: detect to block and
//! back, apply, confirmation, file-origin resources, redaction.

mod daemon;

use std::path::PathBuf;
use std::process::{Command, Stdio};

use daemon::{CANARY, Run, Shriked, run};
use serde_json::Value;

/// Runs with endpoint and token from the environment (human and json).
fn ctl(d: &Shriked, args: &str) -> Run {
    let token = d.token();
    let env = [
        ("SHRIKE_ENDPOINT", d.endpoint.as_str()),
        ("SHRIKE_TOKEN", token.as_str()),
    ];
    run(args, &env, d.dir.join("absent.yaml"))
}

/// Runs `--output redacted`, endpoint and token from the daemon's file.
fn redacted(d: &Shriked, args: &str) -> Run {
    run(&format!("--output redacted {args}"), &[], d.config_file())
}

fn json(r: &Run) -> Value {
    assert_eq!(r.code, 0, "{}", r.err);
    serde_json::from_str(&r.out).unwrap_or_else(|e| panic!("{e}: {}", r.out))
}

fn mode(d: &Shriked) -> String {
    let p = json(&ctl(d, "policies show default --output json"));
    p["engines"][0]["mode"].as_str().unwrap().to_owned()
}

fn file(d: &Shriked, name: &str, text: &str) -> PathBuf {
    let p = d.dir.join(name);
    std::fs::write(&p, text).unwrap();
    p
}

#[test]
fn detect_to_block_and_rollback() {
    let d = Shriked::start();
    assert_eq!(mode(&d), "detect");

    let dry = ctl(&d, "policies set-mode block --dry-run");
    assert_eq!(dry.code, 0, "{}", dry.err);
    assert!(
        dry.out
            .starts_with("Policy default, config e: detect -> block\n"),
        "{}",
        dry.out
    );
    assert!(
        dry.out
            .contains("would change:\n  Policy default updated\n"),
        "{}",
        dry.out
    );
    assert_eq!(mode(&d), "detect");

    let block = ctl(&d, "policies set-mode block --yes");
    assert_eq!(block.code, 0, "{}", block.err);
    assert!(
        block.out.ends_with(
            "revision 2: Policy default updated\nundo: shrikectl revisions rollback 1\n"
        ),
        "{}",
        block.out
    );
    assert_eq!(mode(&d), "block");

    let again = ctl(&d, "policies set-mode block");
    assert_eq!(again.code, 0, "{}", again.err);
    assert_eq!(
        again.out,
        "Policy default, config e: already block\nno change; revision 2 stays active\n"
    );

    let back = ctl(&d, "revisions rollback 1 --yes");
    assert_eq!(back.code, 0, "{}", back.err);
    assert!(
        back.out.starts_with("revision 3: Policy default updated\n"),
        "{}",
        back.out
    );
    assert!(
        back.out.contains("undo: shrikectl revisions rollback 2\n"),
        "{}",
        back.out
    );
    assert_eq!(mode(&d), "detect");

    let list = ctl(&d, "revisions list");
    assert!(list.out.starts_with("REVISION  TIME"), "{}", list.out);
    assert_eq!(list.out.lines().count(), 4, "{}", list.out);
    let show = ctl(&d, "revisions show 3");
    assert!(
        show.out.contains("cause rollback (to revision 1)"),
        "{}",
        show.out
    );
    assert!(
        show.out.contains("---\n# origin: api\nkind: Policy\n"),
        "{}",
        show.out
    );

    let r = json(&redacted(&d, "revisions list"));
    assert_eq!(r["items"][0]["cause"], "rollback");
    assert_eq!(r["redacted"], true);
}

#[test]
fn set_mode_finds_its_target_or_says_how() {
    let two = "kind: EngineConfig\nname: f\nengine: noop\n---\n\
               kind: Policy\nname: two\nengines:\n  - {config: e, mode: detect}\n  - {config: f, mode: detect}\n";
    let d = Shriked::start();
    let f = file(&d, "two.yaml", two);
    let r = ctl(&d, &format!("apply -f {}", f.display()));
    assert_eq!(r.code, 0, "{}", r.err);
    let r = ctl(&d, "policies set-mode block --policy two");
    assert_eq!(r.code, 2);
    assert_eq!(
        r.err,
        "error: Policy \"two\" has 2 engines (e, f); name one with --config\n"
    );
    let r = ctl(&d, "policies set-mode block --policy two --config f --yes");
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out.starts_with("Policy two, config f: detect -> block\n"),
        "{}",
        r.out
    );
    let r = ctl(
        &d,
        "policies set-mode block --policy two --config nope --yes",
    );
    assert_eq!(r.code, 1);
    assert!(r.err.contains("nope"), "{}", r.err);
}

fn binary(d: &Shriked, args: &[&str]) -> std::process::Output {
    let token = d.token();
    Command::new(env!("CARGO_BIN_EXE_shrikectl"))
        .args(args)
        .env_clear()
        .env("SHRIKE_ENDPOINT", &d.endpoint)
        .env("SHRIKE_TOKEN", token)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn without_a_terminal_and_without_yes_nothing_changes_and_exit_is_3() {
    let d = Shriked::start();
    let o = binary(&d, &["policies", "set-mode", "block"]);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("needs confirmation"), "{err}");
    assert!(err.contains("--yes"), "{err}");
    assert_eq!(mode(&d), "detect");

    // json: the preview on stdout, the problem on stderr.
    let o = binary(&d, &["--output", "json", "policies", "set-mode", "off"]);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    let preview: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["changes"][0]["name"], "default");
    let p: Value = serde_json::from_slice(&o.stderr).unwrap();
    assert_eq!(p["type"], "urn:shrike:problem:confirmation-required");
    assert_eq!(mode(&d), "detect");

    // apply that lowers a mode asks; one that adds a site does not.
    let off = file(
        &d,
        "off.yaml",
        "kind: Policy\nname: default\nengines:\n  - {config: e, mode: off}\n",
    );
    let o = binary(&d, &["apply", "-f", off.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert_eq!(mode(&d), "detect");
    let site = file(&d, "site.yaml", "kind: Site\nname: shop\npolicy: default\n");
    let o = binary(&d, &["apply", "-f", site.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.starts_with("revision 2: Site shop created\n"), "{out}");

    // Deleting a site asks; with --yes it is done.
    let o = binary(&d, &["sites", "delete", "shop"]);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    let o = binary(&d, &["sites", "delete", "shop", "--yes"]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("Site shop deleted\nundo: shrikectl revisions rollback 2\n"),
        "{out}"
    );
}

#[test]
fn apply_validates_in_the_daemon_and_round_trips_with_show() {
    let d = Shriked::start();
    // A wrong mode: the daemon's validation, one line per error.
    let bad = file(
        &d,
        "bad.yaml",
        "kind: Policy\nname: p2\nengines:\n  - {config: e, mode: detct}\n",
    );
    let r = ctl(&d, &format!("apply -f {}", bad.display()));
    assert_eq!(r.code, 1, "{}", r.out);
    assert!(r.err.starts_with("error: "), "{}", r.err);
    assert!(r.err.contains("detct"), "{}", r.err);
    // An unknown key reaches the daemon (not dropped by the client).
    let typo = file(
        &d,
        "typo.yaml",
        "kind: Site\nname: s\npolicy: default\nfail_mod: open\n",
    );
    let r = ctl(&d, &format!("apply -f {} --output json", typo.display()));
    assert_eq!(r.code, 1);
    let p: Value = serde_json::from_str(&r.err).unwrap();
    assert_eq!(p["type"], "urn:shrike:problem:validation-failed");
    assert!(r.err.contains("fail_mod"), "{}", r.err);
    // Redacted: the structure stays, the daemon's texts do not.
    let r = redacted(&d, &format!("apply -f {}", typo.display()));
    assert_eq!(r.code, 1);
    let p: Value = serde_json::from_str(&r.err).unwrap();
    assert_eq!(p["type"], "urn:shrike:problem:validation-failed");
    assert_eq!(p["detail"], "{detail}");
    assert_eq!(p["errors"][0]["message"], "{message}");
    // The pointer names the file's own key (decision 0013 allows it).
    assert_eq!(p["errors"][0]["path"], "/resources/0/fail_mod");
    // Not YAML.
    let broken = file(&d, "broken.yaml", "kind: Site\nname: [\n");
    let r = ctl(&d, &format!("apply -f {}", broken.display()));
    assert_eq!(r.code, 1);
    assert!(r.err.contains("broken.yaml line "), "{}", r.err);
    let r = ctl(&d, "apply -f /nonexistent.yaml");
    assert_eq!(r.code, 1);
    assert_eq!(
        r.err,
        "error: cannot read /nonexistent.yaml: no such file\n"
    );
    assert_eq!(mode(&d), "detect");

    // show, then apply -f the same text: nothing changes.
    let shown = ctl(&d, "policies show default");
    assert!(
        shown
            .out
            .starts_with("# origin: api\nkind: Policy\nname: default\n"),
        "{}",
        shown.out
    );
    let mut all = shown.out.clone();
    for (noun, name) in [("sites", "default"), ("engine-configs", "e")] {
        all.push_str("---\n");
        all.push_str(&ctl(&d, &format!("{noun} show {name}")).out);
    }
    let f = file(&d, "all.yaml", &all);
    let r = ctl(&d, &format!("apply -f {}", f.display()));
    assert_eq!(r.out, "no change; revision 1 stays active\n", "{}", r.err);
    let r = ctl(
        &d,
        &format!("apply -f {} --dry-run --output json", f.display()),
    );
    assert_eq!(json(&r)["changes"], serde_json::json!([]));
}

#[test]
fn file_origin_resources_show_their_origin_and_point_to_the_file() {
    let d = Shriked::start_with(&[(
        "edge.yaml",
        "kind: Policy\nname: edge\nengines:\n  - {config: e, mode: block}\n",
    )]);
    let list = ctl(&d, "policies list");
    assert_eq!(list.code, 0, "{}", list.err);
    assert!(
        list.out.starts_with("NAME     ORIGIN  ENGINES\n"),
        "{}",
        list.out
    );
    assert!(
        list.out.contains("\nedge     file    e block\n"),
        "{}",
        list.out
    );

    let r = ctl(&d, "policies delete edge --yes");
    assert_eq!(r.code, 1);
    assert!(r.err.contains("edge.yaml"), "{}", r.err);
    assert!(
        r.err.ends_with("; edit the file, then: shrikectl reload\n"),
        "{}",
        r.err
    );
    let r = redacted(&d, "policies set-mode off --policy edge --yes");
    assert_eq!(r.code, 1);
    let p: Value = serde_json::from_str(&r.err).unwrap();
    assert_eq!(p["type"], "urn:shrike:problem:read-only");
    assert!(!r.err.contains(&d.dir.display().to_string()), "{}", r.err);

    let r = ctl(&d, "reload --dry-run");
    assert_eq!(r.out, "no change; revision 1 stays active\n", "{}", r.err);
    std::fs::write(
        d.dir.join("resources/edge.yaml"),
        "kind: Policy\nname: edge\nengines:\n  - {config: e, mode: detect}\n",
    )
    .unwrap();
    let r = ctl(&d, "reload");
    assert_eq!(
        r.out, "revision 2: Policy edge updated\nundo: revert the files, then: shrikectl reload\n",
        "{}",
        r.err
    );
    std::fs::write(
        d.dir.join("resources/edge.yaml"),
        "kind: Policy\nname: edge\nengines: 3\n",
    )
    .unwrap();
    let r = ctl(&d, "reload");
    assert_eq!(r.code, 1);
    assert!(r.err.contains("edge.yaml line "), "{}", r.err);
}

#[test]
fn exceptions_are_redacted_in_every_view() {
    let d = Shriked::start();
    let x = format!(
        "kind: Exception\nname: fp-1\nsite: default\nconfigs: [e]\naction: exclude_field\n\
         reason: {CANARY}\nmatch:\n  path: {{kind: exact, value: /{CANARY}}}\n  \
         field: {{kind: query, name: {CANARY}}}\n"
    );
    let f = file(&d, "x.yaml", &x);
    let r = ctl(&d, &format!("apply -f {}", f.display()));
    assert_eq!(r.code, 0, "{}", r.err);

    let full = ctl(&d, "exceptions show fp-1");
    assert!(full.out.contains(CANARY), "{}", full.out);
    for args in [
        "exceptions list",
        "exceptions show fp-1",
        "revisions show 2",
        "revisions list",
    ] {
        let r = redacted(&d, args);
        assert_eq!(r.code, 0, "{args}: {}", r.err);
        assert!(!r.out.contains(CANARY), "{args}: {}", r.out);
        assert!(r.out.contains("\"redacted\":true"), "{args}: {}", r.out);
    }
    let v = json(&redacted(&d, "exceptions show fp-1"));
    assert_eq!(v["match"]["path"]["value"], "{path}");
    assert_eq!(v["match"]["field"]["name"], "{name}");
    assert_eq!(v["match"]["field"]["kind"], "query");
    let list = ctl(&d, "exceptions list");
    assert!(
        list.out
            .contains("fp-1  api     default  exclude_field  e\n"),
        "{}",
        list.out
    );

    // Deleting an exception adds inspection back: no question.
    let r = redacted(&d, "exceptions delete fp-1");
    let v = json(&r);
    assert_eq!(v["changes"][0]["operation"], "deleted");
}

#[test]
fn engine_configs_in_use_artifacts_and_schemas() {
    let d = Shriked::start();
    let r = ctl(&d, "engine-configs delete e --yes");
    assert_eq!(r.code, 1);
    assert!(r.err.contains("Policy \"default\""), "{}", r.err);
    let r = ctl(&d, "engine-configs list");
    assert!(
        r.out
            .starts_with("NAME  ORIGIN  ENGINE\ne     api     noop\n"),
        "{}",
        r.out
    );
    let v = json(&redacted(&d, "engine-configs show e"));
    assert_eq!(v["spec"], "{spec}");

    let bin = file(&d, "model.bin", "not a model");
    let up = ctl(&d, &format!("artifacts upload {}", bin.display()));
    assert_eq!(up.code, 0, "{}", up.err);
    let reference = up
        .out
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("ref         "))
        .unwrap()
        .to_owned();
    assert!(reference.starts_with("sha256:"), "{}", up.out);
    let list = ctl(&d, "artifacts list");
    assert!(list.out.contains(&reference), "{}", list.out);
    let s = json(&redacted(&d, "engines schema noop"));
    assert_eq!(s["redacted"], true);
    let r = ctl(&d, "engines schema nope");
    assert_eq!(r.code, 1);
}

/// `artifacts show` and `delete` take a reference with a `:`. The
/// generated client percent-encodes it (`sha256%3A...`) and `shrike-api`
/// matches path segments without decoding them, so the daemon answers
/// 400. Team 3 decodes path segments in shrike-api (issue #176); then
/// this test runs as is.
#[test]
#[ignore = "issue #176: shrike-api does not percent-decode path segments (sha256%3A... is a 400)"]
fn artifacts_show_and_delete() {
    let d = Shriked::start();
    let bin = file(&d, "model.bin", "not a model");
    let up = ctl(&d, &format!("artifacts upload {}", bin.display()));
    assert_eq!(up.code, 0, "{}", up.err);
    let reference = up
        .out
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("ref         "))
        .unwrap()
        .to_owned();
    let r = ctl(&d, &format!("artifacts show {reference}"));
    assert_eq!(r.code, 0, "{}", r.err);
    let show = json(&redacted(&d, &format!("artifacts show {reference}")));
    assert_eq!(show["size_bytes"], 11);
    let del = ctl(&d, &format!("artifacts delete {reference}"));
    assert_eq!(
        del.out,
        format!("artifact {reference} deleted\n"),
        "{}",
        del.err
    );
}
