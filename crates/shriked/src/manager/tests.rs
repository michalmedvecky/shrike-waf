//! Unit tests of change sets, revisions, seeding and file resources.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use shrike_core::{ConfigError, EngineDeps, EngineFactory};

use super::*;
use crate::revision::KEEP;

/// A fresh, empty directory.
pub(crate) fn testdir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "shriked-mgr-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Stands in for the ML engine, which needs a model bundle: kind `ml`,
/// accepts any spec, builds a `noop` instance, counts builds.
struct FakeMl(Arc<AtomicUsize>);

impl EngineFactory for FakeMl {
    fn kind(&self) -> &'static str {
        "ml"
    }
    fn version(&self) -> &'static str {
        "0"
    }
    fn config_schema(&self) -> Value {
        json!({})
    }
    fn build(&self, spec: &Value, deps: &EngineDeps) -> Result<Arc<dyn Engine>, ConfigError> {
        if spec.get("fail").is_some() {
            return Err(ConfigError::single("/fail", "fail requested"));
        }
        self.0.fetch_add(1, Ordering::Relaxed);
        engine_noop::NoopFactory.build(&json!({}), deps)
    }
}

/// `noop`, `rules` and the fake `ml`: the real ML engine needs a model
/// bundle.
fn registry(builds: &Arc<AtomicUsize>) -> Registry {
    let mut r = Registry::new();
    r.register(Arc::new(engine_noop::NoopFactory)).unwrap();
    r.register(Arc::new(engine_rules::RulesFactory)).unwrap();
    r.register(Arc::new(FakeMl(Arc::clone(builds)))).unwrap();
    r
}

struct Env {
    state: PathBuf,
    files: PathBuf,
    builds: Arc<AtomicUsize>,
}

impl Env {
    fn new() -> Env {
        let root = testdir();
        Env {
            state: root.join("state"),
            files: root.join("resources"),
            builds: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn open(&self) -> ConfigManager {
        ConfigManager::open(
            &self.state,
            &self.files,
            registry(&self.builds),
            resource::defaults(),
        )
        .unwrap()
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::create_dir_all(&self.files).unwrap();
        std::fs::write(self.files.join(name), text).unwrap();
    }
}

fn res(v: Value) -> Resource {
    Resource::from_json(v).unwrap()
}

fn names(changes: &[Change]) -> Vec<String> {
    changes
        .iter()
        .map(|c| format!("{:?} {} {}", c.operation, c.kind, c.name))
        .collect()
}

fn mode_of(m: &ConfigManager, policy: &str) -> Value {
    m.get(Kind::Policy, policy).unwrap().0["engines"][0]["mode"].clone()
}

#[test]
fn first_start_seeds_the_defaults_as_revision_1() {
    let env = Env::new();
    let m = env.open();
    assert_eq!(m.revision(), 1);
    let rev = m.get_revision(1).unwrap();
    assert_eq!(rev.cause, Cause::Start);
    assert_eq!(
        names(&rev.changes),
        [
            "Created EngineConfig ml-default",
            "Created EngineConfig rules-default",
            "Created Policy default",
            "Created Site default"
        ]
    );
    assert!(rev.resources.iter().all(|r| r["origin"] == "api"));
    assert!(m.active().load().resolve("any-site").is_some());
    // Restarting changes nothing and creates no revision.
    drop(m);
    let m = env.open();
    assert_eq!(m.revision(), 1);
    assert_eq!(m.revisions().len(), 1);
}

#[test]
fn defaults_that_do_not_build_are_not_seeded() {
    let env = Env::new();
    // The registry has no artifact store: the `ml` default, which uses
    // builtin:general, cannot be built.
    let m = ConfigManager::open(
        &env.state,
        &env.files,
        Registry::builtin(),
        resource::defaults(),
    )
    .unwrap();
    assert_eq!(m.revision(), 0);
    assert!(m.revisions().is_empty());
    assert!(m.active().load().resolve("default").is_none());
}

#[test]
fn switch_to_block_and_roll_back_to_revision_1() {
    let env = Env::new();
    let m = env.open();
    let mut policy = m.get(Kind::Policy, "default").unwrap().0;
    policy["engines"][0]["mode"] = "block".into();
    let r = m.put(res(policy.clone()), false).unwrap();
    assert_eq!(r.revision, 2);
    assert_eq!(names(&r.changes), ["Updated Policy default"]);
    assert_eq!(mode_of(&m, "default"), "block");
    // The same write again is a no-op: no revision.
    let r = m.put(res(policy), false).unwrap();
    assert_eq!((r.revision, r.changes.len()), (2, 0));
    // An exception (as labelling would create), then roll back to 1.
    m.apply(
        vec![res(
            json!({"kind": "Exception", "name": "x1", "site": "default", "configs": ["ml-default"],
                        "match": {"method": "GET"}, "action": "skip_engine"}),
        )],
        Cause::Label,
        false,
    )
    .unwrap();
    assert_eq!(m.revision(), 3);
    let r = m.rollback(1, false).unwrap();
    assert_eq!(r.revision, 4);
    assert_eq!(
        names(&r.changes),
        ["Deleted Exception x1", "Updated Policy default"]
    );
    assert_eq!(mode_of(&m, "default"), "detect");
    let rev = m.get_revision(4).unwrap();
    assert_eq!((rev.cause, rev.source_revision), (Cause::Rollback, Some(1)));
    assert!(matches!(
        m.rollback(99, false),
        Err(WriteError::RevisionNotKept(99))
    ));
}

/// Decision 0019: the default Policy runs the rules engine beside the ML
/// engine in mode detect, and no Policy may put it in mode block.
#[test]
fn rules_engine_runs_in_detect_mode_only() {
    let env = Env::new();
    let m = env.open();
    let policy = m.get(Kind::Policy, "default").unwrap().0;
    assert_eq!(
        policy["engines"],
        json!([{"config": "ml-default", "mode": "detect"},
               {"config": "rules-default", "mode": "detect"}])
    );
    let e = m
        .apply(
            vec![res(
                json!({"kind": "Policy", "name": "default", "engines": [
                {"config": "ml-default", "mode": "block"},
                {"config": "rules-default", "mode": "block"}]}),
            )],
            Cause::Apply,
            false,
        )
        .unwrap_err();
    let WriteError::Invalid(errors) = e else {
        panic!("{e:?}")
    };
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].path, "/resources/0/engines/1/mode");
    assert!(
        errors[0].message.contains("detect only (decision 0019)"),
        "{}",
        errors[0].message
    );
    assert_eq!(m.revision(), 1);
    // Mode off is allowed.
    m.apply(
        vec![res(
            json!({"kind": "Policy", "name": "default", "engines": [
            {"config": "ml-default", "mode": "block"},
            {"config": "rules-default", "mode": "off"}]}),
        )],
        Cause::Apply,
        false,
    )
    .unwrap();
}

#[test]
fn invalid_change_sets_change_nothing() {
    let env = Env::new();
    let m = env.open();
    let before = m.active().load_full();
    let e = m
        .apply(
            vec![
                res(json!({"kind": "Site", "name": "shop", "policy": "strict"})),
                res(json!({"kind": "EngineConfig", "name": "bad", "engine": "ml", "spec": {"fail": 1}})),
                res(json!({"kind": "EngineConfig", "name": "gone", "engine": "modsec"})),
            ],
            Cause::Apply,
            false,
        )
        .unwrap_err();
    let WriteError::Invalid(errors) = e else {
        panic!("{e:?}")
    };
    let paths: Vec<&str> = errors.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/resources/0/policy",
            "/resources/1/spec/fail",
            "/resources/2/engine"
        ]
    );
    assert!(
        errors[2]
            .message
            .contains("not available in this build (available: ml, noop, rules)"),
        "{}",
        errors[2].message
    );
    assert!(Arc::ptr_eq(&before, &m.active().load_full()));
    assert_eq!(m.revision(), 1);
    // Duplicates in one change set.
    let site = json!({"kind": "Site", "name": "shop", "policy": "default"});
    let e = m
        .apply(vec![res(site.clone()), res(site)], Cause::Apply, false)
        .unwrap_err();
    assert!(
        matches!(e, WriteError::Invalid(ref v) if v[0].path == "/resources/1"),
        "{e:?}"
    );
}

#[test]
fn dry_run_validates_without_activating() {
    let env = Env::new();
    let m = env.open();
    let r = m
        .put(
            res(json!({"kind": "Site", "name": "shop", "policy": "default"})),
            true,
        )
        .unwrap();
    assert!(r.dry_run);
    assert_eq!(
        (r.revision, names(&r.changes)),
        (1, vec!["Created Site shop".to_owned()])
    );
    assert!(m.get(Kind::Site, "shop").is_none());
    assert_eq!(m.revisions().len(), 1);
}

#[test]
fn conditional_writes_see_the_current_resource_under_the_lock() {
    let env = Env::new();
    let m = env.open();
    let shop = json!({"kind": "Site", "name": "shop", "policy": "default"});
    // The check sees what get() returns, and None for a missing resource.
    let mut seen = None;
    m.put_if(res(shop.clone()), false, |cur| {
        seen = Some(cur);
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, Some(None));
    let stored = m.get(Kind::Site, "shop").unwrap().0;
    let revision = m.revision();
    // A rejecting check changes nothing.
    let changed = json!({"kind": "Site", "name": "shop", "policy": "default", "deadline_ms": 5});
    let e = m
        .put_if(res(changed), false, |cur| {
            assert_eq!(cur.as_ref(), Some(&stored));
            Err("stale".into())
        })
        .unwrap_err();
    assert_eq!(e, WriteError::PreconditionFailed("stale".into()));
    assert_eq!(m.get(Kind::Site, "shop").unwrap().0, stored);
    let e = m
        .delete_if(Kind::Site, "shop", false, |_| Err("stale".into()))
        .unwrap_err();
    assert_eq!(e, WriteError::PreconditionFailed("stale".into()));
    assert_eq!(m.revision(), revision);
    // A missing resource is NotFound before the check is asked.
    assert!(matches!(
        m.delete_if(Kind::Site, "nope", false, |_| panic!("asked")),
        Err(WriteError::NotFound { .. })
    ));
    m.delete_if(Kind::Site, "shop", false, |cur| {
        assert_eq!(cur, stored);
        Ok(())
    })
    .unwrap();
    assert!(m.get(Kind::Site, "shop").is_none());
}

#[test]
fn delete_checks_references() {
    let env = Env::new();
    let m = env.open();
    let e = m.delete(Kind::Policy, "default", false).unwrap_err();
    assert_eq!(
        e,
        WriteError::InUse {
            kind: Kind::Policy,
            name: "default".into(),
            referrers: vec![(Kind::Site, "default".into())]
        }
    );
    assert_eq!(
        e.to_string(),
        "cannot delete Policy \"default\": used by Site \"default\""
    );
    assert!(matches!(
        m.delete(Kind::Site, "nope", false),
        Err(WriteError::NotFound { .. })
    ));
    let r = m.delete(Kind::Site, "default", false).unwrap();
    assert_eq!(names(&r.changes), ["Deleted Site default"]);
    assert!(m.active().load().resolve("default").is_none());
}

#[test]
fn engine_instances_are_reused_while_their_config_is_unchanged() {
    let env = Env::new();
    let m = env.open();
    assert_eq!(env.builds.load(Ordering::Relaxed), 1);
    m.put(
        res(json!({"kind": "Site", "name": "shop", "policy": "default", "deadline_ms": 50})),
        false,
    )
    .unwrap();
    assert_eq!(env.builds.load(Ordering::Relaxed), 1);
    m.put(
        res(json!({"kind": "EngineConfig", "name": "ml-default", "engine": "ml", "spec": {"sensitivity": "high"}})),
        false,
    )
    .unwrap();
    assert_eq!(env.builds.load(Ordering::Relaxed), 2);
}

#[test]
fn file_resources_are_read_only_and_win_clashes() {
    let env = Env::new();
    env.write(
        "10-site.yaml",
        "kind: Site\nname: shop\npolicy: default\n---\nkind: Site\nname: default\npolicy: default\ndeadline_ms: 30\n",
    );
    let m = env.open();
    let rev = m.get_revision(1).unwrap();
    let origins: Vec<(String, Value)> = rev
        .resources
        .iter()
        .map(|r| (r["name"].as_str().unwrap().to_owned(), r["origin"].clone()))
        .collect();
    assert_eq!(
        origins,
        [
            ("ml-default".to_owned(), json!("api")),
            ("rules-default".to_owned(), json!("api")),
            ("default".to_owned(), json!("api")),
            ("default".to_owned(), json!("file")),
            ("shop".to_owned(), json!("file")),
        ]
    );
    let e = m
        .put(
            res(json!({"kind": "Site", "name": "shop", "policy": "default"})),
            false,
        )
        .unwrap_err();
    assert!(
        matches!(e, WriteError::ReadOnly { ref file, .. } if file.as_ref().unwrap().ends_with("10-site.yaml"))
    );
    assert!(matches!(
        m.delete(Kind::Site, "shop", false),
        Err(WriteError::ReadOnly { .. })
    ));
    let (v, file) = m.get(Kind::Site, "default").unwrap();
    assert_eq!(
        (v["deadline_ms"].clone(), v["origin"].clone()),
        (json!(30), json!("file"))
    );
    assert!(file.is_some());
}

#[test]
fn reload_validates_files_with_lines_and_keeps_running_config() {
    let env = Env::new();
    env.write("a.yaml", "kind: Site\nname: shop\npolicy: default\n");
    let m = env.open();
    assert_eq!(m.revision(), 1);
    env.write(
        "a.yaml",
        "kind: Site\nname: shop\npolicy: default\n---\nkind: Site\nname: blog\npolicy: missing\n",
    );
    let e = m.reload(false).unwrap_err();
    let WriteError::Invalid(errors) = &e else {
        panic!("{e:?}")
    };
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].line, Some(5));
    assert!(
        e.to_string()
            .contains("a.yaml line 5: Site \"blog\" /policy: Policy \"missing\" does not exist"),
        "{e}"
    );
    assert_eq!(m.revision(), 1);
    env.write(
        "a.yaml",
        "kind: Site\nname: shop\npolicy: default\nfail_mod: open\n",
    );
    let e = m.reload(false).unwrap_err().to_string();
    assert!(
        e.contains("a.yaml line 4: /fail_mod: unknown key (did you mean fail_mode?)"),
        "{e}"
    );
    env.write(
        "a.yaml",
        "kind: Site\nname: shop\npolicy: default\nfail_mode: closed\n",
    );
    let r = m.reload(false).unwrap();
    assert_eq!(
        (r.revision, names(&r.changes)),
        (2, vec!["Updated Site shop".to_owned()])
    );
    assert_eq!(m.get_revision(2).unwrap().cause, Cause::Reload);
    // Same files again: nothing changes.
    assert!(m.reload(false).unwrap().changes.is_empty());
    // Duplicates across files.
    env.write("b.yaml", "kind: Site\nname: shop\npolicy: default\n");
    let e = m.reload(false).unwrap_err().to_string();
    assert!(
        e.contains("b.yaml line 1: Site \"shop\" also defined in"),
        "{e}"
    );
}

#[test]
fn restart_with_changed_or_broken_files() {
    let env = Env::new();
    env.write("a.yaml", "kind: Site\nname: shop\npolicy: default\n");
    drop(env.open());
    env.write(
        "a.yaml",
        "kind: Site\nname: shop\npolicy: default\ndeadline_ms: 40\n",
    );
    let m = env.open();
    assert_eq!(m.revision(), 2);
    assert_eq!(m.get_revision(2).unwrap().cause, Cause::Start);
    drop(m);
    // Broken files at start: the newest revision stays active as it was.
    env.write("a.yaml", "kind: Site\nname: shop\npolicy: nowhere\n");
    let m = env.open();
    assert_eq!(m.revision(), 2);
    assert_eq!(m.get(Kind::Site, "shop").unwrap().0["deadline_ms"], 40);
    assert_eq!(
        m.active().load().resolve("shop").unwrap().deadline(),
        Duration::from_millis(40)
    );
    assert_eq!(m.active().load().revision(), 2);
}

#[test]
fn revisions_are_pruned_to_the_last_50() {
    let env = Env::new();
    let m = env.open();
    for i in 0..(KEEP as u32 + 5) {
        m.put(
            res(json!({"kind": "Site", "name": "shop", "policy": "default", "deadline_ms": i + 1})),
            false,
        )
        .unwrap();
    }
    let revs = m.revisions();
    assert_eq!(revs.len(), KEEP);
    assert_eq!(revs[0].revision, KEEP as u64 + 6);
    assert_eq!(revs[KEEP - 1].revision, 7);
    let files = std::fs::read_dir(env.state.join("revisions"))
        .unwrap()
        .count();
    assert_eq!(files, KEEP);
    drop(m);
    let m = env.open();
    assert_eq!(m.revisions().len(), KEEP);
    assert_eq!(m.revision(), KEEP as u64 + 6);
}

#[test]
fn a_corrupt_revision_stops_the_start() {
    let env = Env::new();
    drop(env.open());
    std::fs::write(
        env.state.join("revisions").join(format!("{:020}.json", 1)),
        b"{",
    )
    .unwrap();
    let e = ConfigManager::open(
        &env.state,
        &env.files,
        registry(&env.builds),
        resource::defaults(),
    )
    .unwrap_err();
    assert!(e.contains("is corrupt"), "{e}");
}

/// `shriked --check` (#60 T5-3): validates and builds what a start would
/// activate, and writes nothing: no state directory, no revision.
#[test]
fn check_validates_what_a_start_would_activate_and_writes_nothing() {
    let env = Env::new();
    let check = || {
        ConfigManager::check(
            &env.state,
            &env.files,
            registry(&env.builds),
            resource::defaults(),
        )
    };
    // First start: the defaults with no files.
    assert_eq!(check(), Ok(4));
    assert!(!env.state.exists(), "check created the state directory");
    // A file Site may use the default Policy.
    env.write("a.yaml", "kind: Site\nname: shop\npolicy: default\n");
    assert_eq!(check(), Ok(5));
    // Errors come one per line, with file, line and pointer.
    env.write(
        "a.yaml",
        "kind: Site\nname: shop\npolicy: nowhere\n---\nkind: EngineConfig\nname: x\nengine: ml\nspec: {fail: 1}\n",
    );
    let errors = check().unwrap_err();
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors[1].contains("a.yaml line 5: EngineConfig \"x\" /spec/fail: fail requested"),
        "{errors:?}"
    );
    assert!(
        errors[0]
            .contains("a.yaml line 1: Site \"shop\" /policy: Policy \"nowhere\" does not exist"),
        "{errors:?}"
    );
    env.write(
        "a.yaml",
        "kind: Site\nname: shop\npolicy: default\nfail_mod: open\n",
    );
    assert_eq!(
        check().unwrap_err()[0],
        format!(
            "{} line 4: /fail_mod: unknown key (did you mean fail_mode?)",
            env.files.join("a.yaml").display()
        )
    );
    // Later starts: the api-origin resources of the newest revision, not
    // the defaults. Deleting the default Site through the API is kept.
    env.write("a.yaml", "kind: Site\nname: shop\npolicy: default\n");
    let m = env.open();
    m.delete(Kind::Site, "default", false).unwrap();
    let revision = m.revision();
    drop(m);
    assert_eq!(check(), Ok(4));
    // With a revision that builds, an invalid file is still an error: a
    // reload refuses it, and ExecReload runs the check first.
    env.write("b.yaml", "kind: Site\nname: blog\npolicy: nowhere\n");
    let errors = check().unwrap_err();
    assert!(
        errors[0]
            .contains("b.yaml line 1: Site \"blog\" /policy: Policy \"nowhere\" does not exist"),
        "{errors:?}"
    );
    std::fs::remove_file(env.files.join("b.yaml")).unwrap();
    let m = env.open();
    assert_eq!(m.revision(), revision, "check wrote a revision");
}

/// A state directory `--check` cannot look into is an error, not a silent
/// check against the defaults (an unprivileged user gets EACCES; a parent
/// that is a regular file gives ENOTDIR, which also works as root).
#[test]
fn check_fails_when_the_revisions_cannot_be_read() {
    let env = Env::new();
    std::fs::create_dir_all(env.state.parent().unwrap()).unwrap();
    std::fs::write(&env.state, "not a directory").unwrap();
    let errors = ConfigManager::check(
        &env.state,
        &env.files,
        registry(&env.builds),
        resource::defaults(),
    )
    .unwrap_err();
    let want = format!("cannot read {}: ", env.state.join("revisions").display());
    assert!(errors[0].starts_with(&want), "{errors:?}");
}

#[test]
fn the_reload_hook_sees_every_reload_but_dry_runs_and_other_writes() {
    let env = Env::new();
    env.write("a.yaml", "kind: Site\nname: shop\npolicy: default\n");
    let m = env.open();
    let seen = Arc::new(Mutex::new(Vec::<Result<u64, String>>::new()));
    let log = Arc::clone(&seen);
    assert!(m.on_reload(move |r| {
        let r = r.as_ref().map(|w| w.revision).map_err(ToString::to_string);
        log.lock().unwrap().push(r);
    }));
    assert!(!m.on_reload(|_| {}), "only the first hook is kept");
    let take = || std::mem::take(&mut *seen.lock().unwrap());

    env.write("a.yaml", "kind: Site\nname: shop\npolicy: missing\n");
    assert!(m.reload(false).is_err());
    assert!(m.reload(true).is_err());
    assert_eq!(
        take(),
        [Err(format!(
            "1 error in the change set; nothing was changed: {} line 1: Site \"shop\" /policy: Policy \"missing\" does not exist",
            env.files.join("a.yaml").display()
        ))]
    );
    // A file that does not parse is reported too.
    env.write("a.yaml", "kind: Site\nname: [\n");
    assert!(m.reload(false).is_err());
    assert!(matches!(take().as_slice(), [Err(_)]));
    // Other writes do not re-read the files and leave the status alone.
    m.put(
        res(json!({"kind": "Site", "name": "blog", "policy": "default"})),
        false,
    )
    .unwrap();
    assert!(take().is_empty());
    env.write("a.yaml", "kind: Site\nname: shop\npolicy: default\n");
    let r = m.reload(false).unwrap();
    assert_eq!(take(), [Ok(r.revision)]);
}

fn origin_of(m: &ConfigManager, kind: Kind, name: &str) -> Option<Value> {
    m.get(kind, name).map(|(v, _)| v["origin"].clone())
}

#[test]
fn a_later_start_seeds_the_defaults_that_are_missing() {
    let env = Env::new();
    env.write(
        "a.yaml",
        &format!("kind: Site\nname: shop\npolicy: p\n---\n{}", NOOP_POLICY),
    );
    // First start without the `ml` engine: the defaults cannot be built.
    let mut r = Registry::new();
    r.register(Arc::new(engine_noop::NoopFactory)).unwrap();
    let m = ConfigManager::open(&env.state, &env.files, r, resource::defaults()).unwrap();
    assert_eq!(m.revision(), 1);
    assert!(m.get(Kind::Site, "default").is_none());
    drop(m);
    // Nothing internal to keep: the file has the shape of revision files
    // written before `internal` existed, and loads as one.
    assert!(rev_file(&env, 1).get("internal").is_none());
    // With an engine that builds them, the next start seeds them (#60 K3).
    let m = env.open();
    assert_eq!(m.revision(), 2);
    let rev = m.get_revision(2).unwrap();
    assert_eq!(rev.cause, Cause::Start);
    assert_eq!(
        names(&rev.changes),
        [
            "Created EngineConfig ml-default",
            "Created EngineConfig rules-default",
            "Created Policy default",
            "Created Site default"
        ]
    );
    assert_eq!(origin_of(&m, Kind::Site, "default"), Some(json!("api")));
}

const NOOP_POLICY: &str = "kind: EngineConfig\nname: e\nengine: noop\nspec: {}\n---\nkind: Policy\nname: p\nengines:\n  - {config: e, mode: detect}\n";

#[test]
fn a_default_deleted_through_the_api_stays_deleted() {
    let env = Env::new();
    let m = env.open();
    // A dry run records nothing.
    m.delete(Kind::Site, "default", true).unwrap();
    m.delete(Kind::Site, "default", false).unwrap();
    drop(m);
    let m = env.open();
    assert_eq!(m.revision(), 2);
    assert!(m.get(Kind::Site, "default").is_none());
    // Created again through the API and deleted again: still deleted.
    m.put(
        res(json!({"kind": "Site", "name": "default", "policy": "default"})),
        false,
    )
    .unwrap();
    m.delete(Kind::Site, "default", false).unwrap();
    drop(m);
    let m = env.open();
    assert!(m.get(Kind::Site, "default").is_none());
    assert!(m.get(Kind::Policy, "default").is_some());
}

#[test]
fn a_file_shadows_a_default_which_comes_back_when_the_file_goes() {
    let env = Env::new();
    drop(env.open());
    env.write(
        "p.yaml",
        "kind: Policy\nname: default\nengines:\n  - {config: ml-default, mode: block}\n",
    );
    let m = env.open();
    assert_eq!(origin_of(&m, Kind::Policy, "default"), Some(json!("file")));
    assert_eq!(mode_of(&m, "default"), "block");
    assert_eq!(
        names(&m.get_revision(2).unwrap().changes),
        ["Replaced Policy default"]
    );
    // The shadowed default survives a restart and comes back on reload.
    drop(m);
    let m = env.open();
    assert_eq!(m.revision(), 2);
    std::fs::remove_file(env.files.join("p.yaml")).unwrap();
    let r = m.reload(false).unwrap();
    assert_eq!(names(&r.changes), ["Replaced Policy default"]);
    assert_eq!(origin_of(&m, Kind::Policy, "default"), Some(json!("api")));
    assert_eq!(mode_of(&m, "default"), "detect");
}

fn noop_registry() -> Registry {
    let mut r = Registry::new();
    r.register(Arc::new(engine_noop::NoopFactory)).unwrap();
    r
}

fn rev_path(env: &Env, n: u64) -> PathBuf {
    env.state.join("revisions").join(format!("{n:020}.json"))
}

fn rev_file(env: &Env, n: u64) -> Value {
    serde_json::from_slice(&std::fs::read(rev_path(env, n)).unwrap()).unwrap()
}

fn deadline(m: &ConfigManager, site: &str) -> Option<(Value, Value)> {
    m.get(Kind::Site, site)
        .map(|(v, _)| (v["origin"].clone(), v["deadline_ms"].clone()))
}

fn put_shop(m: &ConfigManager, deadline_ms: u32) {
    m.put(
        res(json!({"kind": "Site", "name": "shop", "policy": "default", "deadline_ms": deadline_ms})),
        false,
    )
    .unwrap();
}

#[test]
fn a_file_shadows_an_api_resource_which_comes_back_when_the_file_goes() {
    let env = Env::new();
    let m = env.open();
    put_shop(&m, 40);
    env.write("s.yaml", "kind: Site\nname: shop\npolicy: default\n");
    m.reload(false).unwrap();
    assert_eq!(origin_of(&m, Kind::Site, "shop"), Some(json!("file")));
    // Read-only while the file defines it.
    assert!(matches!(
        m.delete(Kind::Site, "shop", false),
        Err(WriteError::ReadOnly { .. })
    ));
    // Kept in the revision, not served by the API.
    let file = rev_file(&env, 3);
    assert_eq!(file["internal"]["shadowed"][0]["deadline_ms"], json!(40));
    let api = serde_json::to_value(m.get_revision(3).unwrap()).unwrap();
    assert!(api.get("internal").is_none(), "{api}");
    // Survives a restart; back on reload once the file goes.
    drop(m);
    let m = env.open();
    assert_eq!(m.revision(), 3);
    std::fs::remove_file(env.files.join("s.yaml")).unwrap();
    let r = m.reload(false).unwrap();
    assert_eq!(names(&r.changes), ["Replaced Site shop"]);
    assert_eq!(deadline(&m, "shop"), Some((json!("api"), json!(40))));
    assert!(m.get(Kind::Site, "shop").unwrap().1.is_none());
    assert!(rev_file(&env, 4).get("internal").unwrap()["shadowed"].is_null());
}

#[test]
fn a_file_removed_while_the_daemon_is_down_brings_the_api_resource_back() {
    let env = Env::new();
    let m = env.open();
    put_shop(&m, 40);
    env.write("s.yaml", "kind: Site\nname: shop\npolicy: default\n");
    m.reload(false).unwrap();
    drop(m);
    std::fs::remove_file(env.files.join("s.yaml")).unwrap();
    let m = env.open();
    assert_eq!(m.revision(), 4);
    assert_eq!(
        names(&m.get_revision(4).unwrap().changes),
        ["Replaced Site shop"]
    );
    assert_eq!(deadline(&m, "shop"), Some((json!("api"), json!(40))));
}

#[test]
fn a_rollback_restores_the_shadowed_resources_of_its_revision() {
    let env = Env::new();
    let m = env.open();
    put_shop(&m, 40); // 2
    env.write("s.yaml", "kind: Site\nname: shop\npolicy: default\n");
    m.reload(false).unwrap(); // 3: the file shadows shop 40
    std::fs::remove_file(env.files.join("s.yaml")).unwrap();
    m.reload(false).unwrap(); // 4
    put_shop(&m, 50); // 5
    env.write("s.yaml", "kind: Site\nname: shop\npolicy: default\n");
    m.reload(false).unwrap(); // 6: the file shadows shop 50
    assert_eq!(m.revision(), 6);

    // Only the shadowed resource differs: a revision with no changes.
    let r = m.rollback(3, false).unwrap();
    assert_eq!(r.revision, 7);
    assert!(r.changes.is_empty());
    assert_eq!(
        rev_file(&env, 7)["internal"]["shadowed"][0]["deadline_ms"],
        json!(40)
    );
    std::fs::remove_file(env.files.join("s.yaml")).unwrap();
    m.reload(false).unwrap(); // 8
    assert_eq!(deadline(&m, "shop"), Some((json!("api"), json!(40))));

    // Revision 1 has no shop at all, shadowed or not (C3 rollback): the
    // file's shop does not keep one created later.
    env.write("s.yaml", "kind: Site\nname: shop\npolicy: default\n");
    m.reload(false).unwrap(); // 9
    m.rollback(1, false).unwrap(); // 10
    assert!(rev_file(&env, 10).get("internal").unwrap()["shadowed"].is_null());
    std::fs::remove_file(env.files.join("s.yaml")).unwrap();
    let r = m.reload(false).unwrap();
    assert_eq!(names(&r.changes), ["Deleted Site shop"]);
    assert!(m.get(Kind::Site, "shop").is_none());
}

#[test]
fn dry_runs_write_nothing() {
    let env = Env::new();
    let m = env.open();
    put_shop(&m, 40);
    env.write("s.yaml", "kind: Site\nname: shop\npolicy: default\n");
    let count = || {
        std::fs::read_dir(env.state.join("revisions"))
            .unwrap()
            .count()
    };
    let before = count();
    let r = m.reload(true).unwrap();
    assert_eq!(names(&r.changes), ["Replaced Site shop"]);
    assert_eq!(r.revision, 2);
    m.rollback(1, true).unwrap();
    m.delete(Kind::Site, "default", true).unwrap();
    assert_eq!(count(), before);
    assert_eq!(m.revision(), 2);
    assert_eq!(deadline(&m, "shop"), Some((json!("api"), json!(40))));
    // The real reload shadows shop; a dry-run rollback keeps it shadowed.
    m.reload(false).unwrap();
    m.rollback(1, true).unwrap();
    assert_eq!(count(), before + 1);
    assert_eq!(
        rev_file(&env, 3)["internal"]["shadowed"][0]["deadline_ms"],
        json!(40)
    );
    let state: Vec<_> = std::fs::read_dir(&env.state)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(state, ["revisions"]);
}

#[test]
fn an_api_resource_that_comes_back_invalid_says_it_was_shadowed() {
    let env = Env::new();
    let m = env.open();
    m.put(
        res(json!({"kind": "Policy", "name": "old", "engines": [{"config": "ml-default", "mode": "detect"}]})),
        false,
    )
    .unwrap();
    m.put(
        res(json!({"kind": "Site", "name": "shop", "policy": "old"})),
        false,
    )
    .unwrap();
    env.write("s.yaml", "kind: Site\nname: shop\npolicy: default\n");
    m.reload(false).unwrap();
    // Nothing active uses Policy `old` any more.
    m.delete(Kind::Policy, "old", false).unwrap();
    std::fs::remove_file(env.files.join("s.yaml")).unwrap();
    let Err(WriteError::Invalid(errors)) = m.reload(false) else {
        panic!("reload must fail");
    };
    let file = env.files.join("s.yaml");
    assert_eq!(
        errors[0].to_string(),
        format!(
            "Site \"shop\" /policy: API resource shadowed by {} until now: Policy \"old\" does not exist",
            file.display()
        )
    );
    assert_eq!(origin_of(&m, Kind::Site, "shop"), Some(json!("file")));
}

#[test]
fn a_rollback_that_removes_the_defaults_survives_a_restart() {
    let env = Env::new();
    env.write(
        "a.yaml",
        &format!("{NOOP_POLICY}---\nkind: Site\nname: shop\npolicy: p\n"),
    );
    // Revision 1 without the defaults (no `ml` engine), 2 seeds them.
    drop(
        ConfigManager::open(
            &env.state,
            &env.files,
            noop_registry(),
            resource::defaults(),
        )
        .unwrap(),
    );
    let m = env.open();
    assert_eq!(m.revision(), 2);
    assert!(m.get(Kind::Site, "default").is_some());
    m.rollback(1, false).unwrap();
    assert!(m.get(Kind::Site, "default").is_none());
    drop(m);
    let m = env.open();
    assert_eq!(m.revision(), 3);
    assert!(m.get(Kind::Site, "default").is_none());
    assert!(m.get(Kind::Policy, "default").is_none());
    assert!(m.get(Kind::EngineConfig, "ml-default").is_none());
}

#[test]
fn defaults_a_file_defines_are_not_seeded_the_others_are() {
    let env = Env::new();
    env.write(
        "a.yaml",
        &format!("{NOOP_POLICY}---\nkind: Site\nname: default\npolicy: p\n"),
    );
    let m = env.open();
    assert_eq!(m.revision(), 1);
    assert_eq!(origin_of(&m, Kind::Site, "default"), Some(json!("file")));
    assert_eq!(origin_of(&m, Kind::Policy, "default"), Some(json!("api")));
    assert_eq!(
        origin_of(&m, Kind::EngineConfig, "ml-default"),
        Some(json!("api"))
    );
    // Site `default` was not seeded, so it is not shadowed either.
    assert_eq!(
        rev_file(&env, 1)["internal"]["seeded_defaults"],
        json!([
            {"kind": "EngineConfig", "name": "ml-default"},
            {"kind": "EngineConfig", "name": "rules-default"},
            {"kind": "Policy", "name": "default"}
        ])
    );
    assert!(rev_file(&env, 1)["internal"]["shadowed"].is_null());
    // Once no file defines it, the next start creates it.
    drop(m);
    env.write(
        "a.yaml",
        &format!("{NOOP_POLICY}---\nkind: Site\nname: shop\npolicy: p\n"),
    );
    let m = env.open();
    assert_eq!(m.revision(), 2);
    assert_eq!(origin_of(&m, Kind::Site, "default"), Some(json!("api")));
    assert_eq!(
        rev_file(&env, 2)["internal"]["seeded_defaults"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
}

#[test]
fn a_default_whose_references_are_gone_is_not_seeded() {
    let env = Env::new();
    // A file Policy `default`: EngineConfig `ml-default` and Site `default`
    // are seeded.
    env.write(
        "a.yaml",
        &format!("{NOOP_POLICY}---\nkind: Policy\nname: default\nengines:\n  - {{config: e, mode: detect}}\n"),
    );
    let m = env.open();
    assert_eq!(origin_of(&m, Kind::Site, "default"), Some(json!("api")));
    m.delete(Kind::Site, "default", false).unwrap();
    m.delete(Kind::EngineConfig, "ml-default", false).unwrap();
    drop(m);
    // Policy `default` was never seeded, but it needs `ml-default`, which
    // was deleted: the start leaves it out.
    env.write("a.yaml", NOOP_POLICY);
    let m = env.open();
    assert_eq!(m.revision(), 4);
    assert_eq!(
        names(&m.get_revision(4).unwrap().changes),
        ["Deleted Policy default"]
    );
    assert!(m.get(Kind::Policy, "default").is_none());
    assert!(m.get(Kind::Site, "default").is_none());
}

/// `--check` reads the internal state of the newest revision as a start
/// does: an api resource a file shadows comes back when the file goes,
/// and a corrupt internal state is an error. It writes no revision.
#[test]
fn check_reads_the_shadowed_resources_of_the_newest_revision() {
    let env = Env::new();
    let m = env.open();
    put_shop(&m, 40);
    env.write("s.yaml", "kind: Site\nname: shop\npolicy: default\n");
    m.reload(false).unwrap();
    assert_eq!(m.revision(), 3);
    drop(m);
    let check = || {
        ConfigManager::check(
            &env.state,
            &env.files,
            registry(&env.builds),
            resource::defaults(),
        )
    };
    let files = || {
        std::fs::read_dir(env.state.join("revisions"))
            .unwrap()
            .count()
    };
    let before = files();
    assert_eq!(check(), Ok(5));
    std::fs::remove_file(env.files.join("s.yaml")).unwrap();
    // The shadowed api Site `shop` is back: 4 defaults and shop.
    assert_eq!(check(), Ok(5));
    assert_eq!(files(), before, "check wrote a revision");

    let mut rev = rev_file(&env, 3);
    rev["internal"] = json!({"shadowed": [{"kind": "Site"}]});
    std::fs::write(rev_path(&env, 3), serde_json::to_vec(&rev).unwrap()).unwrap();
    let errors = check().unwrap_err();
    assert!(errors[0].contains("is corrupt"), "{errors:?}");
}

#[test]
fn a_corrupt_internal_state_stops_the_start() {
    let env = Env::new();
    drop(env.open());
    let mut rev = rev_file(&env, 1);
    rev["internal"] = json!({"shadowed": [{"kind": "Site"}]});
    std::fs::write(rev_path(&env, 1), serde_json::to_vec(&rev).unwrap()).unwrap();
    let e = ConfigManager::open(
        &env.state,
        &env.files,
        registry(&env.builds),
        resource::defaults(),
    )
    .unwrap_err();
    assert!(
        e.contains("is corrupt") && e.contains("move it out of the way to start"),
        "{e}"
    );
}

/// Rewrites the resources of revision `n` on disk, as an upgrade that
/// tightens a rule sees them (#170).
fn edit_revision(env: &Env, n: u64, edit: impl Fn(&mut Value)) {
    let mut rev = rev_file(env, n);
    for r in rev["resources"].as_array_mut().unwrap() {
        edit(r);
    }
    std::fs::write(rev_path(env, n), serde_json::to_vec(&rev).unwrap()).unwrap();
}

fn check(env: &Env, registry: Registry) -> Result<usize, Vec<String>> {
    ConfigManager::check(&env.state, &env.files, registry, resource::defaults())
}

/// #170: an invalid resource in the newest revision is left out at start
/// with what depends on it; the other sites stay protected.
#[test]
fn a_start_leaves_out_the_invalid_resources_of_the_newest_revision() {
    let env = Env::new();
    let m = env.open();
    m.apply(
        vec![
            res(json!({"kind": "EngineConfig", "name": "bad", "engine": "ml", "spec": {}})),
            res(json!({"kind": "Policy", "name": "strict", "engines": [{"config": "bad", "mode": "block"}]})),
            res(json!({"kind": "Site", "name": "shop", "policy": "strict"})),
            res(json!({"kind": "Exception", "name": "x", "site": "shop", "configs": ["bad"],
                       "match": {"path": {"kind": "prefix", "value": "/health/"}}, "action": "skip_engine"})),
            res(json!({"kind": "Site", "name": "blog", "policy": "default"})),
            res(json!({"kind": "Exception", "name": "y", "site": "blog", "configs": ["ml-default"],
                       "match": {"path": {"kind": "prefix", "value": "/api/"}}, "action": "skip_engine"})),
        ],
        Cause::Apply,
        false,
    )
    .unwrap();
    drop(m);
    // Two rules tighten: EngineConfig `bad` no longer builds, and
    // Exception `y` takes no field with skip_engine (#169).
    edit_revision(&env, 2, |r| match r["name"].as_str() {
        Some("bad") => r["spec"] = json!({"fail": 1}),
        Some("y") => r["match"]["field"] = json!({"kind": "query", "name": "debug"}),
        _ => {}
    });
    // `--check` fails before the restart and lists what a start leaves out.
    let errors = check(&env, registry(&env.builds)).unwrap_err();
    assert_eq!(errors.len(), 5, "{errors:#?}");
    assert_eq!(errors[0], "EngineConfig \"bad\" /spec/fail: fail requested");
    assert!(errors[1].starts_with("Exception \"y\" /match/field: is not allowed"));
    assert_eq!(
        errors[2..],
        [
            "Exception \"x\": depends on EngineConfig \"bad\", which is left out",
            "Policy \"strict\": depends on EngineConfig \"bad\", which is left out",
            "Site \"shop\": depends on Policy \"strict\", which is left out",
        ]
    );
    let m = env.open();
    assert_eq!(m.revision(), 3);
    let rev = m.get_revision(3).unwrap();
    assert_eq!(rev.cause, Cause::StartRepair);
    assert_eq!(
        names(&rev.changes),
        [
            "Deleted EngineConfig bad",
            "Deleted Exception x",
            "Deleted Exception y",
            "Deleted Policy strict",
            "Deleted Site shop",
        ]
    );
    // The rest is active: the default Site and blog, still inspected.
    let sites = m.active().load();
    assert_eq!(sites.revision(), 3);
    assert!(m.get(Kind::Site, "blog").is_some());
    assert!(m.get(Kind::Site, "default").is_some());
    assert!(m.get(Kind::Site, "shop").is_none());
    assert_eq!(m.sites(), 2);
    // Revision 2 keeps what was left out; the seeded defaults stay recorded.
    let kept = serde_json::to_value(m.get_revision(2).unwrap()).unwrap();
    assert!(
        kept["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "y")
    );
    let seeded = &rev_file(&env, 3)["internal"]["seeded_defaults"];
    assert_eq!(seeded.as_array().unwrap().len(), 4, "{seeded}");
    // The next start and `--check` find nothing more to do.
    drop(m);
    assert_eq!(check(&env, registry(&env.builds)), Ok(5));
    let m = env.open();
    assert_eq!(m.revision(), 3);
    assert_eq!(m.revisions().len(), 3);
}

/// An engine kind that a later build may not have.
struct Extra;

impl EngineFactory for Extra {
    fn kind(&self) -> &'static str {
        "extra"
    }
    fn version(&self) -> &'static str {
        "0"
    }
    fn config_schema(&self) -> Value {
        json!({})
    }
    fn build(&self, _: &Value, deps: &EngineDeps) -> Result<Arc<dyn Engine>, ConfigError> {
        engine_noop::NoopFactory.build(&json!({}), deps)
    }
}

fn open_with(env: &Env, registry: Registry) -> ConfigManager {
    ConfigManager::open(&env.state, &env.files, registry, resource::defaults()).unwrap()
}

/// #170: what a start left out stays in the revision it repaired, and the
/// next start works from that revision: once the engine kind is back in
/// the build, all of it is back. Restarts in between change nothing.
#[test]
fn what_a_start_left_out_comes_back_once_it_builds() {
    let env = Env::new();
    let with_extra = || {
        let mut r = registry(&env.builds);
        r.register(Arc::new(Extra)).unwrap();
        r
    };
    let m = open_with(&env, with_extra());
    m.apply(
        vec![
            res(json!({"kind": "EngineConfig", "name": "e", "engine": "extra", "spec": {}})),
            res(json!({"kind": "Policy", "name": "p", "engines": [{"config": "e", "mode": "block"}]})),
            res(json!({"kind": "Site", "name": "shop", "policy": "p"})),
            res(json!({"kind": "Site", "name": "blog", "policy": "default"})),
        ],
        Cause::Apply,
        false,
    )
    .unwrap();
    drop(m);
    let errors = check(&env, registry(&env.builds)).unwrap_err();
    assert_eq!(errors.len(), 3, "{errors:#?}");
    assert!(
        errors[0].starts_with("EngineConfig \"e\" /engine: engine kind \"extra\" is not available"),
        "{errors:#?}"
    );
    for _ in 0..2 {
        let m = env.open();
        assert_eq!(m.revision(), 3);
        let rev = m.get_revision(3).unwrap();
        assert_eq!(rev.cause, Cause::StartRepair);
        assert_eq!(rev.source_revision, Some(2));
        assert!(m.get(Kind::Site, "shop").is_none());
        assert!(m.get(Kind::Site, "blog").is_some());
        drop(m);
        // Nothing changes at the next start: a warning, not an error.
        assert_eq!(check(&env, registry(&env.builds)), Ok(5));
    }
    assert_eq!(check(&env, with_extra()), Ok(8));
    let m = open_with(&env, with_extra());
    assert_eq!(m.revision(), 4);
    let rev = m.get_revision(4).unwrap();
    assert_eq!(rev.cause, Cause::Start);
    assert_eq!(rev.source_revision, None);
    assert_eq!(
        names(&rev.changes),
        [
            "Created EngineConfig e",
            "Created Policy p",
            "Created Site shop"
        ]
    );
    assert!(m.get(Kind::Site, "shop").is_some());
    assert_eq!(m.sites(), 3);
}

/// An engine kind whose build fails while `down` is set, as when a model
/// file is missing for a while.
struct Flaky(Arc<std::sync::atomic::AtomicBool>);

impl EngineFactory for Flaky {
    fn kind(&self) -> &'static str {
        "flaky"
    }
    fn version(&self) -> &'static str {
        "0"
    }
    fn config_schema(&self) -> Value {
        json!({})
    }
    fn build(&self, _: &Value, deps: &EngineDeps) -> Result<Arc<dyn Engine>, ConfigError> {
        if self.0.load(Ordering::Relaxed) {
            return Err(ConfigError::single("/model", "cannot read the model"));
        }
        engine_noop::NoopFactory.build(&json!({}), deps)
    }
}

/// A Flaky EngineConfig `f` used by Policy `p` and Site `shop`, next to
/// Site `blog`, written while the engine builds; then the engine goes
/// down and the daemon restarts. Returns the switch.
fn flaky_setup(env: &Env) -> (Arc<std::sync::atomic::AtomicBool>, impl Fn() -> Registry) {
    let down = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reg = {
        let (down, builds) = (Arc::clone(&down), Arc::clone(&env.builds));
        move || {
            let mut r = registry(&builds);
            r.register(Arc::new(Flaky(Arc::clone(&down)))).unwrap();
            r
        }
    };
    let m = open_with(env, reg());
    m.apply(
        vec![
            res(json!({"kind": "EngineConfig", "name": "f", "engine": "flaky", "spec": {}})),
            res(json!({"kind": "Policy", "name": "p", "engines": [{"config": "f", "mode": "block"}]})),
            res(json!({"kind": "Site", "name": "shop", "policy": "p"})),
            res(json!({"kind": "Site", "name": "blog", "policy": "default"})),
        ],
        Cause::Apply,
        false,
    )
    .unwrap();
    drop(m);
    down.store(true, Ordering::Relaxed);
    (down, reg)
}

/// #170: an engine that cannot be built at start is left out with what
/// uses it, as possibly transient; the next start with the engine back
/// restores all of it.
#[test]
fn an_engine_that_cannot_be_built_at_start_comes_back_at_the_next_start() {
    let env = Env::new();
    let (down, reg) = flaky_setup(&env);
    let m = open_with(&env, reg());
    assert_eq!(m.revision(), 3);
    let rev = m.get_revision(3).unwrap();
    assert_eq!(
        (rev.cause, rev.source_revision),
        (Cause::StartRepair, Some(2))
    );
    assert_eq!(
        names(&rev.changes),
        [
            "Deleted EngineConfig f",
            "Deleted Policy p",
            "Deleted Site shop"
        ]
    );
    drop(m);
    // The build error is classified as possibly transient.
    {
        let m = open_with(&env, reg());
        let inner = m.lock();
        let base = snapshot_set(inner.revisions.get(2).unwrap()).unwrap();
        let (_, _, dropped) = m.repair(base, &HashMap::new()).unwrap();
        assert!(matches!(dropped[0].reason, Reason::Unbuilt(_)));
        assert!(matches!(dropped[1].reason, Reason::Needs(_)));
    }
    down.store(false, Ordering::Relaxed);
    let m = open_with(&env, reg());
    assert_eq!(m.revision(), 4);
    let rev = m.get_revision(4).unwrap();
    assert_eq!((rev.cause, rev.source_revision), (Cause::Start, None));
    assert_eq!(
        names(&rev.changes),
        [
            "Created EngineConfig f",
            "Created Policy p",
            "Created Site shop"
        ]
    );
    assert_eq!(m.sites(), 3);
}

/// #170: the same through a reload: while the engine is down a reload
/// goes on as usual; once it is back, a reload restores all of it.
#[test]
fn an_engine_that_cannot_be_built_at_start_comes_back_with_a_reload() {
    let env = Env::new();
    let (down, reg) = flaky_setup(&env);
    let m = open_with(&env, reg());
    assert_eq!(m.revision(), 3);
    let r = m.reload(false).unwrap();
    assert_eq!((r.revision, r.changes.len()), (3, 0));
    down.store(false, Ordering::Relaxed);
    let r = m.reload(true).unwrap();
    assert_eq!((r.revision, r.changes.len()), (3, 3));
    let r = m.reload(false).unwrap();
    assert_eq!(r.revision, 4);
    let rev = m.get_revision(4).unwrap();
    assert_eq!((rev.cause, rev.source_revision), (Cause::Reload, None));
    assert_eq!(
        names(&rev.changes),
        [
            "Created EngineConfig f",
            "Created Policy p",
            "Created Site shop"
        ]
    );
    assert_eq!(m.sites(), 3);
    // Once the newest revision is no start repair, a reload is as usual.
    assert_eq!(m.reload(false).unwrap().revision, 4);
}

/// #170: with a transient and a lasting failure, the next start brings
/// back what builds again and keeps leaving out the rest, still against
/// the revision first repaired.
#[test]
fn a_start_brings_back_what_builds_again() {
    let env = Env::new();
    let (down, reg) = flaky_setup(&env);
    // Write an exception while the engine builds, then tighten its rule.
    down.store(false, Ordering::Relaxed);
    let m = open_with(&env, reg());
    m.put(
        res(json!({"kind": "Exception", "name": "y", "site": "blog", "configs": ["ml-default"],
                   "match": {"path": {"kind": "prefix", "value": "/api/"}}, "action": "skip_engine"})),
        false,
    )
    .unwrap();
    let n = m.revision();
    drop(m);
    edit_revision(&env, n, |r| {
        if r["name"] == "y" {
            r["match"]["field"] = json!({"kind": "query", "name": "debug"});
        }
    });
    down.store(true, Ordering::Relaxed);
    let m = open_with(&env, reg());
    assert_eq!(m.revision(), n + 1);
    assert_eq!(m.get_revision(n + 1).unwrap().changes.len(), 4);
    drop(m);
    down.store(false, Ordering::Relaxed);
    let m = open_with(&env, reg());
    assert_eq!(m.revision(), n + 2);
    let rev = m.get_revision(n + 2).unwrap();
    assert_eq!(
        (rev.cause, rev.source_revision),
        (Cause::StartRepair, Some(n))
    );
    assert_eq!(
        names(&rev.changes),
        [
            "Created EngineConfig f",
            "Created Policy p",
            "Created Site shop"
        ]
    );
    assert!(m.get(Kind::Exception, "y").is_none());
}

/// #170: a file resource that depends on an API resource left out is left
/// out too, and comes back with a reload once the API resource is fixed.
/// With invalid files as well, the revision as it is gets repaired.
#[test]
fn file_resources_that_depend_on_what_a_start_left_out() {
    let env = Env::new();
    let m = env.open();
    m.put(
        res(json!({"kind": "Policy", "name": "strict", "engines": [{"config": "ml-default", "mode": "block"}],
                   "block": {"status": 403}})),
        false,
    )
    .unwrap();
    env.write("s.yaml", "kind: Site\nname: shop\npolicy: strict\n");
    m.reload(false).unwrap();
    assert_eq!(m.revision(), 3);
    drop(m);
    edit_revision(&env, 3, |r| {
        if r["name"] == "strict" {
            r["block"]["status"] = json!(200);
        }
    });
    let m = env.open();
    assert_eq!(m.revision(), 4);
    assert_eq!(
        names(&m.get_revision(4).unwrap().changes),
        ["Deleted Policy strict", "Deleted Site shop"]
    );
    m.put(
        res(json!({"kind": "Policy", "name": "strict", "engines": [{"config": "ml-default", "mode": "block"}]})),
        false,
    )
    .unwrap();
    let r = m.reload(false).unwrap();
    assert_eq!(names(&r.changes), ["Created Site shop"]);
    drop(m);
    // Invalid files and an invalid revision: the revision as it is, with
    // the file resources it was written with, is repaired.
    edit_revision(&env, 6, |r| {
        if r["name"] == "strict" {
            r["block"] = json!({"status": 200});
        }
    });
    env.write(
        "s.yaml",
        "kind: Site\nname: shop\npolicy: strict\nfail_mod: open\n",
    );
    let m = env.open();
    assert_eq!(m.revision(), 7);
    assert_eq!(m.get_revision(7).unwrap().cause, Cause::StartRepair);
    assert!(m.get(Kind::Site, "shop").is_none());
    assert!(m.get(Kind::Site, "default").is_some());
}

/// #170: what a start leaves out is found in the revision, not in the
/// files on disk: an API resource whose file dependency is gone from disk
/// is not left out; the revision is repaired as it is instead.
#[test]
fn a_file_gone_from_disk_never_makes_a_start_leave_out_an_api_resource() {
    let env = Env::new();
    let m = env.open();
    env.write(
        "fp.yaml",
        "kind: Policy\nname: fp\nengines:\n  - config: ml-default\n    mode: block\n",
    );
    m.reload(false).unwrap();
    m.apply(
        vec![
            res(json!({"kind": "Policy", "name": "strict", "engines": [{"config": "ml-default", "mode": "block"}],
                       "block": {"status": 403}})),
            res(json!({"kind": "Site", "name": "shop", "policy": "strict"})),
            res(json!({"kind": "Site", "name": "shop2", "policy": "fp"})),
        ],
        Cause::Apply,
        false,
    )
    .unwrap();
    let n = m.revision();
    drop(m);
    edit_revision(&env, n, |r| {
        if r["name"] == "strict" {
            r["block"]["status"] = json!(200);
        }
    });
    std::fs::remove_file(env.files.join("fp.yaml")).unwrap();
    // `--check` repairs the revision as it is too.
    let errors = check(&env, registry(&env.builds)).unwrap_err();
    assert_eq!(errors.len(), 2, "{errors:#?}");
    assert_eq!(
        errors[1],
        "Site \"shop\": depends on Policy \"strict\", which is left out"
    );
    let m = env.open();
    assert_eq!(m.revision(), n + 1);
    let rev = m.get_revision(n + 1).unwrap();
    assert_eq!(
        (rev.cause, rev.source_revision),
        (Cause::StartRepair, Some(n))
    );
    assert_eq!(
        names(&rev.changes),
        ["Deleted Policy strict", "Deleted Site shop"]
    );
    assert!(m.get(Kind::Site, "shop2").is_some());
    assert!(m.get(Kind::Policy, "fp").is_some());
}

/// #170: a file resource left out takes the API resource it shadowed with
/// it; that one is reported as left out too, and the revision repaired
/// keeps it.
#[test]
fn a_start_reports_the_api_resource_a_file_resource_left_out_shadowed() {
    let env = Env::new();
    let m = env.open();
    m.apply(
        vec![
            res(json!({"kind": "Policy", "name": "strict", "engines": [{"config": "ml-default", "mode": "block"}],
                       "block": {"status": 403}})),
            res(json!({"kind": "Site", "name": "shop", "policy": "default"})),
        ],
        Cause::Apply,
        false,
    )
    .unwrap();
    env.write("s.yaml", "kind: Site\nname: shop\npolicy: strict\n");
    m.reload(false).unwrap();
    let n = m.revision();
    drop(m);
    edit_revision(&env, n, |r| {
        if r["name"] == "strict" {
            r["block"]["status"] = json!(200);
        }
    });
    let m = env.open();
    {
        let inner = m.lock();
        let rec = inner.revisions.get(n).unwrap();
        let snapshot = snapshot_set(rec).unwrap();
        let api = api_resources(&snapshot);
        let files = read_files(&env.files).unwrap();
        let ((_, _, dropped), from_files) = m
            .repair_start(snapshot, &api, &[], Some(files), &HashMap::new())
            .unwrap();
        assert!(from_files);
        let got: Vec<String> = dropped.iter().flat_map(Dropped::lines).collect();
        assert_eq!(
            got[1..],
            [
                "Site \"shop\": depends on Policy \"strict\", which is left out",
                "Site \"shop\" (API): the file resource that shadows it is left out",
            ]
        );
    }
    assert_eq!(m.revision(), n + 1);
    assert!(m.get(Kind::Site, "shop").is_none());
    assert!(rev_file(&env, n + 1)["internal"]["shadowed"].is_null());
    assert_eq!(rev_file(&env, n)["internal"]["shadowed"][0]["name"], "shop");
}

/// #170: when neither the files on disk nor the revision as it is can be
/// repaired (here an invalid file resource in both), nothing is active
/// and every request is allowed (fail open).
#[test]
fn a_start_that_cannot_repair_fails_open() {
    let env = Env::new();
    let m = env.open();
    m.put(
        res(json!({"kind": "Policy", "name": "strict", "engines": [{"config": "ml-default", "mode": "block"}],
                   "block": {"status": 403}})),
        false,
    )
    .unwrap();
    env.write(
        "fp.yaml",
        "kind: Policy\nname: fp\nengines:\n  - config: ml-default\n    mode: block\nblock:\n  status: 403\n",
    );
    m.reload(false).unwrap();
    let n = m.revision();
    drop(m);
    edit_revision(&env, n, |r| {
        if r["kind"] == "Policy" && r["name"] != "default" {
            r["block"]["status"] = json!(200);
        }
    });
    env.write("fp.yaml", "kind: Policy\nname: fp\nengines: [\n");
    let m = env.open();
    assert_eq!(m.revision(), 0);
    assert_eq!(m.sites(), 0);
    assert_eq!(m.active().load().revision(), 0);
    assert_eq!(m.revisions().len(), n as usize);
}

/// Delivers `resources` (all from config set `prod`).
fn deliver(m: &ConfigManager, resources: &[Value]) -> Delivered {
    let cp = CpSource {
        url: "https://cp.example".into(),
        config_set: "prod".into(),
    };
    let list = resources
        .iter()
        .map(|v| (res(v.clone()), cp.clone()))
        .collect();
    m.deliver(list, |_| Ok(())).unwrap()
}

fn origin_and_policy(m: &ConfigManager, name: &str) -> (Value, Value) {
    let (v, _) = m.get(Kind::Site, name).unwrap();
    (v["origin"].clone(), v["policy"].clone())
}

/// C10 "Unassigned, unreachable, detached" rule 2: detach adopts the
/// delivered resources as api resources in one revision with cause
/// `detach`, replacing the api resource a delivery shadowed (an earlier
/// revision keeps it); a second detach and a restart change nothing; the
/// next delivery shadows the adopted resources again, and they come back
/// when it no longer defines their names.
#[test]
fn detach_adopts_delivered_resources() {
    let env = Env::new();
    let m = env.open();
    assert!(m.detach().unwrap().is_none(), "nothing delivered");
    m.apply(
        vec![
            res(json!({"kind": "EngineConfig", "name": "pass", "engine": "noop", "spec": {"verdict": "pass"}})),
            res(json!({"kind": "Policy", "name": "local", "engines": [{"config": "pass", "mode": "block"}]})),
            res(json!({"kind": "Site", "name": "shop", "policy": "local"})),
        ],
        Cause::Apply,
        false,
    )
    .unwrap();
    let d = deliver(
        &m,
        &[
            json!({"kind": "EngineConfig", "name": "blocker", "engine": "noop", "spec": {"verdict": "block"}}),
            json!({"kind": "Policy", "name": "strict", "engines": [{"config": "blocker", "mode": "block"}]}),
            json!({"kind": "Site", "name": "shop", "policy": "strict"}),
        ],
    );
    assert_eq!(d.replaced, [(Kind::Site, "shop".to_owned())]);
    let delivered = m.revision();
    assert_eq!(
        rev_file(&env, delivered)["internal"]["shadowed"][0]["policy"],
        "local"
    );

    let r = m.detach().unwrap().expect("a detach revision");
    assert_eq!(r.revision, delivered + 1);
    let rev = m.get_revision(r.revision).unwrap();
    assert_eq!(rev.cause, Cause::Detach);
    assert_eq!(
        names(&rev.changes),
        [
            "Replaced EngineConfig blocker",
            "Replaced Policy strict",
            "Replaced Site shop"
        ]
    );
    assert!(rev.changes.iter().all(|c| c.origin == Some(Origin::Api)));
    // The adopted Site replaced the api one it shadowed; the revision of
    // the delivery still holds that one, for rollback.
    assert_eq!(
        origin_and_policy(&m, "shop"),
        (json!("api"), json!("strict"))
    );
    assert!(rev_file(&env, r.revision)["internal"]["shadowed"].is_null());
    assert_eq!(
        rev_file(&env, delivered)["internal"]["shadowed"][0]["policy"],
        "local"
    );
    assert!(m.delivered().is_empty());
    // Adopted resources are writable like any api resource.
    m.put(res(json!({"kind": "Policy", "name": "strict", "engines": [{"config": "blocker", "mode": "detect"}]})), false)
        .unwrap();
    let n = m.revision();

    // Again, and after a restart: nothing to adopt, no new revision.
    assert!(m.detach().unwrap().is_none());
    drop(m);
    let m = env.open();
    assert_eq!(m.revision(), n);
    assert!(m.detach().unwrap().is_none());
    assert_eq!(m.revision(), n);
    assert_eq!(ConfigManager::delivered_at_start(&env.state).unwrap(), 0);

    // Re-attached: the next delivery shadows the adopted Site again; an
    // empty one brings it back.
    let d = deliver(
        &m,
        &[json!({"kind": "Site", "name": "shop", "policy": "default"})],
    );
    assert_eq!(d.replaced, [(Kind::Site, "shop".to_owned())]);
    assert_eq!(
        origin_and_policy(&m, "shop"),
        (json!("control_plane"), json!("default"))
    );
    assert_eq!(ConfigManager::delivered_at_start(&env.state).unwrap(), 1);
    deliver(&m, &[]);
    assert_eq!(
        origin_and_policy(&m, "shop"),
        (json!("api"), json!("strict"))
    );
}

/// #170 then detach: the delivered resources a start repair left out are
/// not adopted; the detach names them with the revision that keeps them,
/// since no later start works from that revision again.
#[test]
fn detach_after_a_start_repair_names_the_delivered_resources_left_out() {
    let env = Env::new();
    let (down, reg) = flaky_setup(&env);
    down.store(false, Ordering::Relaxed);
    let m = open_with(&env, reg());
    deliver(
        &m,
        &[
            json!({"kind": "EngineConfig", "name": "g", "engine": "flaky", "spec": {}}),
            json!({"kind": "Policy", "name": "q", "engines": [{"config": "g", "mode": "block"}]}),
            json!({"kind": "Site", "name": "cp-shop", "policy": "q"}),
            json!({"kind": "Site", "name": "cp-news", "policy": "default"}),
        ],
    );
    let delivered = m.revision();
    drop(m);
    down.store(true, Ordering::Relaxed);
    let m = open_with(&env, reg());
    let repair = m.get_revision(m.revision()).unwrap();
    assert_eq!(
        (repair.cause, repair.source_revision),
        (Cause::StartRepair, Some(delivered))
    );
    assert_eq!(m.delivered(), [(Kind::Site, "cp-news".to_owned())]);
    let active: BTreeSet<Key> = m.delivered().into_iter().collect();
    assert_eq!(
        left_out_delivered(&m.lock().revisions, &active).unwrap(),
        Some((
            delivered,
            vec![
                (Kind::EngineConfig, "g".to_owned()),
                (Kind::Policy, "q".to_owned()),
                (Kind::Site, "cp-shop".to_owned()),
            ]
        ))
    );

    let r = m.detach().unwrap().expect("a detach revision");
    assert_eq!(m.get_revision(r.revision).unwrap().cause, Cause::Detach);
    assert_eq!(
        origin_and_policy(&m, "cp-news"),
        (json!("api"), json!("default"))
    );
    // The detach is the newest revision now: nothing is reported again,
    // and a start (engine back) no longer brings the left-out ones back.
    assert_eq!(
        left_out_delivered(&m.lock().revisions, &BTreeSet::new()).unwrap(),
        None
    );
    drop(m);
    down.store(false, Ordering::Relaxed);
    let m = open_with(&env, reg());
    assert!(m.get(Kind::Site, "cp-shop").is_none());
}
