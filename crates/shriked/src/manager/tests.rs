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

/// `noop` and the fake `ml`: the real ML engine needs a model bundle.
fn registry(builds: &Arc<AtomicUsize>) -> Registry {
    let mut r = Registry::new();
    r.register(Arc::new(engine_noop::NoopFactory)).unwrap();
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
    // No model bundle is shipped yet (W13): the `ml` default, which uses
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
            .contains("not available in this build (available: ml, noop)"),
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
    assert_eq!(check(), Ok(3));
    assert!(!env.state.exists(), "check created the state directory");
    // A file Site may use the default Policy.
    env.write("a.yaml", "kind: Site\nname: shop\npolicy: default\n");
    assert_eq!(check(), Ok(4));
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
    assert_eq!(check(), Ok(3));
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
