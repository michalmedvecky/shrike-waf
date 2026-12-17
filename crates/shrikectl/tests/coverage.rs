//! Every `operationId` of the admin API contract maps to a `shrikectl`
//! command (design section 3, "CI checks coverage"), or is listed as
//! exempt with the reason. A new operation in `openapi.yaml` fails this
//! test until it gets a command or an exemption.

use std::ffi::OsString;

const CONTRACT: &str = include_str!("../../../dev-docs/contracts/admin-api/openapi.yaml");

/// operationId -> the command line that runs it.
const COMMANDS: &[(&str, &str)] = &[
    ("getHealth", "status"),
    ("getStatus", "status"),
    ("listEngines", "engines list"),
    ("getEngineSchema", "engines schema noop"),
    ("listSites", "sites list"),
    ("getSite", "sites show default"),
    ("deleteSite", "sites delete shop"),
    ("listPolicies", "policies list"),
    ("getPolicy", "policies show default"),
    ("deletePolicy", "policies delete edge"),
    ("patchPolicyEngineMode", "policies set-mode block"),
    ("listEngineConfigs", "engine-configs list"),
    ("getEngineConfig", "engine-configs show ml-default"),
    ("deleteEngineConfig", "engine-configs delete ml-strict"),
    ("listExceptions", "exceptions list"),
    ("getException", "exceptions show health-check"),
    ("deleteException", "exceptions delete health-check"),
    ("applyResources", "apply -f site.yaml"),
    ("reloadResources", "reload"),
    ("listRevisions", "revisions list"),
    ("getRevision", "revisions show 1"),
    ("rollbackRevision", "revisions rollback 1"),
    ("listArtifacts", "artifacts list"),
    ("uploadArtifact", "artifacts upload model.bin"),
    ("getArtifact", "artifacts show builtin:general"),
    ("deleteArtifact", "artifacts delete sha256:00"),
    ("listEvents", "events list"),
    ("getEventSummary", "events summary"),
    ("getEvent", "events show 01JDZ3K7Q4R8S6T2V9W5X1Y0AB"),
    (
        "labelEvent",
        "events label 01JDZ3K7Q4R8S6T2V9W5X1Y0AB legit",
    ),
];

/// operationId -> why it has no command of its own.
const EXEMPT: &[(&str, &str)] = &[
    (
        "getMetrics",
        "read by Prometheus or curl (design section 3)",
    ),
    ("putSite", "apply -f (design section 3)"),
    ("putPolicy", "apply -f (design section 3)"),
    ("putEngineConfig", "apply -f (design section 3)"),
    ("putException", "apply -f (design section 3)"),
];

fn operation_ids() -> Vec<&'static str> {
    CONTRACT
        .lines()
        .filter_map(|l| l.trim().strip_prefix("operationId:"))
        .map(str::trim)
        .collect()
}

#[test]
fn every_operation_has_a_command_or_an_exemption() {
    let ids = operation_ids();
    assert!(ids.len() > 30, "{ids:?}");
    let known: Vec<&str> = COMMANDS.iter().chain(EXEMPT).map(|(id, _)| *id).collect();
    let missing: Vec<&&str> = ids.iter().filter(|id| !known.contains(id)).collect();
    assert!(missing.is_empty(), "no shrikectl command for {missing:?}");
    let stale: Vec<&&str> = known.iter().filter(|id| !ids.contains(id)).collect();
    assert!(stale.is_empty(), "not in openapi.yaml: {stale:?}");
}

#[test]
fn every_mapped_command_exists() {
    let host = shrikectl::Host {
        env: Box::new(|_| None),
        config_path: "/nonexistent/shriked.yaml".into(),
    };
    for (id, line) in COMMANDS {
        // `--help` makes clap stop after parsing: exit 0 only for a
        // command that exists, with no daemon needed.
        let args = std::iter::once("shrikectl")
            .chain(line.split_whitespace())
            .chain(["--help"])
            .map(OsString::from);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = shrikectl::run(args, &host, &mut out, &mut err);
        assert_eq!(
            code,
            0,
            "{id}: shrikectl {line}: {}",
            String::from_utf8_lossy(&err)
        );
    }
}

/// `apply -f` builds its request by hand (the generated `ApplyRequest`
/// would rewrite the file), so its path is checked here: it must be the
/// contract's path of `applyResources`, a `POST` with a `dry_run` query.
#[test]
fn the_hand_built_apply_path_is_the_contracts() {
    let lines: Vec<&str> = CONTRACT.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim() == "operationId: applyResources")
        .expect("applyResources in openapi.yaml");
    assert_eq!(lines[at - 1].trim(), "post:");
    assert_eq!(lines[at - 2].trim(), format!("{}:", shrikectl::APPLY_PATH));
    let op_end = lines[at..]
        .iter()
        .position(|l| l.starts_with("  /"))
        .map_or(lines.len(), |n| at + n);
    assert!(
        lines[at..op_end]
            .iter()
            .any(|l| l.trim() == "- $ref: '#/components/parameters/DryRun'"),
        "applyResources takes dry_run"
    );
}
