//! CLI entry point: clap parsing plus the T20 run lifecycle (§4).

use std::path::PathBuf;

use clap::{Parser, ValueEnum};

use crate::run;

/// The m2-runner command line (§4).
#[derive(Debug, Clone, Parser)]
pub struct Cli {
    /// Run seed: deterministic key/spec derivation (§4 step 1).
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
    /// NUT validator index. Defaults to 5, not 0: the preferred-initiator rule
    /// is degenerate for trivial keys at index 0 (the NUT is never preferred,
    /// so NUT-initiated N0 checks can never fire). N7 rotates this.
    #[arg(long, default_value_t = 5)]
    pub validator_index: usize,
    /// Base port: validator `i` listens on `base+i`, so the NUT is on
    /// `base+validator_index` and the five emulated validators take the other
    /// five ports in `base ..= base+5`.
    #[arg(long, default_value_t = 40000)]
    pub base_port: u16,
    /// NUT launch preset.
    #[arg(long, value_enum, default_value = "polkajam")]
    pub preset: Preset,
    /// Session directory (the `sessions/<id>` root; layout `{logs,traces,report}`).
    #[arg(long)]
    pub session_dir: PathBuf,
    /// Seconds to wait for the NUT's QUIC port to come up (§4 step 2).
    #[arg(long, default_value_t = 30)]
    pub startup_timeout: u64,
    /// Seconds of JAMNP observation before evaluation (§4 step 4).
    #[arg(long, default_value_t = 60)]
    pub observe_secs: u64,
    /// Comma-separated lane set to grade, e.g. `n0` or `n1,n2`.
    ///
    /// The default is the lanes a run grades unasked: N0, N1 and N2. N3,
    /// N4, N6 and N7 are asked for by name.
    ///
    /// They all have simulated misbehaving nodes now, so the original
    /// reason for holding them back is gone; what keeps them opt-in is
    /// cost and blast radius. N3 and N4 need a work package submitted and
    /// guaranteed, N6 needs a preimage solicited on chain, and each adds
    /// minutes to a run. N7 sends the node streams no conforming peer
    /// would send, and on an N7-only run it kills and restarts the node.
    ///
    /// N5 needs the same as N3 and N4 -- a package driven to availability,
    /// since an auditor owes an announcement only once a report becomes
    /// available -- and is opt-in for that reason rather than because it is
    /// unimplemented. It grades the announce duty from whichever CE 144
    /// shape arrives, and reports the wire divergence in one row of its own
    /// (`findings.md` §32).
    #[arg(long, default_value = "n0,n1,n2", value_parser = LaneSet::parse)]
    pub lanes: LaneSet,
    /// Compare finished runs instead of making one: pass a session
    /// directory per `--compare` and the rows that answered differently are
    /// printed.
    ///
    /// This is the reading half of DESIGN §11 N7's index-rotation row. The
    /// re-running half is this same binary with `--validator-index`, once
    /// per index; each report records the index it ran at, so the
    /// comparison takes it from the file rather than from the caller.
    #[arg(long = "compare", value_name = "SESSION_DIR")]
    pub compare: Vec<std::path::PathBuf>,
    /// Skip NUT launch and connectivity; fabricate a conforming observation
    /// log so the scenario checks pass and the report renders. The
    /// deterministic S4 baseline (no network, no processes).
    #[arg(long)]
    pub dry_run: bool,
}

/// The lanes a run grades.
///
/// A client that implements only part of the surface is graded on the part it
/// implements: without this the report drowns it in failures for lanes it
/// never claimed, which is the difference between *not attempted* and
/// *failed*. The lanes a run does not grade it also does not exercise — N1
/// and N2 both need the ticket plan, and proving it costs the most expensive
/// seconds in the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneSet {
    pub n0: bool,
    pub n1: bool,
    pub n2: bool,
    pub n3: bool,
    pub n4: bool,
    pub n5: bool,
    pub n6: bool,
    pub n7: bool,
}

impl LaneSet {
    /// Parse a comma-separated lane list. Unknown names are an error rather
    /// than an ignored token: a typo that silently grades nothing is worse
    /// than a refused command line.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut set = Self {
            n0: false,
            n1: false,
            n2: false,
            n3: false,
            n4: false,
            n5: false,
            n6: false,
            n7: false,
        };
        for name in raw.split(',').map(str::trim).filter(|n| !n.is_empty()) {
            match name.to_ascii_lowercase().as_str() {
                "n0" => set.n0 = true,
                "n1" => set.n1 = true,
                "n2" => set.n2 = true,
                "n3" => set.n3 = true,
                "n4" => set.n4 = true,
                "n5" => set.n5 = true,
                "n6" => set.n6 = true,
                "n7" => set.n7 = true,
                other => {
                    return Err(format!(
                    "unknown lane {other:?}; implemented lanes are n0, n1, n2, n3, n4, n5, n6, n7"
                ))
                }
            }
        }
        if !(set.n0 || set.n1 || set.n2 || set.n3 || set.n4 || set.n5 || set.n6 || set.n7) {
            return Err("no lanes selected".to_string());
        }
        Ok(set)
    }

    /// Whether the run needs a ticket plan at all. Both ticket lanes read it:
    /// N2 grades what the node did with the tickets, N1 grades whether its
    /// blocks carried them.
    pub fn needs_tickets(&self) -> bool {
        self.n1 || self.n2
    }

    /// Whether the run needs a work package submitted.
    ///
    /// N3 grades what the node does with one, and N4 needs the *result*: the
    /// shards it asks for belong to a bundle the node guaranteed, so a run
    /// that submits nothing gives the node nothing to serve. One submission
    /// feeds both.
    pub fn needs_package(&self) -> bool {
        self.n3 || self.n4 || self.n6
    }

    /// Whether the run drives availability: fetching shards and offering
    /// assurances once the node has published a report of its own.
    pub fn needs_availability(&self) -> bool {
        self.n4
    }

    /// Whether the run publishes a negative judgment of its own
    /// (`simple.md:800-806`).
    ///
    /// N5 only, and behind its own flag for the same reason the
    /// provocations are: telling a node its own honest work is invalid is
    /// something no conforming peer does, and a run grading N3's guaranteeing
    /// has not asked for whatever the node does about it.
    pub fn needs_negative_judgment(&self) -> bool {
        self.n5
    }

    /// Whether the run introduces a preimage as a non-validator.
    ///
    /// N6 needs a package too, and not for the usual reason: its preimage
    /// has to be *solicited on chain* before the node will answer an
    /// announcement, and the only way this harness has to reach the
    /// service's accumulate is a work package the node guarantees and
    /// includes (`simple.md:705-707`, `findings.md` §28's successor).
    pub fn needs_preimage(&self) -> bool {
        self.n6
    }

    /// Whether the run provokes the node with streams it should refuse.
    ///
    /// Only N7, and it is kept behind its own flag rather than run always:
    /// the provocations are the one thing this harness does that a
    /// conforming peer would not, and a node that answers them by closing
    /// the connection takes every other lane's connection down with it
    /// (`findings.md` §30). A run grading N7 has asked for that; a run
    /// grading N0 has not, and would read the fallout as its own defects.
    pub fn needs_provocation(&self) -> bool {
        self.n7
    }

    /// Whether the run kills and restarts the node under test.
    ///
    /// N7 only, **and only when N7 is the lane being graded**. Killing the
    /// node mid-window destroys every other lane's subject: N1 loses the
    /// blocks it was grading, N2's tickets go unanswered, N3's submission
    /// has nobody to submit to. A combined run would report those as node
    /// defects when they are the harness having shot the node.
    ///
    /// The malformed-stream provocations are safe to mix -- they go out on
    /// connections of their own, which `sessions/n0-control` against
    /// `sessions/n7-3-combined` confirms. This one is not, and no
    /// connection-level care can make it so.
    pub fn restarts_the_node(&self) -> bool {
        self.n7 && !(self.n0 || self.n1 || self.n2 || self.n3 || self.n4 || self.n6)
    }
}

/// NUT launch preset (§7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Preset {
    /// Polkajam NUT: `polkajam --chain <spec> run ...` (§7).
    Polkajam,
    /// Docker host-network NUT via the `JAM_M2_*` env contract (§7).
    Docker,
    /// Fake NUT that never opens its QUIC port, so the startup probe times
    /// out: the deterministic no-NUT failure path. `--dry-run` skips spawning
    /// entirely and fabricates the observation log instead.
    Mock,
}

/// Map a run outcome onto a process exit code (§4 step 6): 0 iff every hard
/// check passed and there was no startup failure; 1 on a hard failure or NUT
/// startup failure/timeout; 2 on internal errors.
fn exit_code(all_hard_passed: bool, startup_failed: bool) -> i32 {
    if startup_failed || !all_hard_passed {
        1
    } else {
        0
    }
}

/// Orchestrate a full §4 run and map its outcome to a process exit code.
/// Read each session's report and print the rows that disagree.
///
/// Exit 0 whether or not rows disagreed: a disagreement is a finding to
/// read, not a failed run, and the rotation has no node of its own to
/// grade. A directory that cannot be read is exit 2 — that is the harness
/// failing, and reporting "no disagreements" because a file was missing
/// would be the worst of the available answers.
fn compare_sessions(dirs: &[std::path::PathBuf]) -> i32 {
    let mut runs = Vec::new();
    for dir in dirs {
        let path = dir.join("report").join("report.md");
        let Ok(text) = std::fs::read_to_string(&path) else {
            eprintln!("m2-runner: cannot read {}", path.display());
            return 2;
        };
        match crate::rotation::RunRows::from_report_file(&text) {
            Some(run) => runs.push(run),
            None => {
                eprintln!(
                    "m2-runner: {} has no `- Validator index:` line, so it cannot be compared",
                    path.display()
                );
                return 2;
            }
        }
    }
    print!(
        "{}",
        crate::rotation::describe(&crate::rotation::compare(&runs))
    );
    0
}

pub async fn run(cli: Cli) -> i32 {
    if !cli.compare.is_empty() {
        return compare_sessions(&cli.compare);
    }
    match run::run_once(cli).await {
        Ok(eval) => exit_code(eval.all_hard_passed, false),
        // A run that dies before it can write a report has nowhere else to
        // say why: the session directory holds the node's log and nothing of
        // the harness's own. Exiting silently leaves the operator guessing.
        Err(e @ run::RunError::Startup(_)) => {
            eprintln!("m2-runner: {e}");
            1
        }
        Err(e @ run::RunError::Internal(_)) => {
            eprintln!("m2-runner: {e}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use clap::Parser;
    use m2_scenario::dsl::{Obs, ObsKind, ObsLog};
    use m2_scenario::scenarios::n0;

    use super::{exit_code, run, Cli, LaneSet, Preset};

    /// Unique temp dir under `std::env::temp_dir()`, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "m2_run_{name}_{}_{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            Self(path)
        }

        fn path(&self) -> &PathBuf {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn cli_parses() {
        let cli = Cli::parse_from([
            "m2-runner",
            "--seed",
            "7",
            "--base-port",
            "41000",
            "--session-dir",
            "/tmp/x",
        ]);
        assert_eq!(cli.seed, 7);
        assert_eq!(cli.base_port, 41000);
        assert_eq!(cli.session_dir, PathBuf::from("/tmp/x"));
        assert_eq!(cli.validator_index, 5);
        assert_eq!(cli.startup_timeout, 30);
        assert_eq!(cli.observe_secs, 60);
        assert_eq!(
            cli.lanes,
            LaneSet::parse("n0,n1,n2").expect("default lanes parse")
        );
        assert!(!cli.dry_run);
        assert_eq!(cli.preset, Preset::Polkajam);

        let mock = Cli::parse_from(["m2-runner", "--preset", "mock", "--session-dir", "/tmp/x"]);
        assert_eq!(mock.preset, Preset::Mock);
    }

    #[test]
    fn cli_lanes_and_observe_parse() {
        let cli = Cli::parse_from([
            "m2-runner",
            "--observe-secs",
            "45",
            "--lanes",
            "n1,n2",
            "--session-dir",
            "/tmp/x",
        ]);
        assert_eq!(cli.observe_secs, 45);
        assert!(!cli.lanes.n0);
        assert!(cli.lanes.n1 && cli.lanes.n2);

        let defaults = Cli::parse_from(["m2-runner", "--session-dir", "/tmp/x"]);
        assert_eq!(defaults.observe_secs, 60);
        assert!(defaults.lanes.n0 && defaults.lanes.n1 && defaults.lanes.n2);
    }

    /// A lane name the harness does not implement is refused outright. A run
    /// that quietly grades nothing reads as a clean report.
    #[test]
    fn cli_rejects_an_unknown_or_empty_lane_set() {
        assert!(LaneSet::parse("n0,n9").is_err());
        assert!(LaneSet::parse("").is_err());
        assert!(LaneSet::parse(" , ").is_err());
        assert_eq!(
            LaneSet::parse(" N0 , n2 ").expect("case and spacing are tolerated"),
            LaneSet {
                n0: true,
                n1: false,
                n2: true,
                n3: false,
                n4: false,
                n5: false,
                n6: false,
                n7: false
            }
        );
        // N5 is implemented as of the CE 144 announce lane: receive-only,
        // and reading either revision's announcement shape because the node
        // still sends the one `aa0e2b8` replaced (`findings.md` §32). It is
        // opt-in like N3, N4, N6 and N7, for the same reason -- it needs a
        // work package driven to availability.
        assert!(LaneSet::parse("n5").is_ok(), "N5 is implemented");
        assert!(
            Cli::try_parse_from(["m2-runner", "--lanes", "n5", "--session-dir", "/tmp/x"]).is_ok()
        );
        assert!(LaneSet::parse("n7").is_ok(), "N7 is too");
        assert!(LaneSet::parse("n8").is_err(), "N8 is not a lane");
    }

    /// Only the ticket lanes need a plan, and proving one is the most
    /// expensive thing the run does.
    #[test]
    fn only_the_ticket_lanes_need_a_plan() {
        assert!(!LaneSet::parse("n0").expect("n0 parses").needs_tickets());
        assert!(LaneSet::parse("n0,n1")
            .expect("n0,n1 parses")
            .needs_tickets());
        assert!(LaneSet::parse("n2").expect("n2 parses").needs_tickets());
    }

    #[tokio::test]
    async fn dry_run_renders_report_and_exits_0() {
        let dir = TempDir::new("dry-run");
        let cli = Cli {
            seed: 7,
            validator_index: 0,
            base_port: 41000,
            preset: Preset::Mock,
            session_dir: dir.path().clone(),
            startup_timeout: 30,
            observe_secs: 60,
            lanes: LaneSet::parse("n0,n1,n2").expect("lanes parse"),
            compare: Vec::new(),
            dry_run: true,
        };
        let code = run(cli).await;
        assert_eq!(code, 0);

        let report = dir.path().join("report/report.md");
        let findings = dir.path().join("report/findings.json");
        let bin = dir.path().join("traces/jamnp.bin");
        let json = dir.path().join("traces/jamnp.json");
        assert!(report.exists(), "report.md missing");
        assert!(findings.exists(), "findings.json missing");
        assert!(bin.exists(), "traces/jamnp.bin missing");
        assert!(json.exists(), "traces/jamnp.json missing");

        let md = std::fs::read_to_string(&report).expect("report readable");
        assert!(
            md.contains("HARD PASS"),
            "report must show passing hard checks"
        );
        assert!(
            !md.contains("| FAIL |"),
            "dry-run report must have no failures"
        );
        for check in [
            "tls_cert",
            "alpn",
            "preferred_initiator",
            "endpoint_decoding",
            "builder_slots",
            "up0_handshake",
            "up0_announce",
            "ce128_serve",
            "ce129_serve",
        ] {
            assert!(md.contains(check), "report must cover N0 check {check}");
        }
    }

    #[tokio::test]
    async fn dry_run_deterministic_same_seed() {
        let dir = TempDir::new("det");
        let mk = |dir: &PathBuf| Cli {
            seed: 9,
            validator_index: 0,
            base_port: 41000,
            preset: Preset::Mock,
            session_dir: dir.clone(),
            startup_timeout: 30,
            observe_secs: 60,
            lanes: LaneSet::parse("n0,n1,n2").expect("lanes parse"),
            compare: Vec::new(),
            dry_run: true,
        };
        let cli = mk(dir.path());
        assert_eq!(run(cli).await, 0);

        // Snapshot the first run, rerun into the same session dir, compare.
        let strip_ts = |s: String| -> String {
            s.lines()
                .filter(|l| !l.starts_with("- Timestamp:"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let report = |dir: &PathBuf| {
            strip_ts(std::fs::read_to_string(dir.join("report/report.md")).expect("report"))
        };
        let fa = std::fs::read(dir.path().join("report/findings.json")).expect("findings a");
        let ba = std::fs::read(dir.path().join("traces/jamnp.bin")).expect("trace a");
        let ra = report(dir.path());

        assert_eq!(run(mk(dir.path())).await, 0);

        let fb = std::fs::read(dir.path().join("report/findings.json")).expect("findings b");
        let bb = std::fs::read(dir.path().join("traces/jamnp.bin")).expect("trace b");
        let rb = report(dir.path());
        assert_eq!(
            fa, fb,
            "findings.json must be byte-identical for the same seed"
        );
        assert_eq!(ba, bb, "jamnp.bin must be byte-identical for the same seed");
        // Only the wall-clock timestamp line (report.rs behaviour) may differ.
        assert_eq!(
            ra, rb,
            "report.md must match for the same seed (modulo timestamp)"
        );
    }

    #[tokio::test]
    async fn mock_nut_startup_timeout_exits_1() {
        let dir = TempDir::new("mock-timeout");
        let cli = Cli {
            seed: 1,
            validator_index: 0,
            base_port: 40100,
            preset: Preset::Mock,
            session_dir: dir.path().clone(),
            startup_timeout: 1,
            observe_secs: 60,
            lanes: LaneSet::parse("n0,n1,n2").expect("lanes parse"),
            compare: Vec::new(),
            dry_run: false,
        };
        let code = run(cli).await;
        assert_eq!(
            code, 1,
            "mock NUT never comes up: startup failure must exit 1"
        );
        // The spawned stand-in must be reaped (no orphan process).
    }

    #[tokio::test]
    async fn exit_code_reflects_hard_failure() {
        let dir = TempDir::new("hard-fail");
        // A fabricated observation log missing the `CERT_SAN_OK` observation
        // (N0 contract code 22): `tls_cert_single_san_e_base32` hard-fails.
        let mut log = ObsLog::new();
        let mut t = 0u64;
        let mut push = |kind: ObsKind| {
            log.push(
                t,
                Obs {
                    peer: n0::PEER_1,
                    kind,
                    at_ms: t,
                },
            );
            t += 10;
        };
        push(ObsKind::Accept);
        push(ObsKind::Other(n0::CERT_ED25519));
        push(ObsKind::Other(n0::CERT_KEY_MATCH));
        push(ObsKind::OpenUp0);
        // CERT_SAN_OK deliberately omitted.
        drop(push); // end the closure's borrows so `log` can be read

        let eval = crate::scenario::evaluate(
            &log,
            &crate::scenario::fabricated_run_ctx(&m2_reference::oracle::Oracle::for_tests(), 3)
                .expect("fabricated run ctx builds"),
            LaneSet::parse("n0,n1,n2").expect("lanes parse"),
        );
        assert!(
            !eval.all_hard_passed,
            "missing HARD observation must fail the run"
        );
        assert!(
            eval.outcomes
                .iter()
                .any(|o| o.id.ends_with("tls_cert_single_san_e_base32") && !o.passed && !o.soft),
            "the missing CERT_SAN_OK must surface as a hard FAIL row"
        );

        crate::report::write_report(dir.path(), &eval.outcomes, &eval.findings, 5)
            .expect("report writes");
        let md = std::fs::read_to_string(dir.path().join("report/report.md")).expect("report");
        assert!(md.contains("FAIL"), "report must contain a FAIL row");

        assert_eq!(exit_code(eval.all_hard_passed, false), 1);
    }
}
