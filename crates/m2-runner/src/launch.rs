//! NUT launch: command templates, presets and process lifecycle (DESIGN.md §7).

use std::path::{Path, PathBuf};

use thiserror::Error;
use tokio::process::Child;

/// Configuration for a NUT launch: everything the command templates reference.
pub struct LaunchConfig {
    /// Path to the generated spec file in polkajam's native format.
    ///
    /// Only the polkajam preset reads this; a third-party image has no reason
    /// to parse it.
    pub spec_path: PathBuf,
    /// Path to the generated spec file in the M2 standard format
    /// (`spec-m2.json`), which is what the environment contract hands a
    /// third-party node.
    pub m2_spec_path: PathBuf,
    /// Hex of the NUT's 32-byte Ed25519 secret.
    pub ed25519_secret_hex: String,
    /// Hex of the NUT's 32-byte Bandersnatch secret.
    pub bandersnatch_secret_hex: String,
    /// `[::]:<port>` listen address.
    pub listen: String,
    /// `<ipv6>:<port>` public address carried in genesis metadata.
    pub public_addr: String,
    /// Directory holding seed files and node data.
    pub data_path: PathBuf,
    /// NUT log level.
    pub log_level: String,
    /// The node's peer id: `"e"` + base32 of its Ed25519 public key, which
    /// is also the SAN its certificate must carry.
    ///
    /// Derivable from `ed25519_secret_hex` and handed over anyway. A node
    /// holds the secret, so it *can* compute this -- but the first real
    /// image the docker preset met could not, because deriving it in a
    /// container entrypoint means doing base32 over an Ed25519 public key
    /// before the node has started. Passing a value the harness has already
    /// computed costs one variable and saves every implementor the same
    /// derivation; the harness still checks the SAN it gets back, so a node
    /// that ignores this and derives its own is graded exactly as before.
    pub peer_id: String,
}

/// Replaces the DESIGN.md §7 placeholders `{spec} {m2_spec} {ed25519_secret}
/// {bandersnatch_secret} {listen} {public_addr} {data} {log_level}` with `cfg`
/// values. Unknown placeholders are rejected.
///
/// # Errors
/// Returns [`LaunchError::MalformedTemplate`] for an unknown placeholder or a
/// non-UTF-8 path value.
pub fn substitute(template: &str, cfg: &LaunchConfig) -> Result<String, LaunchError> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        rest = &rest[open..];
        let Some(close) = rest.find('}') else {
            return Err(LaunchError::MalformedTemplate(rest.to_string()));
        };
        out.push_str(value_of(&rest[1..close], cfg)?);
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Resolves a single placeholder name to its config value.
fn value_of<'a>(name: &str, cfg: &'a LaunchConfig) -> Result<&'a str, LaunchError> {
    match name {
        "spec" => path_str(&cfg.spec_path),
        "m2_spec" => path_str(&cfg.m2_spec_path),
        "ed25519_secret" => Ok(&cfg.ed25519_secret_hex),
        "bandersnatch_secret" => Ok(&cfg.bandersnatch_secret_hex),
        "listen" => Ok(&cfg.listen),
        "public_addr" => Ok(&cfg.public_addr),
        "data" => path_str(&cfg.data_path),
        "log_level" => Ok(&cfg.log_level),
        "peer_id" => Ok(&cfg.peer_id),
        other => Err(LaunchError::MalformedTemplate(format!(
            "unknown placeholder {{{other}}}"
        ))),
    }
}

/// Renders a path placeholder; a command line cannot carry a non-UTF-8 path.
fn path_str(path: &Path) -> Result<&str, LaunchError> {
    path.to_str().ok_or_else(|| {
        LaunchError::MalformedTemplate(format!(
            "placeholder value is not valid UTF-8: {}",
            path.display()
        ))
    })
}

/// Polkajam preset (DESIGN.md §7): `polkajam --chain <spec> run
/// --key-seed-file <data>/seed.seed --listen-ip <ip> --port <port>
/// --peer-id {peer-id} --external-ip <ip> --mode validator`. `{peer-id}` derives
/// from the NUT public key (not in [`LaunchConfig`]) and is left for the caller.
pub fn preset_polkajam(cfg: &LaunchConfig) -> String {
    let (listen_ip, port) = split_host_port(&cfg.listen);
    let (external_ip, _) = split_host_port(&cfg.public_addr);
    let spec = cfg.spec_path.display();
    let data = cfg.data_path.display();
    format!(
        "polkajam --chain {spec} run --temp --key-seed-file {data}/seed.seed \
         --listen-ip {listen_ip} --port {port} --peer-id {{peer-id}} \
         --external-ip {external_ip} --mode validator"
    )
}

/// The container engine the docker preset drives: `docker` unless
/// `JAM_M2_CONTAINER_ENGINE` says otherwise.
///
/// podman is the reason this is not hard-coded. Its CLI is docker-compatible
/// for everything the preset uses, it is what rootless CI images and several
/// developer machines actually have, and the first run of this preset against
/// a real image was made with it. A harness that could only be driven by one
/// engine would have gone on being untested for want of a daemon.
pub fn container_engine() -> String {
    std::env::var("JAM_M2_CONTAINER_ENGINE").unwrap_or_else(|_| "docker".to_string())
}

/// Extra flags for the engine's `run`, from `JAM_M2_CONTAINER_ARGS`.
///
/// Empty by default, and deliberately opaque: what a node needs from its host
/// is the operator's to say, not this preset's to guess. polkajam is the
/// worked example -- its PVM recompiler asks the kernel for a `userfaultfd`,
/// which docker's default seccomp profile refuses, so grading it under docker
/// wants `--security-opt seccomp=unconfined`. Choosing the interpreter
/// instead would have been the harness quietly slowing the node it is timing.
pub fn container_args() -> String {
    std::env::var("JAM_M2_CONTAINER_ARGS").unwrap_or_default()
}

/// The container name a docker-preset run gives its NUT.
///
/// Deterministic and per-session rather than random, because teardown has to
/// be able to name it without having kept anything: see [`kill`], and the
/// case where the run dies before teardown ever runs.
pub fn docker_container_name(session_dir: &Path) -> String {
    let slug: String = session_dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "session".to_string())
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("m2-nut-{slug}")
}

/// Docker preset (DESIGN.md §7): host network (QUIC is UDP; the NUT must
/// initiate connections under the preferred-initiator rule). Config values are
/// substituted; `{image}` is left for the caller to fill in.
///
/// # What the container can actually see
///
/// The environment contract hands over *paths* -- `JAM_M2_SPEC` and
/// `JAM_M2_DATA_PATH` -- and a path means nothing to a container that cannot
/// reach it. Until 2026-12-09 this preset passed both as bare host paths with
/// no mount behind them, so the only thing a conforming image could do was
/// fail to open its spec. The session directory is now mounted at the same
/// path it has on the host, which keeps the handed-over strings true inside
/// the container and means a third-party image needs no path translation.
///
/// `--rm` and `--name` are teardown, not tidiness. `docker run` is a client:
/// killing it does not stop the container, which would hold the QUIC port
/// past the end of the run and fail the next one with `AddrInUse`. [`kill`]
/// names the container and removes it.
pub fn preset_docker(cfg: &LaunchConfig, container: &str) -> String {
    preset_docker_with(cfg, container, &container_args())
}

/// [`preset_docker`] with the extra flags passed rather than read, so the
/// shape can be asserted without reaching for the environment.
fn preset_docker_with(cfg: &LaunchConfig, container: &str, extra: &str) -> String {
    // `spec-m2.json`, not polkajam's native `spec.json`. The environment
    // contract (§5.3) is the one thing a third-party node is told to parse,
    // and handing it the oracle's internal format asked it to read a file it
    // has no reason to understand. Both are written to the session directory
    // either way, so the interim workaround was to go and find the right one.
    let spec = cfg.m2_spec_path.display();
    let ed25519_secret = &cfg.ed25519_secret_hex;
    let bandersnatch_secret = &cfg.bandersnatch_secret_hex;
    let listen = &cfg.listen;
    let public_addr = &cfg.public_addr;
    let data = cfg.data_path.display();
    let log_level = &cfg.log_level;
    let peer_id = &cfg.peer_id;
    // One mount covering both the spec and the data directory, at the path
    // they already have. `spec-m2.json`, the secrets and the data directory
    // all live under the session directory, so its parent-most common
    // ancestor is the session directory itself.
    let mount = cfg
        .m2_spec_path
        .parent()
        .unwrap_or(&cfg.data_path)
        .display();
    let engine = container_engine();
    // Trailing space only when there is something to separate, so the empty
    // case is byte-for-byte the command this preset has always produced.
    let extra = if extra.is_empty() {
        String::new()
    } else {
        format!("{extra} ")
    };
    format!(
        "{engine} run --rm --name {container} --network host {extra}\
         -v {mount}:{mount} \
         -e JAM_M2=1 \
         -e JAM_M2_SPEC={spec} \
         -e JAM_M2_ED25519_SECRET={ed25519_secret} \
         -e JAM_M2_BANDERSNATCH_SECRET={bandersnatch_secret} \
         -e JAM_M2_LISTEN={listen} \
         -e JAM_M2_PUBLIC_ADDR={public_addr} \
         -e JAM_M2_DATA_PATH={data} \
         -e JAM_M2_LOG_LEVEL={log_level} \
         -e JAM_M2_PEER_ID={peer_id} \
         {{image}}"
    )
}

/// Splits `<host>:<port>` (raw IPv6, port after the last colon) or
/// `[<v6>]:<port>` into `(host, port)`. On a malformed address the missing part
/// is `""`.
fn split_host_port(addr: &str) -> (&str, &str) {
    if let Some(rest) = addr.strip_prefix('[') {
        match rest.find(']') {
            Some(close) => {
                let host = &addr[1..close + 1];
                let port = rest[close + 1..].trim_start_matches(':');
                (host, port)
            }
            None => (addr, ""),
        }
    } else {
        match addr.rsplit_once(':') {
            Some((host, port)) => (host, port),
            None => (addr, ""),
        }
    }
}

/// A running NUT process with its redirected log paths.
pub struct NutProcess {
    pub child: Child,
    pub stdout: PathBuf,
    pub stderr: PathBuf,
    /// Name of the container the NUT runs in, for the docker preset.
    ///
    /// `None` for a NUT that is an ordinary child process, where killing the
    /// child is the whole of the teardown. For a container it is not: see
    /// [`kill`].
    pub container: Option<String>,
}

/// Tokenizes `cmd` by whitespace — deliberately no shell, so no quoting,
/// globbing or environment expansion (paths with spaces must be pre-escaped by
/// the caller) — and spawns it with stdout/stderr redirected to
/// `session_dir/logs/nut.{stdout,stderr}.log`.
///
/// # Errors
/// Returns an I/O error if the program cannot be spawned or the log files
/// cannot be created.
pub async fn spawn(cmd: &str, session_dir: &Path) -> std::io::Result<NutProcess> {
    spawn_tagged(cmd, session_dir, "").await
}

/// As [`spawn`], with `tag` distinguishing this launch's logs from an
/// earlier one's.
///
/// A restart that reused the same paths would truncate the first run's logs
/// (`File::create`), losing exactly the output anyone would want to read:
/// what the node said on its way down. N7's restart row passes `.restart`.
///
/// # Errors
/// As [`spawn`].
pub async fn spawn_tagged(cmd: &str, session_dir: &Path, tag: &str) -> std::io::Result<NutProcess> {
    let mut tokens = cmd.split_whitespace();
    let program = tokens.next().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty launch command")
    })?;
    let args: Vec<&str> = tokens.collect();

    let logs = session_dir.join("logs");
    tokio::fs::create_dir_all(&logs).await?;
    let stdout = logs.join(format!("nut{tag}.stdout.log"));
    let stderr = logs.join(format!("nut{tag}.stderr.log"));
    let stdout_file = std::fs::File::create(&stdout)?;
    let stderr_file = std::fs::File::create(&stderr)?;

    let child = tokio::process::Command::new(program)
        .args(args)
        .env("RUST_LOG", nut_log_filter())
        .stdout(stdout_file)
        .stderr(stderr_file)
        // The run kills the NUT explicitly at teardown, but every `?` between
        // the launch and that point would otherwise leave it running and
        // holding its QUIC port -- which outlives the run and fails the next
        // one with `AddrInUse`. Dropping the handle now reaps it too.
        .kill_on_drop(true)
        .spawn()?;

    Ok(NutProcess {
        child,
        stdout,
        stderr,
        container: None,
    })
}

/// The `RUST_LOG` filter the NUT is launched under, honouring an operator's
/// own setting when there is one.
///
/// This default is load-bearing, not tidiness (`findings.md` §77). polkajam
/// names the reason it refuses a ticket -- "invalid ticket signature",
/// "current node is not the proxy for the ticket" -- and until 2026-11-29 it
/// said so at WARN, which the default level keeps. From the GP 0.8.1 re-pin
/// on it says so at DEBUG, which the default level drops. Every run between
/// then and now recorded a node dropping tickets for no stated reason, and
/// the one question the archive could not answer about §76 turned out to be
/// one the node had been answering all along, below the threshold.
///
/// Set on the child rather than written into the launch command, because
/// `spawn_tagged` splits the command on whitespace and calls `Command::new`
/// on the first token: there is no shell, so a `VAR=value` prefix would be
/// taken as the program name.
///
/// Does not reach the docker preset, where the container needs `-e` for the
/// variable to cross the boundary.
fn nut_log_filter() -> String {
    log_filter_or_default(std::env::var("RUST_LOG").ok())
}

/// The decision [`nut_log_filter`] makes, split out so it can be tested
/// without writing to a process-global the rest of the suite shares.
fn log_filter_or_default(from_env: Option<String>) -> String {
    from_env
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| NUT_LOG_DEFAULT.to_string())
}

/// Quiet enough to read, verbose enough to keep the node's ticket-refusal
/// reasons (`findings.md` §77).
const NUT_LOG_DEFAULT: &str = "info,authoring=debug";

/// Kills and reaps the NUT process. Safe on an already-exited child: a failed
/// `kill()` is ignored and `wait()` returns the cached exit status.
///
/// # Errors
/// Returns an I/O error if the child cannot be reaped.
pub async fn kill(mut nut: NutProcess) -> std::io::Result<()> {
    let _ = nut.child.kill().await;
    let res = nut.child.wait().await.map(drop);
    if let Some(container) = nut.container.as_deref() {
        // `docker run` is a client, not the container. SIGKILL on it leaves
        // the container running, holding the QUIC port the next run needs --
        // and `kill_on_drop` has exactly the same gap. Naming the container
        // at launch is what makes it reachable from here.
        //
        // Best effort on purpose: a container that has already exited makes
        // this fail, and that is the good case, not an error worth failing a
        // completed run over.
        let _ = tokio::process::Command::new(container_engine())
            .args(["rm", "-f", container])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await;
    }
    res
}

/// Errors from composing or launching a NUT command.
#[derive(Debug, Error)]
pub enum LaunchError {
    /// I/O failure while launching the NUT.
    #[error("launch I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Unknown or malformed placeholder in a command template.
    #[error("malformed launch template: {0}")]
    MalformedTemplate(String),
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        docker_container_name, log_filter_or_default, preset_docker, preset_docker_with,
        preset_polkajam, spawn, split_host_port, substitute, LaunchConfig, LaunchError,
        NUT_LOG_DEFAULT,
    };

    fn test_config() -> LaunchConfig {
        LaunchConfig {
            spec_path: PathBuf::from("/tmp/m2-test/spec.json"),
            m2_spec_path: PathBuf::from("/tmp/m2-test/spec-m2.json"),
            ed25519_secret_hex: "ab".repeat(32),
            bandersnatch_secret_hex: "cd".repeat(32),
            listen: "[::]:3000".to_string(),
            public_addr: "2001:db8::1:40000".to_string(),
            data_path: PathBuf::from("/tmp/m2-test/data"),
            log_level: "info".to_string(),
            peer_id: "eabcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst".to_string(),
        }
    }

    /// Unique-per-call temp dir (parallel-test safe), removed by the caller.
    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("m2-launch-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn substitute_all_placeholders() {
        let cfg = test_config();
        let template = "{spec} {ed25519_secret} {bandersnatch_secret} {listen} {public_addr} {data} {log_level}";
        let out = substitute(template, &cfg).unwrap();
        assert!(!out.contains('{'));
        assert!(out.contains(&cfg.spec_path.display().to_string()));
        assert!(out.contains(&cfg.ed25519_secret_hex));
        assert!(out.contains(&cfg.bandersnatch_secret_hex));
        assert!(out.contains(&cfg.listen));
        assert!(out.contains(&cfg.public_addr));
        assert!(out.contains(&cfg.data_path.display().to_string()));
        assert!(out.contains(&cfg.log_level));
    }

    #[test]
    fn substitute_unknown_placeholder_error() {
        let cfg = test_config();
        let err = substitute("run --flag {bogus}", &cfg).unwrap_err();
        assert!(matches!(err, LaunchError::MalformedTemplate(_)));
    }

    /// polkajam defaults its data dir to `~/.local/share/polkajam/<chain-id>`
    /// and RESUMES that chain on the next run. A conformance run must start
    /// from the spec's genesis, so the preset has to isolate node state.
    #[test]
    fn preset_polkajam_isolates_node_state() {
        let cfg = test_config();
        let cmd = preset_polkajam(&cfg);
        assert!(
            cmd.contains(" --temp") || cmd.contains(" --data-path"),
            "polkajam must not reuse its default persistent data dir across \
             runs (stale chain state blocks sync/authoring); got: {cmd}"
        );
    }

    #[test]
    fn the_nut_log_default_keeps_ticket_refusal_reasons() {
        // The level the node names a refused ticket at since the GP 0.8.1
        // re-pin. Dropping below this is what left §76's open end
        // unanswerable from the archive for a fortnight.
        assert_eq!(log_filter_or_default(None), "info,authoring=debug");
        assert!(log_filter_or_default(None).contains("authoring=debug"));
    }

    #[test]
    fn an_operator_setting_wins_over_the_default() {
        assert_eq!(
            log_filter_or_default(Some("trace".to_string())),
            "trace",
            "an explicit RUST_LOG must not be silently overridden"
        );
    }

    /// An empty `RUST_LOG` is the shell's way of saying nothing, not a
    /// request for no logging -- `RUST_LOG= cmd` would otherwise lose the
    /// reasons without anyone asking it to.
    #[test]
    fn an_empty_setting_falls_back_to_the_default() {
        assert_eq!(log_filter_or_default(Some(String::new())), NUT_LOG_DEFAULT);
        assert_eq!(
            log_filter_or_default(Some("  ".to_string())),
            NUT_LOG_DEFAULT
        );
    }

    #[test]
    fn preset_polkajam_shape() {
        let cfg = test_config();
        let cmd = preset_polkajam(&cfg);
        assert!(cmd.contains("--chain"));
        assert!(cmd.contains("--mode validator"));
        assert!(cmd.contains("--key-seed-file"));
        assert!(cmd.contains(&cfg.spec_path.display().to_string()));
        assert!(
            cmd.contains("--listen-ip ::"),
            "bracketed IPv6 is split into a bare --listen-ip"
        );
        assert!(
            cmd.contains("--port 3000"),
            "the port is split out of the listen address"
        );
    }

    /// A 40-character lowercase hex run, i.e. a commit hash written out.
    fn carries_a_commit_hash(line: &str) -> bool {
        line.as_bytes().windows(40).any(|w| {
            w.iter()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
    }

    /// Every polkajam revision named anywhere in the tree.
    fn pinned_revisions(manifest: &str) -> Vec<&str> {
        manifest
            .lines()
            .filter(|l| l.contains("polkajam.git"))
            .filter_map(|l| l.split("rev = \"").nth(1))
            .filter_map(|r| r.split('"').next())
            .collect()
    }

    /// The oracle grades the node under test, so both must be built from the
    /// same polkajam revision unless a run deliberately compares revisions.
    /// `scripts/prepare-nut.sh` reads the pin out of a manifest rather than
    /// carrying its own; the copy it used to carry drifted three revisions
    /// behind before anyone noticed, because nothing compared them.
    ///
    /// Two manifests pin polkajam now -- the workspace's and the oracle's --
    /// and they have to name the same revision, or the reference is built
    /// from one engine and the oracle from another.
    ///
    /// The declarer is `polkajam.pin`, and nothing else. It was
    /// `oracle/Cargo.toml` while `jam-node`'s `rev =` was the only
    /// dependency forced to name a revision, then briefly the workspace
    /// manifest. Neither survives the architecture: the oracle moves to
    /// polkajam, and the workspace takes its three polkajam crates from
    /// crates.io at a version. A version is not a revision, so the pin needs
    /// a home that is not a manifest (findings.md §60, §61).
    #[test]
    fn the_nut_binary_is_built_from_the_pinned_revision() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let pin = std::fs::read_to_string(root.join("polkajam.pin")).unwrap();

        let revision = pin
            .lines()
            .find_map(|l| l.strip_prefix("revision = "))
            .expect("polkajam.pin must declare a revision");
        assert!(
            revision.len() == 40 && revision.chars().all(|c| c.is_ascii_hexdigit()),
            "the pin must be a full 40-character revision, not a tag or a branch: {revision}"
        );

        // Whatever still names a revision anywhere in the tree has to name
        // this one. The oracle's manifest does while it is here; once it
        // moves, the downloaded binary's own `--revision` is what has to
        // agree, which is the same assertion against a different source.
        let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
        let oracle = std::fs::read_to_string(root.join("oracle/Cargo.toml")).unwrap_or_default();
        let mut revs = pinned_revisions(&manifest);
        revs.extend(pinned_revisions(&oracle));
        for rev in &revs {
            assert!(
                rev == &revision,
                "a polkajam dependency names {rev}, but polkajam.pin declares {revision}"
            );
        }

        // The workspace must take its polkajam crates from crates.io at the
        // version the pin names: the whole point of the public harness is
        // that it builds without reaching into a private repository.
        let version = pin
            .lines()
            .find_map(|l| l.strip_prefix("version = "))
            .expect("polkajam.pin must declare the crates.io version");
        for crate_name in [
            "jam-types",
            "jam-std-common",
            "jam-bootstrap-service-common",
        ] {
            let line = format!("{crate_name} = \"{version}\"");
            assert!(
                manifest.contains(&line),
                "the workspace must take {crate_name} from crates.io at {version}"
            );
        }

        let script = std::fs::read_to_string(root.join("scripts/prepare-nut.sh")).unwrap();
        let derivation = script
            .lines()
            .find(|l| l.trim_start().starts_with("PINNED="))
            .expect("prepare-nut.sh must derive the pin");
        assert!(
            derivation.contains("polkajam.pin"),
            "prepare-nut.sh must read the revision out of polkajam.pin: {derivation}"
        );
        let copies: Vec<&str> = script
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .filter(|l| carries_a_commit_hash(l))
            .collect();
        assert!(
            copies.is_empty(),
            "prepare-nut.sh must not hold its own copy of the revision: {copies:?}"
        );
    }

    #[test]
    fn split_host_port_bracketed_ipv6() {
        assert_eq!(split_host_port("[::]:40000"), ("::", "40000"));
        assert_eq!(
            split_host_port("[::ffff:127.0.0.1]:40000"),
            ("::ffff:127.0.0.1", "40000")
        );
        assert_eq!(split_host_port("127.0.0.1:40000"), ("127.0.0.1", "40000"));
    }

    /// Extra flags land between `--network host` and the first `-v`, and an
    /// empty value leaves the command exactly as it was: a stray double
    /// space would be split into an empty argument by `spawn`.
    #[test]
    fn preset_docker_carries_extra_engine_flags() {
        let cfg = test_config();
        let with = preset_docker_with(&cfg, "m2-nut-test", "--security-opt seccomp=unconfined");
        assert!(
            with.contains("--network host --security-opt seccomp=unconfined -v "),
            "extra flags belong to the engine, before the image: {with}"
        );
        let without = preset_docker_with(&cfg, "m2-nut-test", "");
        assert!(without.contains("--network host -v "));
        assert!(!without.contains("  "), "no empty argument: {without}");
    }

    #[test]
    fn preset_docker_shape() {
        let cfg = test_config();
        let cmd = preset_docker(&cfg, "m2-nut-test");
        assert!(cmd.contains(" run --rm"));
        assert!(cmd.contains("--network host"));
        assert!(cmd.contains("JAM_M2=1"));
        assert!(cmd.contains("JAM_M2_SPEC=/tmp/m2-test/spec-m2.json"));
        assert!(
            !cmd.contains("/tmp/m2-test/spec.json"),
            "the docker contract hands over the M2 spec, never polkajam's own"
        );
        assert!(cmd.contains("JAM_M2_ED25519_SECRET"));
    }

    /// Every path the contract hands over must be reachable from inside the
    /// container, at the string it was handed.
    ///
    /// This is the defect that made the preset unusable: it passed host
    /// paths with no mount behind them, so the only thing a conforming image
    /// could do with `JAM_M2_SPEC` was fail to open it. Asserting the mount
    /// *covers* the handed-over paths, rather than that some `-v` is
    /// present, is what stops it regressing to a mount of the wrong
    /// directory.
    #[test]
    fn preset_docker_mounts_every_path_it_hands_over() {
        let cfg = test_config();
        let cmd = preset_docker(&cfg, "m2-nut-test");
        let mount = cmd
            .split_whitespace()
            .skip_while(|t| *t != "-v")
            .nth(1)
            .expect("the command mounts something");
        let (host, guest) = mount.split_once(':').expect("a host:guest mount");
        assert_eq!(
            host, guest,
            "the mount must keep the path it had on the host"
        );
        for handed_over in ["/tmp/m2-test/spec-m2.json", "/tmp/m2-test/data"] {
            assert!(
                handed_over.starts_with(host),
                "{handed_over} is handed to the container but {host} does not cover it"
            );
        }
    }

    /// Teardown has to be able to name the container, and the name has to be
    /// legal: docker takes `[a-zA-Z0-9][a-zA-Z0-9_.-]*`, and a session
    /// directory is a path the user chose.
    #[test]
    fn the_container_name_is_derived_from_the_session_and_is_legal() {
        let name = docker_container_name(Path::new("/tmp/sessions/team a/run:1"));
        assert!(
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'),
            "illegal docker container name: {name}"
        );
        assert!(name.starts_with("m2-nut-"));
        assert_eq!(
            docker_container_name(Path::new("/a/run-1")),
            docker_container_name(Path::new("/b/run-1")),
            "the name is derived from the session, so teardown can recompute it"
        );
    }

    /// `--rm` and `--name` are what make the container reachable at
    /// teardown; without them a killed `docker run` leaves the node holding
    /// the QUIC port and the next run fails with `AddrInUse`.
    #[test]
    fn preset_docker_names_its_container_for_teardown() {
        let cfg = test_config();
        let cmd = preset_docker(&cfg, "m2-nut-session-7");
        assert!(cmd.contains("--name m2-nut-session-7"));
        assert!(cmd.contains("--rm"));
    }

    #[tokio::test]
    async fn spawn_and_kill() {
        let dir = temp_dir("spawn-kill");
        let mut nut = spawn("true", &dir).await.unwrap();
        let status = nut.child.wait().await.unwrap();
        assert!(status.success());
        // `true` already exited: kill must still be safe (ignored kill + reaped wait).
        super::kill(nut).await.unwrap();

        let err = spawn("/nonexistent/m2-launch-test-bin", &dir).await;
        assert!(err.is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn kill_running_process() {
        let dir = temp_dir("kill-running");
        let nut = spawn("sleep 30", &dir).await.unwrap();
        let pid = nut.child.id().unwrap();
        super::kill(nut).await.unwrap();
        // Killed and reaped: the child's /proc entry is gone.
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A run that dies between the launch and teardown -- any `?` on the way
    /// -- drops the handle without ever calling `kill`. Before `kill_on_drop`,
    /// that left the NUT running and holding its QUIC port, and the next run
    /// on those ports failed with `AddrInUse`.
    #[tokio::test]
    async fn dropped_process_is_reaped() {
        let dir = temp_dir("drop-reaps");
        let nut = spawn("sleep 30", &dir).await.unwrap();
        let pid = nut.child.id().unwrap();
        drop(nut);
        // Tokio reaps on drop in the background, so give it a moment.
        for _ in 0..100 {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "dropping the handle must kill the NUT, not leak it"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn stdout_redirected() {
        let dir = temp_dir("stdout");
        let mut nut = spawn("echo hello", &dir).await.unwrap();
        let status = nut.child.wait().await.unwrap();
        assert!(status.success());
        let stdout = std::fs::read_to_string(&nut.stdout).unwrap();
        assert!(stdout.contains("hello"));
        super::kill(nut).await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
