//! Can this crate still leave the repository?
//!
//! Two things want it from outside: an oracle somebody else wrote, and
//! polkajam itself if the `m2-oracle` binary ever moves into its tree. In
//! both cases the attraction is that taking this crate costs almost
//! nothing, and that is a property of its dependency list rather than of
//! anything in its source. One `path = ` here and the crate stops being
//! publishable; one more crates.io dependency and the ask stops being
//! "almost nothing" without anybody deciding that it should.
//!
//! Neither shows up as a failure. Everything still builds, the harness
//! still runs, and the cost lands on whoever next tries to take the crate
//! -- which, by then, is a conversation with another team rather than a
//! line in a diff. So it is asserted here, where adding a dependency makes
//! somebody say out loud that they meant to.
//!
//! The manifest is read in both the form it has in this repository and the
//! form `cargo package` rewrites it into, because the packaged copy ships
//! this file and a test that panicked there would be the first thing a new
//! consumer ran.

/// Everything this crate is allowed to depend on.
///
/// Extending it is a real decision: see the module docs, and say why in the
/// commit that does it.
const ALLOWED: [&str; 2] = ["codec", "thiserror"];

/// `(name, the text that declares it)` for every entry under
/// `[dependencies]`, however the manifest spells them.
fn declared() -> Vec<(String, String)> {
    let manifest = include_str!("../Cargo.toml");
    let mut found = Vec::new();

    // `[dependencies]` with one line per entry: how it is written here.
    if let Some((_, after)) = manifest.split_once("\n[dependencies]\n") {
        let section = after.split("\n[").next().unwrap_or_default();
        for line in section.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((name, _)) = line.split_once('=') {
                found.push((name.trim().to_string(), line.to_string()));
            }
        }
    }

    // `[dependencies.name]` tables: how `cargo package` rewrites them.
    for (index, _) in manifest.match_indices("\n[dependencies.") {
        let rest = &manifest[index + "\n[dependencies.".len()..];
        let Some((name, body)) = rest.split_once(']') else {
            continue;
        };
        let body = body.split("\n[").next().unwrap_or_default();
        found.push((name.to_string(), body.to_string()));
    }

    assert!(
        !found.is_empty(),
        "no dependencies were read out of the manifest, which means this test \
         is parsing a shape it does not know and is passing for the wrong \
         reason"
    );
    found
}

/// The version is stated here, not inherited from the workspace.
///
/// A published crate's number is a claim about its own compatibility.
/// Inheriting would have tied it to a harness release, which says nothing
/// about whether the protocol changed, and would publish a byte-identical
/// protocol under a new number every time the workspace bumped.
#[test]
fn the_protocol_crate_sets_its_own_version() {
    let manifest = include_str!("../Cargo.toml");
    assert!(
        !manifest.contains("version.workspace"),
        "the published crate must state its own version, not inherit the workspace's"
    );
    assert!(
        manifest
            .lines()
            .any(|l| l.trim_start().starts_with("version = \"")),
        "and it must state one"
    );
}

#[test]
fn the_protocol_crate_depends_on_nothing_outside_crates_io() {
    for (name, text) in declared() {
        assert!(
            !text.contains("path =") && !text.contains("git ="),
            "`{name}` is not obtainable from crates.io, so this crate can no \
             longer be published and neither polkajam nor a third-party oracle \
             can take it: {text}"
        );
    }
}

#[test]
fn the_protocol_crate_has_not_quietly_grown_a_dependency() {
    let names: Vec<String> = declared().into_iter().map(|(name, _)| name).collect();

    for name in &names {
        assert!(
            ALLOWED.contains(&name.as_str()),
            "`{name}` is a new dependency of the protocol crate. That is allowed \
             and it is not free: every consumer of this crate takes it too, and \
             the argument for publishing this one rests on the list being short. \
             Add it to ALLOWED in the same commit, with the reason in the message."
        );
    }
    assert_eq!(
        names.len(),
        ALLOWED.len(),
        "ALLOWED lists {} dependencies and the manifest declares {names:?}. A \
         dependency that went away should leave ALLOWED too, so the list stays \
         something a reader can trust.",
        ALLOWED.len()
    );
}
