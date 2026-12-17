//! What any oracle speaking `jam-m2-oracle-proto` has to do.
//!
//! The harness grades JAM nodes against the spec by comparing them with a
//! reference engine, and it reaches that engine over this protocol. Today
//! there is one oracle and it is built on polkajam. The day there is a
//! second, the question "is this a conforming oracle?" needs an answer that
//! was not written by looking at what both of them happen to do -- which is
//! why this suite exists now, while there is still only one.
//!
//! **What it checks.** Obligations the protocol itself imposes: framing,
//! the handshake's three questions, session lifetime, the line between a
//! caller's mistake and the oracle's own failure, that a reply is a
//! function of its request, and that answers which describe one thing
//! agree with each other.
//!
//! **What it deliberately does not check.** Whether any particular answer
//! is *right*. Knowing that a core assignment is correct means computing it
//! some other way, which means an engine, and an engine in here would make
//! this a test of that engine. So the suite asks whether answers are
//! well-formed, self-consistent and stable, and leaves the arithmetic to
//! the harness, which has a node to compare against.
//!
//! The dependency list is the guarantee: `jam-m2-oracle-proto` and nothing
//! else. This crate *cannot* ask polkajam what the answer should be.
//!
//! ```text
//! cargo run -p m2-oracle-conformance -- path/to/an-oracle
//! ```

pub mod checks;
pub mod client;

pub use checks::{all, Check};
pub use client::Oracle;

/// What happened to one check.
pub struct Outcome {
    pub group: &'static str,
    pub name: &'static str,
    pub requires: &'static str,
    pub failure: Option<String>,
}

impl Outcome {
    pub fn passed(&self) -> bool {
        self.failure.is_none()
    }
}

/// Run every check against `binary`, each on an oracle of its own.
///
/// A fresh process per check rather than one shared: several checks exist
/// to find out whether the oracle survives something, and a shared process
/// would let the first such check decide the rest.
pub fn run(binary: &std::path::Path) -> Vec<Outcome> {
    all()
        .into_iter()
        .map(|check| {
            let failure = match Oracle::start(binary, check.group) {
                Ok(mut oracle) => (check.run)(&mut oracle).err(),
                Err(e) => Some(e),
            };
            Outcome {
                group: check.group,
                name: check.name,
                requires: check.requires,
                failure,
            }
        })
        .collect()
}

/// Print a report and say whether everything passed.
pub fn report(outcomes: &[Outcome]) -> bool {
    let mut group = "";
    for outcome in outcomes {
        if outcome.group != group {
            group = outcome.group;
            println!("\n{group}");
        }
        match &outcome.failure {
            None => println!("  pass  {}", outcome.name),
            Some(why) => {
                println!("  FAIL  {}", outcome.name);
                println!("        requires: {}", wrap(outcome.requires, 68));
                println!("        but: {why}");
            }
        }
    }
    let failed = outcomes.iter().filter(|o| !o.passed()).count();
    println!(
        "\n{} checks, {} passed, {failed} failed\n",
        outcomes.len(),
        outcomes.len() - failed,
    );
    failed == 0
}

fn wrap(text: &str, width: usize) -> String {
    let mut out = String::new();
    let mut line = 0;
    for word in text.split_whitespace() {
        if line + word.len() + 1 > width {
            out.push_str("\n                  ");
            line = 0;
        } else if line > 0 {
            out.push(' ');
            line += 1;
        }
        out.push_str(word);
        line += word.len();
    }
    out
}
