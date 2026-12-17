//! Run the conformance suite against an oracle binary.

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(binary) = args.next() else {
        eprintln!("usage: m2-oracle-conformance <path-to-oracle-binary>");
        eprintln!();
        eprintln!("Starts the binary on a socket of its own, once per check, and");
        eprintln!("reports what the protocol requires of it and whether it does it.");
        std::process::exit(2);
    };
    let binary = std::path::PathBuf::from(binary);
    if !binary.exists() {
        eprintln!("no such binary: {}", binary.display());
        std::process::exit(2);
    }
    println!("grading {}", binary.display());
    let outcomes = m2_oracle_conformance::run(&binary);
    if !m2_oracle_conformance::report(&outcomes) {
        std::process::exit(1);
    }
}
