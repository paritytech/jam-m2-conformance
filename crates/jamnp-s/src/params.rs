//! The `fuzz` protocol parameters, and applying them.
//!
//! `jam-types` ships `full`, `mini` and `tiny` but no `fuzz`, so the set is
//! built here from the table in the fuzzing protocol's README, which defines
//! `fuzz` as `full` with these fields changed. Issue #74 asked for the switch;
//! `findings.md` 94 records why.
//!
//! Every crate that applies parameters calls [`apply`], so there is one
//! definition of what a run's chain looks like rather than one per call site.

use jam_types::ProtocolParameters;

/// The `fuzz` spec: `full` with short periods and a resizable validator set.
///
/// `max_val_count` is `core_count * VALS_PER_CORE`, so 17 cores is what makes
/// the genesis set 51 validators. That is the point of the switch rather than
/// a side effect: on `tiny`'s two cores, `(core + 1) % core_count` is always
/// the core the node held in the previous rotation, which left the
/// not-a-guarantor fault unable to name a core held in neither (`findings.md`
/// 89).
pub const fn fuzz() -> ProtocolParameters {
    let mut params = ProtocolParameters::full();
    params.core_count = 17;
    params.epoch_period = 30;
    params.epoch_tail_start = 25;
    params.rotation_period = 5;
    params.max_tickets_per_block = 4;
    params.max_refine_gas = 5_875_000_000;
    // Derived exactly as `polkajam-fuzz`'s `fuzz_protocol_parameters` derives
    // it, rather than as the README's 800,000,000, so the two cannot drift:
    // above `G_A * C` by 1M, which is what lets each term of the accumulation
    // gas `max(G_T, G_A*C + sum)` win.
    params.block_gas_limit = params.max_accumulate_gas * params.core_count as u64 + 1_000_000;
    // `max_accumulate_gas` and `max_is_authorized_gas` keep their `full`
    // values, which the table gives as 47,000,000 and 235,000,000.
    //
    // The preimage expunge period and lookup anchor age keep `tiny`'s short
    // values: the table lists both unchanged from `tiny` at 32 and 24.
    params.min_turnaround_period = 32;
    params.max_lookup_anchor_age = 24;
    params
}

/// Apply [`fuzz`] to the process-wide chain parameters.
pub fn apply_fuzz() -> Result<(), &'static str> {
    fuzz().apply()
}

#[cfg(test)]
mod tests {
    use super::fuzz;

    /// The table in the fuzzing protocol's README, column `fuzz`.
    #[test]
    fn the_fuzz_table_is_what_is_built() {
        let p = fuzz();
        assert_eq!(p.core_count, 17, "cores");
        assert_eq!(p.epoch_period, 30, "epoch length in slots");
        assert_eq!(p.epoch_tail_start, 25, "ticket contest length");
        assert_eq!(p.rotation_period, 5, "core rotation period");
        assert_eq!(p.max_tickets_per_block, 4, "tickets per block");
        assert_eq!(p.min_turnaround_period, 32, "preimage expunge period");
        assert_eq!(p.max_lookup_anchor_age, 24, "lookup anchor age");
        assert_eq!(p.block_gas_limit, 800_000_000, "block gas limit");
        assert_eq!(p.max_refine_gas, 5_875_000_000, "refine gas limit");
        assert_eq!(p.max_accumulate_gas, 47_000_000, "accumulate gas limit");
        assert_eq!(p.max_is_authorized_gas, 235_000_000, "is-authorized gas");
    }

    /// 3C, which is where the 51-validator genesis set comes from.
    #[test]
    fn the_genesis_set_is_fifty_one() {
        assert_eq!(fuzz().max_val_count(), 51);
    }
}
