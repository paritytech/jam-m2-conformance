//! Does the genesis-epoch assignment divergence depend on who drives finality?
//!
//! `socket_it.rs` measured the two `AssignmentView`s disagreeing on every
//! slot of epoch 0 and agreeing everywhere after it. That measurement runs
//! inside the oracle, which finalizes by its own rule (`advance_finality`)
//! because an `AuthoringHarness` has no finality worker -- the node's lives
//! in `finality::dummy_run`. So the epoch-0 result could be a polkajam
//! defect or an artefact of this repository's stand-in, and the two want
//! telling apart before anything is reported upstream.
//!
//! This drives the engine's own chain directly, with no oracle and no
//! protocol in the way, under three finality policies: none at all,
//! polkajam's `dummy_run` rule, and the oracle's. If epoch 0 diverges under
//! all three, the policy is not the cause.
//!
//! Run with `--nocapture` to see the tables.

use jam_node::hazmat::{AuthoringHarness, AuthoringHarnessConfig, SecretKeysets};
use jam_std_common::SecretKeyset;
use jam_types::FixedVec;

/// polkajam's own rule, from `finality::dummy_run`.
const DUMMY_FINALIZE_AFTER: u32 = 1;

#[derive(Clone, Copy, PartialEq)]
enum Policy {
    None,
    Dummy,
    Oracle,
}

impl Policy {
    fn name(self) -> &'static str {
        match self {
            Policy::None => "no finality at all",
            Policy::Dummy => "polkajam's dummy_run rule",
            Policy::Oracle => "the oracle's advance_finality",
        }
    }
}

fn harness() -> AuthoringHarness {
    jam_types::ProtocolParameters::tiny()
        .apply()
        .expect("tiny applies");
    let validators = SecretKeysets(FixedVec::from_fn(|i| SecretKeyset::trivial(i as u32)));
    AuthoringHarness::new(
        jam_node::hazmat::default_dev_spec(),
        validators,
        AuthoringHarnessConfig {
            drop_exports: false,
            pvm_backend: Some(jam_node::PvmBackend::Interpreter),
        },
    )
}

/// Finalize per `policy`, given the chain as it stands.
fn finalize(h: &AuthoringHarness, policy: Policy) {
    let chain = h.chain();
    let (best_hash, current_slot) = chain.best_block();
    let (_, finalized_slot) = chain.finalized_block();
    match policy {
        Policy::None => {}
        Policy::Dummy => {
            let mut parent = best_hash;
            while let Ok(Some(header)) = chain.header(&parent) {
                if header.slot <= finalized_slot {
                    break;
                }
                if header.slot + DUMMY_FINALIZE_AFTER <= current_slot {
                    let _ = chain.finalize_block(&header.hash(), None);
                    break;
                }
                parent = header.parent;
            }
        }
        Policy::Oracle => {
            let epoch_start =
                (current_slot / jam_types::epoch_period()) * jam_types::epoch_period();
            if finalized_slot >= epoch_start {
                return;
            }
            let mut parent = best_hash;
            let mut earliest = None;
            while let Ok(Some(header)) = chain.header(&parent) {
                if header.slot < epoch_start || header.slot <= finalized_slot {
                    break;
                }
                if header.hash() != best_hash {
                    earliest = Some(header.hash());
                }
                parent = header.parent;
            }
            if let Some(hash) = earliest {
                let _ = chain.finalize_block(&hash, None);
            }
        }
    }
}

fn tag(e: &[u8; 32]) -> String {
    format!("{:02x}{:02x}", e[0], e[1])
}

/// Returns the number of slots on which the two views disagreed.
fn run(policy: Policy, slots: u32) -> usize {
    let mut h = harness();
    let genesis_slot = h.chain().best_block().1;
    let epoch = jam_types::epoch_period();
    let cores = jam_types::core_count();

    {
        let g = h.storage(None).entropy().expect("genesis entropy");
        println!(
            "\n=== {} ===\n  at genesis, before any block: eta1={} eta2={} eta3={}, cached={}",
            policy.name(),
            tag(&g[1].0),
            tag(&g[2].0),
            tag(&g[3].0),
            tag(&current_entropy(&h)),
        );
        let (idx, cur, nxt) = h.chain().current_and_next_epochs();
        println!(
            "    cached index={idx}, current={}, next={}  (vals cur={} next={})",
            tag(&cur.core_assignment_entropy.0),
            tag(&nxt.core_assignment_entropy.0),
            cur.val_count(),
            nxt.val_count(),
        );
        let (gh, _) = h.chain().best_block();
        if let Ok(Some(hdr)) = h.chain().header(&gh) {
            println!(
                "    genesis header epoch_mark: {}",
                match &hdr.epoch_mark {
                    Some(m) => format!("Some(entropy={})", tag(&m.entropy.0)),
                    None => "None".to_string(),
                }
            );
        }
    }
    println!("  slot  ep  fin  cached_ep  eta1 eta2 eta3  cached  views");
    let mut disagreed = 0;

    for slot in genesis_slot + 1..genesis_slot + 1 + slots {
        if h.author.author_block(slot).is_err() {
            continue;
        }
        h.next_slot = slot + 1;
        let chain = h.chain();
        finalize(&h, policy);

        let storage = h.storage(None);
        let buffer = storage.entropy().expect("entropy");
        let (cached_index, current, next) = chain.current_and_next_epochs();
        let (_, finalized_slot) = chain.finalized_block();
        let slot_epoch = slot / epoch;

        let storage_view: Vec<_> = (0..cores)
            .map(|c| {
                storage
                    .core_assignments_for(slot)
                    .ok()
                    .and_then(|a| a.core_to_vals(c).map(|v| v.to_vec()))
            })
            .collect();
        let info = if slot_epoch == cached_index {
            Some(current)
        } else if slot_epoch == cached_index + 1 {
            Some(next)
        } else {
            None
        };
        let epoch_view: Vec<_> = (0..cores)
            .map(|c| {
                info.as_ref()
                    .and_then(|e| e.core_assignments(slot).core_to_vals(c).map(|v| v.to_vec()))
            })
            .collect();

        let same = storage_view == epoch_view;
        if !same {
            disagreed += 1;
        }
        println!(
            "  {slot:>4}  {slot_epoch:>2}  {finalized_slot:>3}  {cached_index:>9}  \
             {}   {}   {}   {}   {}",
            tag(&buffer[1].0),
            tag(&buffer[2].0),
            tag(&buffer[3].0),
            tag(&current_entropy(&h)),
            if same { "agree" } else { "DIFFER" },
        );
    }
    println!("  -> {disagreed} of {slots} slots disagreed");
    disagreed
}

fn current_entropy(h: &AuthoringHarness) -> [u8; 32] {
    h.chain()
        .current_and_next_epochs()
        .1
        .core_assignment_entropy
        .0
}

#[test]
fn the_genesis_epoch_divergence_does_not_depend_on_the_finality_policy() {
    let epoch = {
        jam_types::ProtocolParameters::tiny().apply().ok();
        jam_types::epoch_period()
    };
    // Two epochs: enough to see epoch 0 in full and the start of epoch 1.
    let slots = epoch * 2;
    let none = run(Policy::None, slots);
    let dummy = run(Policy::Dummy, slots);
    let oracle = run(Policy::Oracle, slots);

    println!("\n  no finality: {none}, dummy_run: {dummy}, oracle: {oracle}\n");

    // The claim this test exists to settle. All three policies diverge
    // through epoch 0, so who drives finality is not the cause, and the
    // oracle's stand-in is not on trial. What the tables show instead is
    // that the cached current-epoch entropy is the live buffer's entry 1
    // while the storage rule reads entry 2; at the first epoch boundary the
    // buffer rotates entry 1 into entry 2 and the cache becomes right by
    // accident rather than by being refreshed.
    for (name, count) in [("none", none), ("dummy_run", dummy), ("oracle", oracle)] {
        assert!(
            count > 0,
            "epoch 0 agreed under {name}, so the divergence depends on the \
             finality policy after all and the three-way comparison is the \
             thing to re-read, not the upstream seeding"
        );
    }
}
