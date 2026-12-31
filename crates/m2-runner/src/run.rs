//! The §4 run lifecycle, orchestrated by [`crate::cli::run`].

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

use jamnp_s::cert::san_for_key;
use m2_emu::emu::Emulator;
use m2_reference::chain::RefChain;
use m2_reference::tickets::{
    first_delivery_slot, window_can_exercise_forwarding, ScheduledTicket, TicketCtx, TicketDelivery,
};
use m2_scenario::dsl::ObsKind;
use m2_scenario::scenarios::n0;

use crate::cli::{Cli, Preset};
use crate::connectivity::{self, ConnectivityPlan, ProbeOutcome};
use crate::keygen;
use crate::launch::{self, LaunchConfig, NutProcess};
use crate::real::{
    build_real_run_ctx, generate_tickets, plans_by_peer, schedule_tickets, EpochContexts,
    RealRunData,
};
use crate::report::{self, Finding};
use crate::scenario::{evaluate, fabricated_obs_log, fabricated_run_ctx, Evaluation, ObsSource};
use crate::spec;

/// How often the runner re-reads the node's advertised finalized slot while
/// waiting for it to be able to accept tickets.
const NODE_READINESS_POLL_MS: u64 = 250;

/// How many emulated slots the dry-run baseline pretends were authored.
const DRY_RUN_BLOCK_COUNT: usize = 3;

/// Errors from a run, mapped to exit codes (startup = 1, internal = 2).
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// The NUT failed to start or never came up (§4 step 2).
    #[error("NUT startup failure: {0}")]
    Startup(String),
    /// Any other internal failure (keygen/spec/emulator/report).
    #[error("internal error: {0}")]
    Internal(String),
}

/// Run a full §4 lifecycle, returning the scenario evaluation or an error.
pub(crate) async fn run_once(cli: Cli) -> Result<Evaluation, RunError> {
    let session_dir = &cli.session_dir;
    report::ensure_layout(session_dir).map_err(internal)?;

    // Before anything reads a protocol parameter. `current_epoch_start_slot`
    // divides by `epoch_period`, and under the process-wide default that is
    // 600 rather than the tiny set's 12 -- which anchored genesis 336 slots in
    // the past instead of at most 11. The node then had to import and finalize
    // a month of chain before it would accept a ticket, and the whole ticket
    // plan was delivered into that window and rejected with "finality
    // lagging". Everything downstream applies these too; this call is the one
    // that happens first.
    jamnp_s::params::fuzz()
        .apply()
        .map_err(|e| internal(format!("failed to apply tiny protocol parameters: {e}")))?;

    // §4.1 keys + spec.
    let nut_index = cli.validator_index;
    let keys = keygen::generate(cli.seed, nut_index, VALIDATOR_COUNT);
    keygen::write_seed_files(session_dir, &keys).map_err(internal)?;

    let ips = loopback_ips();
    let ports: Vec<u16> = (0..VALIDATOR_COUNT)
        .map(|i| cli.base_port + i as u16)
        .collect();
    // Genesis is anchored to the start of the current epoch (A9). polkajam
    // gates its ticket lottery on the finalized block being in the current
    // epoch, which a genesis at slot 0 can never satisfy, so the node would
    // never submit a ticket and never author.
    //
    // The oracle is started first because the dev genesis both specs are
    // patched from comes out of it: the bootstrap-service blob it is built
    // around lives inside polkajam's node crate, which this workspace does
    // not depend on. It runs for the length of the run and dies with this
    // handle.
    let oracle = m2_reference::oracle::Oracle::spawn(session_dir).map_err(internal)?;
    let anchor_slot = m2_reference::chain::current_epoch_start_slot();
    let chain_spec = spec::tiny_spec(&ips, &ports, anchor_slot).map_err(internal)?;
    let genesis_hash = chain_spec.genesis_hash();
    let spec_id = format!("m2-{}", cli.seed);
    let m2_spec = spec::m2_spec(&spec_id, &chain_spec).map_err(internal)?;
    let m2_spec_path = spec::write_m2_spec(session_dir, &spec_id, &m2_spec).map_err(internal)?;
    let spec_path = spec::write_polkajam_spec(session_dir, &chain_spec).map_err(internal)?;

    let nut_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cli.base_port + nut_index as u16));
    let nut_san = san_for_key(&keys.keysets[nut_index].ed25519.0.verification_key());

    // §4.2 launch + startup probe, §4.3 connectivity (both skipped in dry-run).
    let emu_indices = emulated_indices(nut_index);
    let emu_keys: Vec<[u8; 32]> = emu_indices
        .iter()
        .map(|&i| keys.keysets[i].ed25519.0.verification_key().to_bytes())
        .collect();
    let nut_key = keys.keysets[nut_index]
        .ed25519
        .0
        .verification_key()
        .to_bytes();
    let plan = connectivity::plan_connectivity(&emu_keys, &nut_key);

    // The reference chain is built here so the connectivity phase can serve
    // from it, but ticket generation deliberately is *not* started alongside
    // it. A ring-VRF ticket is sealed against the tickets entropy read from
    // the chain head, and at this point the chain is still at its anchored
    // genesis: tickets proved now carry genesis entropy, while the node
    // validates them against the entropy of the epoch the run is actually in.
    // They never match, and the node rejects every one with "invalid ticket
    // signature" -- which is what it did, silently, for as long as the ticket
    // plan existed. Generation happens after seeding instead; with the
    // dependencies optimized it costs about three seconds, so there is nothing
    // left to overlap with the node's startup.
    //
    // Opened on the very file the node under test is started from, rather
    // than on a second build from the same inputs. The two builds were
    // deterministic and did agree, but agreeing by construction is better
    // than agreeing by argument: the anchor slot is in the genesis header
    // preimage, so any drift between them would move the genesis hash and
    // break every UP 0 handshake in the run.
    let reference = if cli.dry_run {
        None
    } else {
        Some(Arc::new(
            RefChain::with_spec(&oracle, nut_index, &spec_path).map_err(internal)?,
        ))
    };

    let mut nut: Option<NutProcess> = None;
    // Kept for N7's restart row, which relaunches the node with the command
    // it was launched with.
    let mut nut_cmd: Option<String> = None;
    let mut conn_findings: Vec<Finding> = Vec::new();
    // N0 facts the connectivity phase establishes. A dry run leaves them at
    // the conforming values, since it fabricates a conforming node.
    let mut handshake_completed = true;
    let mut wrong_alpn_rejected = true;
    // Set once the node answers on its port; stays `None` in a dry run, where
    // nothing dials and there is no moment to measure a grace from.
    let mut nut_fallback_after_ms: Option<u64> = None;
    let mut builder: Option<n0::BuilderProbeFacts> = Some(n0::BuilderProbeFacts {
        attempted: connectivity::BUILDER_CONNECTIONS,
        accepted: connectivity::BUILDER_CONNECTIONS,
        ce133_accepted: true,
        ce133_detail: None,
    });
    if !cli.dry_run {
        let cfg = launch_config(&keys, &cli, spec_path, m2_spec_path, nut_san.clone());
        // The peer-id is the 53-char text form ("e" + base32 of the Ed25519
        // key) — the same string as the certificate SAN.
        let peer_id = nut_san.clone();
        let image = std::env::var("JAM_M2_IMAGE").unwrap_or_else(|_| "polkajam".to_string());
        let container = launch::docker_container_name(session_dir);
        let cmd = match cli.preset {
            Preset::Polkajam => launch::preset_polkajam(&cfg).replace("{peer-id}", &peer_id),
            Preset::Docker => {
                // Pull before the clock starts. `--startup-timeout` measures
                // how long the *node* took to answer, and a first-run image
                // pull can take minutes on a cold CI runner -- which, timed
                // as startup, reads as a node that never came up. Pulling
                // here makes the timeout mean what it says.
                //
                // Failure is not fatal: a locally built image that was never
                // pushed is a legitimate thing to grade, and `docker run`
                // will say so more usefully than a pull error would.
                eprintln!("[launch] pulling {image} before the startup clock starts");
                let pull = tokio::process::Command::new(launch::container_engine())
                    .args(["pull", &image])
                    .status()
                    .await;
                match pull {
                    Ok(st) if st.success() => eprintln!("[launch] pulled {image}"),
                    _ => {
                        eprintln!("[launch] could not pull {image}; continuing in case it is local")
                    }
                }
                launch::preset_docker(&cfg, &container).replace("{image}", &image)
            }
            Preset::Mock => "sleep 30".to_string(),
        };
        nut_cmd = Some(cmd.clone());
        nut = Some(launch::spawn(&cmd, session_dir).await.map_err(startup)?);
        if cli.preset == Preset::Docker {
            if let Some(nut) = nut.as_mut() {
                nut.container = Some(container.clone());
            }
        }
        if !wait_for_nut(nut_addr, &nut_san, genesis_hash, cli.startup_timeout).await {
            if let Some(nut) = nut.take() {
                let _ = launch::kill(nut).await;
            }
            return Err(RunError::Startup(format!(
                "NUT did not come up on {nut_addr} within {}s",
                cli.startup_timeout
            )));
        }

        // The node is reachable from here, so this is the earliest its own
        // grace can have started running. A dial it makes to a peer it is not
        // preferred for is only a breach before this plus the grace; after it,
        // `simple.md:70-80` hands the node the fallback (issue #113).
        nut_fallback_after_ms =
            Some(jamnp_s::trace::mono_ts() + connectivity::INITIATOR_GRACE.as_millis() as u64);

        let emu_addrs: Vec<SocketAddr> = emu_indices
            .iter()
            .map(|&i| SocketAddr::from((Ipv4Addr::LOCALHOST, cli.base_port + i as u16)))
            .collect();
        let outcomes =
            connectivity::run_connectivity(&plan, nut_addr, &emu_addrs, genesis_hash, &nut_san)
                .await;
        conn_findings = connectivity_findings(&plan, &outcomes);
        handshake_completed = outcomes.iter().any(|o| o.connected);
        // Both before the emulator starts: the builder probe opens twenty-one
        // connections and the mismatch probe deliberately fails one, and
        // neither should be in flight while the preferred-initiator split is
        // being observed.
        wrong_alpn_rejected = connectivity::probe_wrong_alpn(
            nut_addr,
            &nut_san,
            genesis_hash,
            connectivity::INITIATOR_GRACE,
        )
        .await;
        let probe = connectivity::probe_builder_slots(
            nut_addr,
            &nut_san,
            genesis_hash,
            connectivity::INITIATOR_GRACE,
        )
        .await;
        builder = Some(n0::BuilderProbeFacts {
            attempted: probe.attempted,
            accepted: probe.accepted,
            ce133_accepted: probe.ce133_accepted,
            ce133_detail: probe.ce133_detail,
        });
    }

    // §4.4 scenario: reference chain + emulator, or the fabricated dry-run log.
    let (source, reference_block_count, dial_tasks, real_run) = if cli.dry_run {
        (
            ObsSource::Fabricated {
                log: fabricated_obs_log(DRY_RUN_BLOCK_COUNT),
                trace: jamnp_s::trace::Trace::default(),
            },
            DRY_RUN_BLOCK_COUNT,
            Vec::new(),
            None,
        )
    } else {
        let ref_chain = reference.expect("a live run builds the reference chain");
        // Seeded before the node is given anything to sync from: every slot
        // between genesis and now has to be filled for the chain to be
        // current, and the entropy the tickets are later proved against is
        // read from its head.
        let t = std::time::Instant::now();
        seed_past_slots(&ref_chain).map_err(internal)?;
        phase("seed_past_slots", t);
        let epoch_contexts: EpochContexts = Arc::new(Mutex::new(Vec::new()));
        let emu = Emulator::n0(emu_indices.clone(), genesis_hash, cli.base_port)
            .await
            .map_err(internal)?;
        let obs = emu.obs();
        let trace = emu.trace();
        let nut_blocks = emu.nut_blocks();
        let deliveries = emu.deliveries();
        let shared = emu.shared(Arc::clone(&ref_chain));
        // N5's receive side: the harness tells the node one of its own
        // reports is invalid, and grades what it does about it
        // (`simple.md:800-806`). Behind the lane flag because no conforming
        // peer does this, and a run that did not ask for N5 has not
        // consented to whatever the node does in response.
        //
        // **Before the first connection, not with the other plans below.**
        // Each connection's probe reads this once, when it is spawned, so a
        // run that turned it on after the dials would publish nothing and
        // the receive-side rows would report themselves unexercised against
        // a node that would have passed.
        if cli.lanes.needs_negative_judgment() {
            emu.publish_negative_judgments(cli.observe_secs);
        }
        let _accept = emu.accept_loop(ref_chain.clone());
        // Drive the preferred-initiator connectivity: emulated validators that
        // are the preferred initiator dial the NUT now; the rest wait the 5 s
        // grace then dial anyway (a soft finding).
        //
        // Keep authoring for the whole observation window, announcing each
        // block as its slot arrives (A10). Aborted with the dial tasks when the
        // window closes.
        let lost_slots: crate::real::LostSlots = Arc::new(Mutex::new(Vec::new()));
        let mut dial_tasks = vec![tokio::spawn(drive_slots(
            Arc::clone(&ref_chain),
            emu.announce_tx(),
            Arc::clone(&epoch_contexts),
            Arc::clone(&lost_slots),
        ))];
        for &i in &plan.initiate_now {
            let shared = shared.clone();
            let nut_san = nut_san.clone();
            let index = emu_indices[i];
            dial_tasks.push(tokio::spawn(async move {
                hold_connection(index, genesis_hash, nut_addr, nut_san, shared).await;
            }));
        }
        for &i in &plan.wait_then_connect {
            let shared = shared.clone();
            let nut_san = nut_san.clone();
            let index = emu_indices[i];
            dial_tasks.push(tokio::spawn(async move {
                jamnp_s::clock::current()
                    .sleep(connectivity::INITIATOR_GRACE)
                    .await;
                // The NUT is the preferred initiator for this peer. The grace
                // is there so the pair still connects if it never dials, not
                // so we open a second connection alongside its first.
                let peer = index as u16;
                if !connectivity::should_fallback_dial(&lock(&shared.obs), peer) {
                    return;
                }
                m2_emu::emu::record(&shared.obs, peer, ObsKind::Other(n0::FALLBACK_DIAL));
                hold_connection(index, genesis_hash, nut_addr, nut_san, shared).await;
            }));
        }
        // Only now is the plan laid out. Until the node has imported and
        // finalized the chain it was just handed it refuses every ticket, so
        // the sender holds them back (`ticket_io::node_can_accept_tickets`)
        // -- and a schedule written before that hold is a schedule of
        // intentions. `sessions/fwd-1` planned its one proxied ticket for
        // phase 2 and the gate released it in phase 7, past any forwarding
        // window, with the plan none the wiser. Planning against a node that
        // can already accept makes the slots the schedule names the slots the
        // tickets arrive in.
        // The same readiness gate serves the package lane. A node still
        // importing the chain it was handed is not guaranteeing anything
        // either, and a submission aimed at a slot it spends catching up in
        // would grade it for work it was never in a position to do.
        if cli.lanes.needs_package() && !cli.lanes.needs_tickets() {
            let t = std::time::Instant::now();
            wait_until_the_node_can_accept_tickets(&shared, cli.observe_secs).await;
            phase("readiness_gate", t);
        }
        let t_tickets = std::time::Instant::now();
        let (ticket_ctx, ticket_plan, target_epoch) = if cli.lanes.needs_tickets() {
            wait_until_the_node_can_accept_tickets(&shared, cli.observe_secs).await;
            plan_tickets_for_this_run(&ref_chain, nut_index)
                .await
                .map_err(internal)?
        } else {
            // Neither ticket lane was asked for. Proving a plan nothing will
            // grade costs the most expensive seconds in the run, and waiting
            // for the node to be able to accept tickets costs more still.
            (ref_chain.ticket_ctx().map_err(internal)?, Vec::new(), 0)
        };
        phase("ticket_plan", t_tickets);
        // Counted from the chain rather than from the seeding: by now
        // `drive_slots` has added blocks of its own, and the N0 lane compares
        // this against the reference chain the contexts are built from, which
        // has to be the same chain.
        let count = ref_chain
            .chain_blocks()
            .map_err(internal)?
            .len()
            .saturating_sub(1);
        if cli.lanes.needs_tickets() && ticket_plan.is_empty() {
            conn_findings.push(empty_ticket_plan_finding(&ref_chain, target_epoch));
        }
        // Each emulated validator's tickets go out on the connection to it,
        // whichever side opened it; the senders pick the plan up from here.
        emu.set_ticket_plans(plans_by_peer(&ticket_plan));
        if cli.lanes.needs_package() {
            let t = std::time::Instant::now();
            // The lane aims one epoch ahead, and the epoch view can only
            // answer for the cached epoch and the one after it. While the
            // cache trails the head by more than an epoch the target
            // resolves to nothing and the run exercises nothing at all --
            // which is what a third of runs did.
            //
            // The cache advances on finalization, so this waits for it to
            // catch up rather than planning against a view that cannot see
            // where the submission is going.
            wait_for_the_epoch_view_to_catch_up(&ref_chain, cli.observe_secs).await;
            // Aiming into the next epoch can mean waiting most of one, so a
            // window that closes first leaves the lane unexercised with
            // nothing to say why.
            let wait_secs = u64::from(
                (ref_chain.next_slot() / jam_types::epoch_period() + 1) * jam_types::epoch_period()
                    - ref_chain.next_slot(),
            ) * m2_scenario::ctx::SLOT_PERIOD_MS
                / 1000;
            if wait_secs + MIN_SECS_AFTER_SUBMISSION > cli.observe_secs {
                conn_findings.push(short_window_finding(wait_secs, cli.observe_secs));
            }
            match plan_package_for_this_run(&ref_chain, nut_index, cli.lanes.needs_preimage()) {
                Ok(plan) => {
                    // The honest submission leads the plan; the report is
                    // distributed in its slot.
                    let honest_slot = plan.first().map(|p| p.slot).unwrap_or_default();
                    // The report to be included rides the same slot plan: it
                    // is guaranteed on a core the NUT does not hold, so the
                    // two never collide.
                    let t_dist = std::time::Instant::now();
                    // A different payload from the submission's, or the two
                    // are the same package and the node refuses the second as
                    // a duplicate. The same item the distributor recomposes
                    // from, so a plan handed back mid-run is the same
                    // package it was at the start.
                    match ref_chain.report_to_distribute(
                        vec![m2_emu::report_io::distributed_item()],
                        nut_index as u16,
                        honest_slot,
                    ) {
                        Ok(Some(report)) => {
                            eprintln!(
                                "[assignment] distributing report on core {} in slot {}, from \
                                 validator(s) {:?}",
                                report.core, report.slot, report.cohort
                            );
                            // Servable as well as sendable: a node told this
                            // report is invalid may ask for it over CE 136
                            // and for its bundle over CE 147, and a harness
                            // that could answer neither would be grading the
                            // node on duties it had made impossible.
                            emu.add_harness_report(report.clone());
                            emu.set_report_plan(report)
                        }
                        // One core, or no assignment: the inclusion row says
                        // it was not exercised rather than failing the node.
                        Ok(None) => eprintln!(
                            "[assignment] no report to distribute: the NUT holds no core at \
                             slot {} in the epoch view, or there is only one core",
                            honest_slot
                        ),
                        Err(e) => conn_findings.push(no_package_plan_finding(&e)),
                    }
                    phase("plan_package.report_to_distribute", t_dist);
                    // A second report on the same core, guaranteed the same
                    // way and deliberately **never distributed**. N5's fetch
                    // probe names it (`findings.md` §55): a negative judgment
                    // about a report the real cohort really signed, carrying
                    // those guarantees as `simple.md:807` asks, is one the
                    // node cannot dismiss as unplaceable -- and the one thing
                    // it does not have is the report.
                    //
                    // Planned whether or not N5 runs. It costs one oracle
                    // call and nothing on the wire, and a report composed
                    // only when a lane is selected would make the CE 136 and
                    // CE 147 serve sides depend on which flags a run carried.
                    let t_withheld = std::time::Instant::now();
                    match ref_chain.report_to_distribute(
                        vec![m2_emu::report_io::withheld_item()],
                        nut_index as u16,
                        honest_slot,
                    ) {
                        Ok(Some(report)) => {
                            eprintln!(
                                "[assignment] withholding report {} on core {} in slot {}, \
                                 guaranteed by validator(s) {:?}",
                                short_hash(&report.report_hash),
                                report.core,
                                report.slot,
                                report.cohort
                            );
                            emu.add_harness_report(report.clone());
                            emu.set_withheld_report(report);
                        }
                        Ok(None) => eprintln!(
                            "[assignment] no report to withhold: the NUT holds no core at slot \
                             {} in the epoch view, or there is only one core",
                            honest_slot
                        ),
                        // Not a run-ending finding, unlike the distribution
                        // above: the lane's other rows do not need it, and
                        // the two rows that do report themselves unexercised.
                        Err(e) => eprintln!("[assignment] no report to withhold: {e}"),
                    }
                    phase("plan_package.report_to_withhold", t_withheld);
                    // The harness also shares a bundle *to* the node, so
                    // the node does the refining for once. A rotation after
                    // the last submission, so the two never contend.
                    // Counted over the submissions a share has to clear,
                    // which is not all of them: the soliciting submission
                    // fills the slot that already sat empty here, so adding
                    // it does not push the shares into the end of the epoch.
                    let share_base = honest_slot
                        + SUBMISSION_SPACING_SLOTS
                            * (plan.iter().filter(|p| !p.solicits).count() as u32 + 1);
                    let mut shares = Vec::new();
                    for (i, fault) in [
                        None,
                        Some(m2_reference::reports::ShareFault::WrongShardCount),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let slot = share_base + SUBMISSION_SPACING_SLOTS * i as u32;
                        // Planned here and *composed* near its own slot, the
                        // way CE 135's report is. A bundle composed now is
                        // anchored to this head, and the share goes out nine
                        // or ten slots later -- past the node's eight-block
                        // recent window, so it refuses the anchor and the
                        // row reads as a node refusing a well-formed share
                        // (`findings.md` §5).
                        match ref_chain.share_to_nut(nut_index as u16, slot, fault) {
                            Ok(Some(share)) => shares.push(share),
                            // Said rather than dropped, the same as the
                            // sibling above. A run where no share could be
                            // planned grades the CE 134 receive rules as
                            // unexercised, and a reader looking at a report
                            // with nothing in those rows needs to know the
                            // harness never asked -- not be left to guess
                            // whether the node stayed silent.
                            Ok(None) => eprintln!(
                                "[assignment] no bundle to share at slot {slot}: the NUT holds \
                                 no core there in the epoch view"
                            ),
                            Err(e) => conn_findings.push(no_package_plan_finding(&e)),
                        }
                    }
                    emu.set_share_plan(shares);
                    // Read before the plan is handed over, because the
                    // announcer budgets its wait from the slot the solicit
                    // goes out in rather than from now.
                    let solicit_slot = plan.iter().find(|p| p.solicits).map(|p| p.slot);
                    emu.set_submission_plan(plan);
                    // CE 133 is builder -> guarantor, so it goes out over a
                    // builder connection of its own rather than riding an
                    // emulated validator's. polkajam hands out direct
                    // submission slots by peer role, and a validator gets
                    // none: the first real run was refused with `TooMany`,
                    // the per-peer concurrency limit, having never been
                    // offered a slot at all.
                    let shared_for_builder = shared.clone();
                    let san = nut_san.clone();
                    dial_tasks.push(tokio::spawn(async move {
                        submit_as_builder(nut_addr, san, genesis_hash, shared_for_builder).await;
                    }));
                    // N6 rides behind the solicit the builder submits: the
                    // announcement is only answerable once that request is
                    // on chain, so the announcer waits for the block rather
                    // than for a clock.
                    if cli.lanes.needs_preimage() {
                        let shared_for_preimage = shared.clone();
                        let san = nut_san.clone();
                        dial_tasks.push(tokio::spawn(async move {
                            announce_preimage(
                                nut_addr,
                                san,
                                genesis_hash,
                                shared_for_preimage,
                                solicit_slot,
                            )
                            .await;
                        }));
                    }
                }
                // A run that cannot plan a submission still grades every
                // other lane; N3 reports the rule as unexercised rather than
                // failing the node for the harness's inability to ask.
                Err(e) => conn_findings.push(no_package_plan_finding(&e)),
            }
            phase("plan_package", t);
        }
        // N7 last among the dialled tasks, and on connections of its own.
        // The provocations are the one thing here a conforming peer would
        // not do, and a node that answers by closing the connection
        // (`findings.md` §30) must cost this lane its connection and no
        // other lane theirs.
        if cli.lanes.needs_provocation() {
            let shared_for_n7 = shared.clone();
            let san = nut_san.clone();
            dial_tasks.push(tokio::spawn(async move {
                provoke_node(nut_addr, san, genesis_hash, shared_for_n7).await;
            }));
        }
        let submissions = emu.submissions();
        let sharing_answer = emu.sharing_answer();
        let distributed = emu.distributed();
        let shared_to_nut = emu.shared_to_nut();
        let sharing_seen = emu.sharing_seen();
        let reports_seen = emu.reports_seen();
        let ce128_probes = emu.ce128_probes();
        let ce129_probes = emu.ce129_probes();
        let shards_served = emu.shards_served();
        let segment_shards_served = emu.segment_shards_served();
        let shards_asked = emu.shards_asked();
        let segment_shards_asked = emu.segment_shards_asked();
        let harness_roots = emu.harness_roots();
        let segments_served = emu.segments_served();
        let assurances_seen = emu.assurances_seen();
        let assurances_offered = emu.assurances_offered();
        let avail_shard_count = Arc::new(Mutex::new(None));
        if cli.lanes.needs_availability() {
            // The one plan that cannot be written before the run. Its
            // erasure root is the one the NUT published in a report it
            // guaranteed, so it exists only once the node has guaranteed
            // something -- and a root the harness guaranteed instead would
            // be one the node is right to answer `NoData` for.
            let reports = Arc::clone(&reports_seen);
            let shard_count = Arc::clone(&avail_shard_count);
            let planner = emu.avail_planner();
            let budget = cli.observe_secs;
            // Published to the emulator rather than put in the plan: the
            // packages that export nothing are submitted after the one the
            // plan is built from, so this root does not exist yet when the
            // plan does (`findings.md` §50).
            let exportless = emu.exportless_root();
            dial_tasks.push(tokio::spawn(async move {
                plan_availability(
                    reports,
                    shard_count,
                    planner,
                    exportless,
                    budget,
                    nut_index as u16,
                )
                .await;
            }));
        }
        let real_run = RealRunData {
            preimage_solicited: Arc::clone(&shared.preimage_solicited),
            preimages_announced: Arc::clone(&shared.preimages_announced),
            preimage_requests: Arc::clone(&shared.preimage_requests),
            nut_announced_preimages: Arc::clone(&shared.nut_announced_preimages),
            nut_announcements: Arc::clone(&shared.nut_announcements),
            nut_judgments: Arc::clone(&shared.nut_judgments),
            nut_reports_asked: Arc::clone(&shared.nut_reports_asked),
            nut_bundles_asked: Arc::clone(&shared.nut_bundles_asked),
            withheld_report: emu.withheld_report(),
            published_judgments: Arc::clone(&shared.published_judgments),
            nut_ed25519: nut_key,
            provocations: Arc::clone(&shared.provocations),
            nut_alive_after: Arc::clone(&shared.nut_alive_after),
            restart: Arc::clone(&shared.restart),
            flood: Arc::clone(&shared.flood),
            ref_chain,
            nut_blocks,
            deliveries,
            ticket_ctx,
            plan: ticket_plan,
            target_epoch,
            nut_index,
            emu_indices: emu_indices.clone(),
            epoch_contexts,
            submissions,
            sharing_seen,
            reports_seen,
            sharing_answer,
            distributed,
            shared_to_nut,
            shards_served,
            segment_shards_served,
            shards_asked,
            segment_shards_asked,
            // Read off the harness's own offer rather than from what the
            // node asked for: the row compares the two, so taking it from
            // the node's requests would compare them with themselves.
            //
            // Handed over as the cell. The distribution happens inside the
            // observation window and this runs before it, so reading the
            // value here captures the `None` it still holds.
            harness_import_source: Arc::clone(&shared.harness_import_source),
            harness_roots,
            segments_served,
            assurances_seen,
            assurances_offered,
            avail_shard_count,
            bundles_requested: emu.bundles_requested(),
            lost_slots: Arc::clone(&lost_slots),
        };
        (
            ObsSource::Emulator {
                obs,
                trace,
                ce128_probes,
                ce129_probes,
                emu: Box::new(emu),
            },
            count,
            dial_tasks,
            Some(real_run),
        )
    };

    if !dial_tasks.is_empty() {
        let t = std::time::Instant::now();
        jamnp_s::clock::current()
            .sleep(Duration::from_secs(cli.observe_secs))
            .await;
        phase("observation_window", t);
    }
    // N7's flood, before the restart: it needs the node alive and the
    // emulator still authoring, and it is the gentler of the two -- the
    // node is expected to survive it, where the restart ends it on purpose.
    if cli.lanes.needs_provocation() {
        let t = std::time::Instant::now();
        let facts = flood_node(nut_addr, &nut_san, genesis_hash, real_run.as_ref()).await;
        if let Some(data) = real_run.as_ref() {
            *m2_emu::emu::lock(&data.flood) = facts;
        }
        phase("n7_flood", t);
    }
    // N7's kill-and-restart, after the window and before the emulator is
    // torn down: the dial tasks are still running, so the node has peers to
    // re-sync from and the slot driver is still authoring for it to catch up
    // to. Inline rather than spawned because it owns the node process.
    if cli.lanes.restarts_the_node() {
        if let (Some(process), Some(cmd)) = (nut.take(), nut_cmd.clone()) {
            let t = std::time::Instant::now();
            let (facts, relaunched) = restart_the_node(
                process,
                &cmd,
                session_dir,
                nut_addr,
                &nut_san,
                genesis_hash,
                cli.startup_timeout,
                real_run.as_ref(),
            )
            .await;
            nut = relaunched;
            if let Some(data) = real_run.as_ref() {
                *m2_emu::emu::lock(&data.restart) = facts;
            }
            phase("n7_restart", t);
        }
    }
    // Abort rather than drop: dropping a `JoinHandle` detaches the task, so the
    // slot driver would keep authoring into the reference chain while the
    // checks read it, and two runs of the same log could disagree.
    for task in &dial_tasks {
        task.abort();
    }
    drop(dial_tasks);

    // Read before the teardown, not at report time: what follows ends every
    // remaining connection, and an end recorded then is the harness closing
    // up shop rather than anything the node decided (`findings.md` §29).
    let connection_ends = match &source {
        ObsSource::Emulator { emu, .. } => emu.connection_ends(),
        ObsSource::Fabricated { .. } => Vec::new(),
    };

    // A report nobody claimed never went out, and `n3_ce135_inclusion`
    // reports that the same way it reports a node that ignored one it was
    // sent. Only the core's cohort may distribute it, so a plan still
    // sitting here means the run never had a live connection to any of them
    // in a distribution slot -- a fact about the run's topology, not about
    // the node.
    if let ObsSource::Emulator { emu, .. } = &source {
        if let Some(plan) = emu.unclaimed_report_plan() {
            eprintln!(
                "[distributor] the report for slot {} was never distributed: no live connection \
                 to any of validator(s) {:?}, core {}'s cohort and the only peers that may send \
                 it",
                plan.slot, plan.cohort, plan.core
            );
        }
    }

    let t_ctx = std::time::Instant::now();
    let run_ctx = match &source {
        ObsSource::Emulator {
            trace,
            ce128_probes,
            ce129_probes,
            ..
        } => {
            let data = real_run.as_ref().ok_or_else(|| {
                RunError::Internal("emulator run missing reference run data".into())
            })?;
            // Everything after genesis, in slot order: what an ascending
            // CE 128 walk from genesis is supposed to return.
            let reference_chain: Vec<[u8; 32]> = data
                .ref_chain
                .chain_blocks()
                .map_err(internal)?
                .iter()
                .skip(1)
                .map(|block| block.header.hash().0)
                .collect();
            build_real_run_ctx(
                data,
                &lock(trace),
                n0::N0Ctx {
                    reference_block_count,
                    reference_chain,
                    ce128_probes: lock(ce128_probes).clone(),
                    ce129_probes: lock(ce129_probes).clone(),
                    first_emu_peer: emu_indices[0] as u16,
                    handshake_completed,
                    wrong_alpn_rejected,
                    builder,
                    nut_preferred_peers: peers_of(&plan.wait_then_connect, &emu_indices),
                    emu_preferred_peers: peers_of(&plan.initiate_now, &emu_indices),
                    nut_fallback_after_ms,
                    connection_ends,
                },
            )
            .map_err(internal)?
        }
        ObsSource::Fabricated { .. } => {
            fabricated_run_ctx(&oracle, reference_block_count).map_err(internal)?
        }
    };

    phase("build_run_ctx", t_ctx);
    let t_eval = std::time::Instant::now();
    let evaluation = match &source {
        ObsSource::Emulator { obs, .. } => evaluate(&lock(obs), &run_ctx, cli.lanes),
        ObsSource::Fabricated { log, .. } => evaluate(log, &run_ctx, cli.lanes),
    };

    phase("evaluate", t_eval);
    // What the out-of-process engine cost. The question this answers is
    // whether a round trip per request still leaves tickets inside the
    // submission window, so the mean matters more than the total.
    let (requests, spent) = oracle.traffic();
    eprintln!(
        "[oracle] {requests} requests, {spent:?} total, {:?} mean, polkajam {}",
        spent
            .checked_div(requests.max(1) as u32)
            .unwrap_or_default(),
        oracle.revision()
    );
    // §4.6 teardown: kill the NUT (stdout/stderr already collected by `spawn`).
    if let Some(nut) = nut.take() {
        launch::kill(nut).await.map_err(internal)?;
    }

    // §4.6 report + trace.
    let Evaluation {
        outcomes,
        findings: scenario_findings,
        all_hard_passed,
    } = evaluation;
    let mut findings = conn_findings;
    findings.extend(scenario_findings);
    report::write_report(session_dir, &outcomes, &findings, cli.validator_index)
        .map_err(internal)?;
    let trace_result = match &source {
        ObsSource::Emulator { trace, .. } => report::write_trace(session_dir, &lock(trace)),
        ObsSource::Fabricated { trace, .. } => report::write_trace(session_dir, trace),
    };
    trace_result.map_err(internal)?;

    Ok(Evaluation {
        outcomes,
        findings,
        all_hard_passed,
    })
}

/// The `fuzz` validator set, one of which is the NUT.
///
/// Derived rather than written down: the set is `3C`, so it follows the core
/// count in [`jamnp_s::params::fuzz`] and cannot drift from it.
const VALIDATOR_COUNT: usize = jamnp_s::params::fuzz().max_val_count() as usize;

/// Validator indices the harness emulates: every index except the NUT's.
///
/// The result is positional — position `i` of the returned list is the
/// validator that position `i` of the [`ConnectivityPlan`], `emu_keys` and
/// `emu_addrs` refers to. It is deliberately not a range: a NUT anywhere but
/// the ends of the keyset splits the emulated set in two, and treating it as
/// the range `0..nut_index` both dropped the validators above the NUT and left
/// the NUT's own keyset loaded in the reference chain (defect 2).
fn emulated_indices(nut_index: usize) -> Vec<usize> {
    (0..VALIDATOR_COUNT).filter(|&i| i != nut_index).collect()
}

/// Seed the reference chain over the slots between its head and now.
///
/// Every slot authored here is in the past, which is the point. The old
/// pre-window burst started at the *current* slot and ran forward, so all but
/// the first block carried a slot the wall clock had not reached yet, and a
/// node is entitled to refuse a header from the future. Genesis is anchored to
/// the start of the current epoch (A9), so there are real past slots to fill
/// instead.
///
/// Seeding resumes from the head rather than from genesis, so calling it
/// again after the clock has moved tops the chain up instead of failing:
/// authoring a slot the chain already holds is an error, which made a second
/// call abort the whole run.
///
/// Returns how many blocks were produced; the harness skips the NUT's own
/// slots by itself.
fn seed_past_slots(chain: &RefChain) -> Result<usize, m2_reference::chain::ChainError> {
    let now = chain.next_slot();
    let mut count = 0;
    for slot in (chain.best_slot()? + 1)..=now {
        if chain.author_block(slot)?.is_some() {
            count += 1;
        }
    }
    Ok(count)
}

/// Prove the emulated validators' tickets and schedule them, regenerating once
/// if proving was overtaken by an epoch boundary.
///
/// The caller seeds the chain first. That ordering is not an optimization: a
/// ticket is sealed against the tickets entropy of the chain head, so proving
/// against an unseeded head produces tickets the node rejects outright.
///
/// Even seeded, proving can still straddle a boundary — it reads the entropy,
/// proves, and by the time the plan is laid the submission window for the
/// epoch it generated for may have closed, which leaves *both* ticket lanes
/// measuring nothing. The second attempt reads the entropy of the epoch the
/// run is now in and has that epoch's whole window ahead of it.
///
/// Neither attempt seeds the chain itself. By the time this runs `drive_slots`
/// owns authoring, and a second writer racing it for the same slot fails the
/// whole run with "cannot author slot N: reference chain head is at slot N".
async fn plan_tickets_for_this_run(
    ref_chain: &RefChain,
    nut_index: usize,
) -> Result<(TicketCtx, Vec<ScheduledTicket>, u32), m2_reference::chain::ChainError> {
    let (ticket_ctx, tickets, target_epoch) = generate_tickets(ref_chain)?;
    let plan = schedule_tickets(ref_chain, &tickets, nut_index, target_epoch);
    if !this_epoch_is_a_waste(ref_chain.next_slot(), &plan, target_epoch) {
        return Ok((ticket_ctx, plan, target_epoch));
    }
    // The window for this epoch's lottery cannot carry the run, and nothing
    // within this epoch can change that: tickets are submitted before the
    // tail, and forwards are owed only early in the lottery. Waiting it out
    // costs slots before the observation window opens and buys the whole of
    // the next epoch's window; not waiting costs the lanes that would have
    // measured something.
    wait_for_next_epoch(ref_chain).await;
    let (ticket_ctx, tickets, target_epoch) = generate_tickets(ref_chain)?;
    let plan = schedule_tickets(ref_chain, &tickets, nut_index, target_epoch);
    Ok((ticket_ctx, plan, target_epoch))
}

/// Whether this epoch's remaining window is poor enough to be worth trading
/// for the next one's.
///
/// Two cases. An empty plan is the obvious one: the window has closed
/// outright, so both ticket lanes measure nothing. The second is a window
/// that is open but opens late — a CE 131 delivery goes out at its first
/// slot, and once that slot is past the forwardable phases the node owes no
/// forward for it, so `n2_proxy_duty` reports "not exercised" however well
/// the node behaves (`sessions/gate-7`, which planned every CE 131 at phase
/// 8). Deferring is only worth it when the plan actually proxies something to
/// the NUT; with no CE 131 entry there is no duty to exercise and the wait
/// buys nothing.
fn this_epoch_is_a_waste(now_slot: u32, plan: &[ScheduledTicket], target_epoch: u32) -> bool {
    if plan.is_empty() {
        return true;
    }
    let proxies_to_the_nut = plan.iter().any(|s| s.delivery == TicketDelivery::Ce131);
    proxies_to_the_nut
        && !window_can_exercise_forwarding(first_delivery_slot(now_slot), target_epoch)
}

/// Block until the NUT is in a state to accept tickets, or until waiting
/// stops being worth it.
///
/// The node refuses every ticket offered to it while its finalized head is
/// behind the current epoch, which it is for as long as it takes to import
/// and finalize the chain the harness seeded. The emulator's sender already
/// holds tickets back for exactly this (`node_can_accept_tickets`), but a
/// plan written while the node is still catching up names slots the tickets
/// will not arrive in, and the proxy-forwarding duty is owed only on arrival.
///
/// Giving up is deliberate rather than an error: a node that never finalizes
/// has a defect of its own, and the run should go on to report it from the
/// lanes rather than hang here. The sender's own gate still withholds, so
/// nothing is graded against a ticket the node could not have taken.
async fn wait_until_the_node_can_accept_tickets(shared: &m2_emu::emu::EmuShared, budget_secs: u64) {
    // Half the observation window, capped at an epoch: past an epoch the
    // lottery has moved on and the wait has bought nothing.
    let cap = u64::from(jam_types::epoch_period()) * m2_scenario::ctx::SLOT_PERIOD_MS / 1000;
    // Protocol time, not orchestration time: the budget is counted in slots
    // and the loop reads the slot clock, so the deadline has to be on the same
    // clock as the thing it is waiting for. Measured against a machine clock
    // while the slots came from a virtual one, this would never expire.
    let clock = jamnp_s::clock::current();
    let deadline = clock
        .mono_ms()
        .saturating_add((budget_secs / 2).min(cap).saturating_mul(1000));
    while clock.mono_ms() < deadline {
        let now_slot = m2_reference::chain::wall_clock_slot();
        if m2_emu::ticket_io::node_can_accept_tickets(shared.nut_final_slot(), now_slot) {
            return;
        }
        clock
            .sleep(Duration::from_millis(NODE_READINESS_POLL_MS))
            .await;
    }
}

/// Sleep until the start of the next epoch.
async fn wait_for_next_epoch(ref_chain: &RefChain) {
    let period = jam_types::epoch_period();
    let now = ref_chain.next_slot();
    let slots = period - now % period;
    jamnp_s::clock::current()
        .sleep(Duration::from_millis(
            u64::from(slots) * m2_scenario::ctx::SLOT_PERIOD_MS,
        ))
        .await;
}

/// Author each slot as the wall clock reaches it and announce every block, for
/// as long as the task lives.
///
/// This is what keeps the chain moving: before, it was authored once up front
/// and then stood still for the rest of the observation window.
async fn drive_slots(
    chain: Arc<RefChain>,
    announce: broadcast::Sender<Vec<u8>>,
    contexts: EpochContexts,
    lost_slots: crate::real::LostSlots,
) {
    let mut next = chain.next_slot() + 1;
    let mut captured_epoch = None;
    loop {
        // Wait for the slot to actually begin. Sleeping to the boundary rather
        // than for one slot period keeps the pacing from drifting over a run.
        let start = m2_reference::chain::slot_start_ms(next);
        let clock = jamnp_s::clock::current();
        if let Some(delay) = start.checked_sub(clock.wall_ms()) {
            clock.sleep(Duration::from_millis(delay)).await;
        }
        // The head no longer moves only when this task authors: a NUT block
        // adopted into the chain can already occupy this slot or a later one,
        // and authoring at or behind the head is an error that would end the
        // driver for the rest of the run.
        // An unreachable oracle ends the driver, the same as an authoring
        // error below: there is no chain left to drive.
        let Ok(head) = chain.best_slot() else { break };
        if next <= head {
            next += 1;
            continue;
        }
        match chain.author_block(next) {
            Ok(Some(block)) => {
                // Fails only when nothing is subscribed, which is not an error:
                // the announcement simply has nowhere to go yet.
                if let Ok(wire) = m2_emu::emu::announcement_wire(&block, &chain) {
                    let _ = announce.send(wire);
                }
            }
            // The NUT's own slot. The head has not reached `next`, so no
            // block occupies it -- a turn the node had and did not take,
            // which `n4_ce141_inclusion` needs to tell a lost block from an
            // unexercised row (`findings.md` §22).
            Ok(None) => m2_emu::emu::lock(&lost_slots).push(next),
            Err(_) => break,
        }
        // A ticket proof is bound to the tickets-entropy of the epoch it
        // targets, so the only moment the harness can read the context for
        // epoch `e + 1` is while the chain is *in* epoch `e`. Capturing it on
        // each boundary is the difference between judging the node's tickets
        // and reporting them unjudged: a run spans several epochs, and the
        // node generates afresh in each one.
        //
        // Read after authoring, not before: the entropy rotates with the first
        // block of the new epoch, so a read taken before it still holds the
        // previous epoch's and the context would be filed one epoch late.
        let epoch = next / jam_types::epoch_period();
        if captured_epoch != Some(epoch) {
            // Once per epoch is the trigger; the epoch it is *filed* under
            // comes from the context, which read it from the same storage as
            // the entropy. The two agree here almost always -- the read
            // follows the authoring immediately -- but "almost always" is how
            // the other two sites looked too, and a NUT block adopted between
            // the two lines is enough to part them.
            if let Ok(ctx) = chain.ticket_ctx() {
                lock(&contexts).push((ctx.epoch, ctx));
            }
            captured_epoch = Some(epoch);
        }
        next += 1;
    }
}

/// A soft finding for a run whose ticket plan came out empty: the epoch's
/// submission window closed before the harness was ready to use it.
///
/// Reported rather than swallowed, because the N1 and N2 ticket checks are
/// then measuring nothing — the honest reading is "not exercised", not "no
/// defect found".
fn empty_ticket_plan_finding(ref_chain: &RefChain, target_epoch: u32) -> Finding {
    let now = ref_chain.next_slot();
    Finding {
        severity: "soft".into(),
        spec_citation: "simple.md :305-349".into(),
        slot: Some(now),
        evidence: "ticket plan".into(),
        message: format!(
            "no tickets scheduled: at slot {now} (epoch offset {}) the submission window for \
             epoch {target_epoch} has closed, so the ticket lanes are not exercised",
            now % jam_types::epoch_period()
        ),
    }
}

/// How much of its rotation the node is left to work in.
///
/// Sharing is given ~3 s by DESIGN §11 N3, and distributing the report
/// follows it; two slots is twelve seconds, which clears both without
/// pushing the submission so far into the rotation that a slow node runs out
/// of room through no fault of its own.
const SUBMISSION_MARGIN_SLOTS: u32 = 2;

/// Build this run's CE 133 submission: one trivial work item, aimed at a slot
/// the NUT guarantees a core in with room left to act.
fn plan_package_for_this_run(
    ref_chain: &RefChain,
    nut_index: usize,
    solicit_preimage: bool,
) -> Result<Vec<m2_reference::reports::SubmissionSchedule>, m2_reference::chain::ChainError> {
    // Into the *next* epoch, not the next slot.
    //
    // The two core assignments read different entries of the entropy buffer.
    // `core_assignments_for` takes entry 2 for a slot in the head's own epoch
    // and entry 1 for one in the next; the cached epoch view a guarantor
    // shares by carries entry 1 either way. So they disagree for a slot in
    // the head's epoch and agree for a slot in the next one -- which is the
    // whole of why this lane passed every row in one run and failed the
    // sharing row in the next, with the run's start time as the only
    // variable.
    //
    // Aiming into the next epoch puts the submission where the node's
    // sharing cohort and the on-chain rule provably read the same entropy,
    // so the lane grades an assignment both sides agree on instead of
    // picking a side. Which of the two is authoritative for a same-epoch
    // slot is a separate question, recorded in findings.md.
    //
    // A few slots *into* that epoch, not its first slot. The node's cached
    // epoch view rotates on finalization, which trails the head, so at the
    // boundary itself it is still shuffling by the old epoch's entropy and
    // shares with the old cohort -- a run that aimed at the first slot of an
    // epoch saw the node open CE 134 to one co-guarantor instead of two even
    // though both views agreed on paper.
    //
    // Aimed from the *cached* epoch, not from the head. The epoch view
    // resolves the cached epoch and the one after it, so aiming at
    // `cached + 1` is resolvable by construction. Aiming from the head is
    // not: the run waits for the cache to catch up and then reads the head
    // again, and a head that crosses an epoch in between puts the target two
    // epochs past the cache, which resolves to nothing and leaves the whole
    // lane unexercised. Three runs in five did exactly that, all of them
    // near a boundary.
    let epoch = jam_types::epoch_period();
    let (cached_epoch_index, state_epoch_index) = ref_chain.epoch_views()?;
    let base = cached_epoch_index.max(state_epoch_index);
    let from = (base + 1) * epoch + EPOCH_SETTLE_SLOTS;
    let plan = ref_chain
        .submission_slot_for(nut_index as u16, from, SUBMISSION_MARGIN_SLOTS)?
        .ok_or_else(|| {
            m2_reference::chain::ChainError::Chain(format!(
                "no slot at or after {from} leaves {SUBMISSION_MARGIN_SLOTS} slots of its \
                 rotation for the node to act in"
            ))
        })?;
    eprintln!(
        "[assignment] aiming at slot {} (epoch {}), head is slot {} (epoch {})",
        plan.slot,
        plan.slot / epoch,
        ref_chain.next_slot(),
        ref_chain.next_slot() / epoch
    );
    let (cached_epoch, state_epoch) = ref_chain.epoch_views()?;
    let (cached_entropy, entropy1, entropy2) = ref_chain.assignment_entropy()?;
    eprintln!(
        "[assignment] entropy: cached {cached_entropy}  best-block[1] {entropy1}  \
         best-block[2] {entropy2}  -> cached matches {}",
        if cached_entropy == entropy2 {
            "entry 2 (the on-chain rule)"
        } else if cached_entropy == entropy1 {
            "entry 1 (one epoch ahead)"
        } else {
            "neither"
        }
    );
    eprintln!(
        "[assignment] cached epoch view {cached_epoch}, best-block state epoch {state_epoch}{}",
        if cached_epoch == state_epoch {
            ""
        } else {
            "  <-- CACHE LAGS THE STATE"
        }
    );
    eprintln!(
        "[assignment] reference head slot {} (epoch {}), submission slot {} (epoch {})",
        ref_chain.best_slot()?,
        ref_chain.best_slot()? / jam_types::epoch_period(),
        plan.slot,
        plan.slot / jam_types::epoch_period()
    );
    // The whole assignment at the submission slot, so a disagreement with the
    // node over who holds a core is visible in the run rather than inferred
    // from which peers it talked to.
    for core in 0..jam_types::core_count() {
        eprintln!(
            "[assignment] slot {} core {core}: storage {:?} epoch {:?}",
            plan.slot,
            ref_chain.guarantors_for(core, plan.slot),
            ref_chain.guarantors_for_in_epoch(core, plan.slot),
        );
    }
    // The honest submission first, then one per fault, a slot apart. A fault
    // sharing a slot with the honest submission would be graded against a
    // node already busy with it; a slot is six seconds, which is far more
    // than the node needs, since it opens CE 134 within milliseconds.
    use m2_reference::reports::PriorRotation;
    use m2_reference::reports::SubmissionFault::*;
    let mut plans = vec![m2_reference::reports::SubmissionSchedule {
        slot: plan.slot,
        core: plan.core,
        protocol: u16::from(jamnp_s::framing::CE133),
        co_guarantors: plan.co_guarantors.clone(),
        fault: None,
        imports: false,
        // N6's solicit has a submission of its own, two rotations out
        // (below). It is guaranteed and included there, and now that the
        // harness's own blocks carry assurances its report can also become
        // available -- which is what it was missing (`findings.md` §12,
        // §31). The honest package is what N3 and N4 grade and should not
        // carry a second job.
        solicits: false,
        // Not the not-a-guarantor fault, so no previous rotation is in question.
        prior_rotation: PriorRotation::Unresolved,
    }];
    // The CE 133 faults, then CE 146: the same package over the whole-bundle
    // protocol, honest and then over its own size cap.
    //
    // CE 146 gets the honest submission that CE 133 already has because
    // DESIGN §11 N3 grades it "as 133" -- the node should accept it and
    // share it with both co-guarantors just the same. What is not the same
    // is the framing: five messages instead of two, and a cap on the
    // work-package message alone rather than on it plus the core index. A
    // node that reads the bundle as one value gets neither right.
    //
    // The importing submission is not here. It comes after everything else
    // the run schedules, including N6's solicit, because it is the one
    // submission that waits on the node rather than on a clock -- see the
    // tail of this function.
    for (i, (protocol, fault, imports, solicits)) in [
        (jamnp_s::framing::CE133, Some(Oversized), false, false),
        (jamnp_s::framing::CE133, Some(Unauthorized), false, false),
        (
            jamnp_s::framing::CE133,
            Some(ExtrinsicSizeMismatch),
            false,
            false,
        ),
        (jamnp_s::framing::CE133, Some(NotAGuarantor), false, false),
        (jamnp_s::framing::CE146, None, false, false),
        (jamnp_s::framing::CE146, Some(Oversized), false, false),
    ]
    .into_iter()
    .enumerate()
    {
        let slot = plan.slot + SUBMISSION_SPACING_SLOTS * (i as u32 + 1);
        // Each fault needs the assignment at *its own* slot: the rotation
        // can turn between two of them, and a package aimed at the core the
        // NUT held before is the not-a-guarantor fault by accident.
        let Some(core) = ref_chain.core_for_in_epoch(nut_index as u16, slot)? else {
            // Past the epoch the view can resolve. Said out loud: this used
            // to drop submissions silently, and the rows then reported
            // themselves unexercised with no way to tell that from a node
            // that was never asked.
            eprintln!(
                "[assignment] dropping the CE {protocol} {fault:?} submission: slot {slot} \
                 is past the epoch the view resolves"
            );
            continue;
        };
        let addressed = if fault == Some(NotAGuarantor) {
            // Deliberately the core it does *not* hold.
            (core + 1) % jam_types::core_count()
        } else {
            core
        };
        // On two cores the core it does not hold now is the core it held one
        // rotation ago, and a guarantee may come from that rotation
        // (`reporting_assurance.tex:285-301`). So the fault cannot ask for
        // silence outright; it has to carry who the node could legitimately
        // have shared with. Issue #78, `findings.md` §89.
        let prior_rotation = if fault == Some(NotAGuarantor) {
            let rotation = jam_types::rotation_period();
            match slot.checked_sub(rotation) {
                None => PriorRotation::Unresolved,
                Some(before) => match ref_chain.guarantors_for_in_epoch(addressed, before)? {
                    None => PriorRotation::Unresolved,
                    Some(holders) if holders.contains(&(nut_index as u16)) => PriorRotation::Held(
                        holders
                            .into_iter()
                            .filter(|v| *v != nut_index as u16)
                            .collect(),
                    ),
                    Some(_) => PriorRotation::NotHeld,
                },
            }
        } else {
            PriorRotation::Unresolved
        };
        plans.push(m2_reference::reports::SubmissionSchedule {
            slot,
            core: addressed,
            protocol: u16::from(protocol),
            co_guarantors: ref_chain
                .guarantors_for_in_epoch(addressed, slot)?
                .unwrap_or_default()
                .into_iter()
                .filter(|v| *v != nut_index as u16)
                .collect(),
            fault,
            imports,
            solicits,
            prior_rotation,
        });
    }
    // N6's solicit, on a submission of its own: two rotations out, in the
    // slot that already sat empty between the last fault and the first
    // share. By then the honest report has freed the core, so this one is
    // guaranteed and included -- measured 2026-11-29 -- and with the
    // harness's blocks now carrying assurances it can become available too.
    if solicit_preimage {
        let slot = plan.slot + SUBMISSION_SPACING_SLOTS * plans.len() as u32;
        match ref_chain.core_for_in_epoch(nut_index as u16, slot)? {
            Some(core) => {
                eprintln!(
                    "[assignment] slot {slot} solicits on core {core}; the honest package took \
                     core {} at slot {}",
                    plan.core, plan.slot
                );
                plans.push(m2_reference::reports::SubmissionSchedule {
                    slot,
                    core,
                    protocol: u16::from(jamnp_s::framing::CE133),
                    co_guarantors: ref_chain
                        .guarantors_for_in_epoch(core, slot)?
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|v| *v != nut_index as u16)
                        .collect(),
                    fault: None,
                    imports: false,
                    solicits: true,
                    // Not the not-a-guarantor fault, so no previous rotation is in question.
                    prior_rotation: PriorRotation::Unresolved,
                });
            }
            // Said out loud rather than dropped: N6 with no solicit grades
            // nothing, and a reader needs to know the harness never asked.
            None => eprintln!(
                "[assignment] dropping the soliciting submission: slot {slot} is past the \
                 epoch the view resolves, so N6 has no precondition"
            ),
        }
    }
    // The importing submission, last of all.
    //
    // It names another package by hash, and a guarantor can only resolve
    // that hash once the guarantee for it is in a block it holds:
    // `available_data` reads the packages the chain has seen, not the ones
    // a peer mentioned. So this one does not go out on its slot -- it waits
    // for the precondition and re-aims at the slot the wait ends in (see
    // `submit_one`), which can be a long way after the slot planned here.
    //
    // Last, because the submissions go out in order on one task and a wait
    // here would push every later one off its own slot. N6's solicit sat
    // behind it until that was understood, and a solicit sent after the
    // rotation has turned is the not-a-guarantor fault by accident.
    //
    // The slot planned here is therefore a floor rather than an aim: the
    // earliest the harness is willing to ask, not when it expects to.
    let slot = plan.slot + SUBMISSION_SPACING_SLOTS * plans.len() as u32;
    match ref_chain.core_for_in_epoch(nut_index as u16, slot)? {
        Some(core) => plans.push(m2_reference::reports::SubmissionSchedule {
            slot,
            core,
            protocol: u16::from(jamnp_s::framing::CE133),
            co_guarantors: ref_chain
                .guarantors_for_in_epoch(core, slot)?
                .unwrap_or_default()
                .into_iter()
                .filter(|v| *v != nut_index as u16)
                .collect(),
            fault: None,
            imports: true,
            solicits: false,
            // Not the not-a-guarantor fault, so no previous rotation is in question.
            prior_rotation: PriorRotation::Unresolved,
        }),
        None => eprintln!(
            "[assignment] dropping the importing submission: slot {slot} is past the epoch the \
             view resolves, so N3's CE 134 mapping row and N4's CE 139/140 fetch row are not \
             exercised"
        ),
    }
    Ok(plans)
}

/// Wait until the chain's cached epoch view names the epoch its own head is
/// in.
///
/// `EpochInfo` is refreshed when a block is finalized, so it trails the head
/// by however far finality is behind. The lane plans one epoch ahead of the
/// head and the view resolves only the cached epoch and the next, so a cache
/// two or more epochs behind cannot answer for the slot the submission is
/// aimed at and no plan is made.
///
/// Bounded, and silent on expiry: a cache that never catches up leaves the
/// plan to fail on its own and report the rule unexercised, which is the
/// truth. Budgeted in protocol time against the same clock the slots come
/// from, so a virtual clock does not wait forever.
async fn wait_for_the_epoch_view_to_catch_up(ref_chain: &RefChain, budget_secs: u64) {
    let clock = jamnp_s::clock::current();
    let deadline = clock
        .mono_ms()
        .saturating_add((budget_secs / 2).saturating_mul(1000));
    while clock.mono_ms() < deadline {
        // An unreachable oracle is not something waiting will fix, and the
        // lane behind this will report its own failure in a moment.
        let Ok((cached, state)) = ref_chain.epoch_views() else {
            return;
        };
        if cached >= state {
            return;
        }
        clock
            .sleep(Duration::from_millis(NODE_READINESS_POLL_MS))
            .await;
    }
}

/// Stderr phase marker, so a run that stalls says which phase it stalled in.
///
/// A conformance run is minutes of mostly-silent waiting, and when one hangs
/// the node's own log is the only clock -- it shows the symptom and never the
/// phase. These lines are the harness's own clock.
pub(crate) fn phase(label: &str, started: std::time::Instant) {
    eprintln!("[phase] {label}: {:?}", started.elapsed());
}

/// Peer index the CE 133 builder is recorded under, defined beside the lane
/// that prints it so that both sides read the same number.
pub(crate) use m2_scenario::scenarios::n0::BUILDER_PEER;

/// Slots before the submission at which its package is built.
///
/// Two opposing bounds, both measured against a live node. Build against the
/// very head and the node refuses the submission: it has not imported that
/// block yet, so the anchor is unknown. Build far enough back and the anchor
/// ages out of recent history -- about eleven slots ahead is accepted and
/// about fourteen is not. A couple of slots sits inside both.
const PACKAGE_BUILD_LEAD_SLOTS: u32 = 2;

/// Open a builder connection to the NUT and submit this run's work package.
///
/// The package is built `PACKAGE_BUILD_LEAD_SLOTS` before the slot and the
/// connection dialled at it. Both are timing, not ceremony: the anchor has a
/// window, and a connection opened early and held idle is one QUIC closes
/// under us.
async fn submit_as_builder(
    addr: SocketAddr,
    expected_san: String,
    genesis_hash: [u8; 32],
    shared: m2_emu::emu::EmuShared,
) {
    let plan = shared.take_submission_plan();
    if plan.is_empty() {
        eprintln!("[builder] no submission plan to claim");
        return;
    }
    // What the run's first exporting package turned out to be, for the
    // submission that imports from it.
    //
    // The *first*, not the most recent. The import waits for the guarantee
    // for what it names to reach a block, and the earliest package has the
    // longest head start, so naming it is the shortest wait.
    //
    // This is the fallback. What the import would rather name is the
    // package the *harness* guaranteed and distributed, which is the whole
    // point of the CE 139/140 fetch row: a package the NUT guaranteed
    // itself leaves it holding the segments, so importing from one of those
    // asks it to fetch what it already has and the row reports itself
    // unexercised. But that package does not exist yet -- the distributor
    // composes it in its own slot, against an anchor that has not happened
    // when this runs -- so it is picked up below, not here.
    let mut exported: Option<m2_reference::reports::ImportSource> = None;
    for schedule in plan {
        // The harness's distribution, if it has gone out by now. Read per
        // submission rather than captured once: this task is spawned before
        // the observation window and the distribution happens inside it, so
        // a value read up front is always the planning-time rehearsal --
        // a package composed against an older anchor that is never sent,
        // never guaranteed and never included. Three live runs waited for
        // exactly that package to reach a block while the CE 135 inclusion
        // row beside them passed on the report that really went out.
        //
        // The importing submission is last precisely so this read happens
        // as late as the run allows.
        if schedule.imports {
            if let Some(distributed) = *m2_emu::emu::lock(&shared.harness_import_source) {
                eprintln!(
                    "[builder] importing from the harness's own package {}, which the NUT did \
                     not guarantee and holds no segment of",
                    hex8(&distributed.package_hash)
                );
                exported = Some(distributed);
            } else if let Some(from) = exported {
                eprintln!(
                    "[builder] the harness distributed nothing that exports, so the import \
                     falls back to package {}, which the NUT guaranteed itself and already \
                     holds the segments of; N4's CE 139/140 fetch row will report itself \
                     unexercised",
                    hex8(&from.package_hash)
                );
            }
        }
        if let Some(source) = submit_one(
            addr,
            &expected_san,
            genesis_hash,
            &shared,
            schedule,
            &exported,
        )
        .await
        {
            exported.get_or_insert(source);
        }
    }
}

/// Submit one scheduled package, honest or faulty.
///
/// A connection of its own per submission. They are a rotation apart, which
/// is far longer than QUIC holds an idle one open, and a builder that
/// submits twice on one connection would be relying on it surviving the gap.
///
/// Returns what this package exported, where it exported anything, so a
/// later submission can import from it.
async fn submit_one(
    addr: SocketAddr,
    expected_san: &str,
    genesis_hash: [u8; 32],
    shared: &m2_emu::emu::EmuShared,
    mut schedule: m2_reference::reports::SubmissionSchedule,
    exported: &Option<m2_reference::reports::ImportSource>,
) -> Option<m2_reference::reports::ImportSource> {
    sleep_until_slot(schedule.slot.saturating_sub(PACKAGE_BUILD_LEAD_SLOTS)).await;
    let importing = exported.as_ref().filter(|_| schedule.imports);
    if let Some(from) = importing {
        schedule = wait_for_the_exporting_guarantee(shared, from, schedule).await?;
    }
    let (plan, answer) = match shared.ref_chain.submission_now(&schedule, importing) {
        Ok(built) => built,
        Err(e) => {
            eprintln!("[builder] could not build the package: {e}");
            return None;
        }
    };
    if let Some(from) = plan.imports_from {
        eprintln!(
            "[builder] slot {} imports segment {} of package {}",
            schedule.slot,
            from.index,
            hex8(&from.package_hash)
        );
    }
    // The package carrying N6's solicit, named so the announcer can wait for
    // a block to carry it. Recorded here because this is where the hash
    // first exists: the package is composed near its own slot, long after
    // the run is planned.
    if schedule.solicits {
        *m2_emu::emu::lock(&shared.solicit_package) = Some(plan.package_hash);
        eprintln!(
            "[builder] slot {} solicits N6's preimage in package {}",
            schedule.slot,
            hex8(&plan.package_hash)
        );
    }
    // Read before the plan is handed to the sender, which consumes it.
    let produced = (plan.exports_count > 0).then_some(m2_reference::reports::ImportSource {
        package_hash: plan.package_hash,
        exports_root: plan.exports_root,
        index: 0,
    });
    eprintln!(
        "[builder] built for slot {} against head {}",
        schedule.slot,
        shared.ref_chain.next_slot()
    );

    sleep_until_slot(schedule.slot).await;

    // Only the honest submission's answer. Set for every submission, each
    // overwrote the last, so the hash the lane compared the node's report
    // against was whichever fault happened to be built last -- and the
    // harness was offering a co-guarantor signature for packages it had
    // deliberately broken.
    //
    // Installed here, at the submission, and not where the package is built.
    // The emulated co-guarantors answer every CE 134 out of this one cell,
    // because nothing a share carries names the package it is for: the
    // context's mappings are empty for a package that imports no segments,
    // and the bundle would have to go through the engine to be read as one
    // (`n3::shares_answering`). So the cell can only ever mean "the package
    // most recently submitted", and it has to change when that changes.
    //
    // Building is two slots ahead of the slot while submissions are one slot
    // apart, so a package built on schedule replaced the answer a whole slot
    // before the package it supersedes was even submitted. The importing
    // package waits for the exporting guarantee first, which lands its build
    // on top of the previous package's CE 134 exchange instead: the
    // co-guarantors sign the wrong report, the node rejects the signatures,
    // and a solicit carried by that package never reaches the chain, which
    // reports the whole N6 lane unexercised (issue #112, `findings.md` §91).
    if schedule.fault.is_none() {
        *shared
            .sharing_answer
            .lock()
            .expect("the sharing answer lock is never poisoned") = Some(answer);
    }
    let mut seed = [0u8; 32];
    seed[0] = 0xB0;
    seed[1] = 0xD1;
    use jamnp_s::transport::Transport as _;
    let connected = jamnp_s::transport::quic::QuicTransport
        .connect(
            jamnp_s::endpoint::EndpointConfig {
                genesis_hash,
                builder: true,
            },
            ed25519_consensus::SigningKey::from(seed),
            expected_san.to_string(),
            addr,
        )
        .await;
    let connection = match connected {
        Ok(connection) => connection,
        Err(e) => {
            eprintln!("[builder] could not connect as a builder: {e}");
            return None;
        }
    };
    m2_emu::report_io::spawn_package_sender(
        connection.clone(),
        plan,
        Arc::clone(&shared.trace),
        Arc::clone(&shared.obs),
        Arc::clone(&shared.submissions),
        Arc::clone(&shared.connection_ends),
        BUILDER_PEER,
    )
    .await;
    drop(connection);
    produced
}

/// Wait for the guarantee the importing submission depends on, and re-aim
/// the submission at the slot the wait ends in.
///
/// A package that imports by work-package hash is only submittable once the
/// guarantee for the package it names is in a block the node holds:
/// `available_data` reads the packages the chain has seen, not the ones a
/// peer mentioned. Sent before that, the submission is taken, the import
/// does not resolve and the node never shares -- which on the report reads
/// as a node refusing to share a package it was given, a failure the
/// harness caused.
///
/// This used to ask once and skip, which was fitted to importing from a
/// package the *node* guaranteed: the node is the actor at every step and
/// the slots between the two submissions are room enough. The import now
/// names the package the harness guaranteed and distributed, which reaches
/// a block only when the node wins an authoring slot -- one slot in six,
/// with six validators -- so the one check kept landing before it had.
///
/// Waiting asks the same question until the answer can be yes, rather than
/// guessing a constant that would have to be right about how long a node
/// takes to author. Which only works if the question can be answered at
/// all; see [`a_block_the_node_holds_carries`], where the first version of
/// this wait spent its whole budget on a predicate that was always false.
///
/// Re-aimed, because waiting moves the submission off its planned slot and
/// the rotation turns underneath it. A package addressed to the core the
/// NUT held before the wait is the not-a-guarantor fault by accident, and
/// the row would then fail the node for the harness's own timing.
///
/// `None` -- no submission at all -- when the budget runs out or the slot
/// the wait ends in is past what the epoch view resolves. Both are said out
/// loud: the rows behind this one report themselves unexercised, and a
/// reader has to be able to tell that from a node that was never asked.
/// Whether some block the node has carries a guarantee for `package`.
///
/// Both halves of the node's chain, because the import resolves against all
/// of it: the blocks the reference authored, which the harness announces
/// and the node imports, and the blocks the node authored itself.
///
/// Asking only the reference was wrong, and wrong in a way that always said
/// no. Nothing imports the node's blocks into the reference chain -- the
/// reference's guarantee pool holds what the harness composed and what the
/// node *distributed* to it over CE 135, and that is all its own authoring
/// can carry. For the package the harness guaranteed and distributed, the
/// node is the only side that will ever include it, so a check that read
/// the reference alone was asking a question whose answer could not become
/// yes. It sat under a twelve-slot wait and reported the row unexercised,
/// which reads on a green report exactly like a node that was never asked.
///
/// The old arrangement did not expose this: it imported from a package the
/// *node* guaranteed, and the node distributes those to the harness, which
/// pools them, so the reference's own blocks carried them too.
fn a_block_the_node_holds_carries(shared: &m2_emu::emu::EmuShared, package: &[u8; 32]) -> bool {
    shared.ref_chain.carries_package(package).unwrap_or(false)
        || a_nut_block_carries(&m2_emu::emu::lock(&shared.nut_blocks), package)
}

/// The node's half of that question, over the blocks it announced.
///
/// Split out so it can be tested: the reference half was never the one in
/// doubt.
fn a_nut_block_carries(blocks: &[m2_scenario::ctx::NutBlock], package: &[u8; 32]) -> bool {
    blocks.iter().any(|block| {
        block
            .block
            .extrinsic
            .guarantees
            .iter()
            .any(|guarantee| guarantee.report.package_spec.hash.0 == *package)
    })
}

async fn wait_for_the_exporting_guarantee(
    shared: &m2_emu::emu::EmuShared,
    from: &m2_reference::reports::ImportSource,
    schedule: m2_reference::reports::SubmissionSchedule,
) -> Option<m2_reference::reports::SubmissionSchedule> {
    let carried = wait_for(IMPORT_WAIT_SLOTS, || {
        a_block_the_node_holds_carries(shared, &from.package_hash).then_some(())
    })
    .await
    .is_some();
    if !carried {
        // What the wait could actually see, not only that it failed.
        //
        // The first two versions of this wait both expired every run, once
        // on a predicate that could not become true and once on a budget.
        // Neither was diagnosable from the line that said so, and each cost
        // a seven-minute run to tell apart. The chain the node holds is
        // visible from here, so it is printed: a reader can see at once
        // whether the node authored nothing, authored and carried other
        // packages, or carried this one too late.
        let blocks = m2_emu::emu::lock(&shared.nut_blocks);
        let carried_by_the_node: Vec<String> = blocks
            .iter()
            .flat_map(|block| {
                let slot = block.block.header.slot;
                block
                    .block
                    .extrinsic
                    .guarantees
                    .iter()
                    .map(move |g| format!("{}@{slot}", hex8(&g.report.package_spec.hash.0)))
            })
            .collect();
        eprintln!(
            "[builder] no block the node holds carried a guarantee for package {} within \
             {IMPORT_WAIT_SLOTS} slots, so it could not have resolved the import; not \
             submitting, and N3's CE 134 mapping row and N4's CE 139/140 fetch row report \
             themselves unexercised. The node announced {} block(s) by slot {}, carrying \
             {:?}",
            hex8(&from.package_hash),
            blocks.len(),
            m2_reference::chain::wall_clock_slot(),
            carried_by_the_node
        );
        return None;
    }
    // Where the wait actually ended, plus the lead the build needs. Never
    // earlier than planned: the wait can return on its first look, and the
    // slot the plan set is a floor that keeps the import behind the rest of
    // the run.
    let slot =
        (m2_reference::chain::wall_clock_slot() + PACKAGE_BUILD_LEAD_SLOTS).max(schedule.slot);
    if slot == schedule.slot {
        return Some(schedule);
    }
    let core = match shared.ref_chain.core_for_in_epoch(shared.nut_index, slot) {
        Ok(Some(core)) => core,
        Ok(None) => {
            eprintln!(
                "[builder] a block the node holds carries the guarantee for package {}, but \
                 only by slot {slot}, which is past the epoch the view resolves; not \
                 submitting the import",
                hex8(&from.package_hash)
            );
            return None;
        }
        Err(e) => {
            eprintln!("[builder] could not re-aim the importing submission: {e}");
            return None;
        }
    };
    let co_guarantors = match shared.ref_chain.guarantors_for_in_epoch(core, slot) {
        Ok(cohort) => cohort
            .unwrap_or_default()
            .into_iter()
            .filter(|v| *v != shared.nut_index)
            .collect(),
        Err(e) => {
            eprintln!("[builder] could not re-aim the importing submission: {e}");
            return None;
        }
    };
    eprintln!(
        "[builder] a block the node holds carries the guarantee for package {}; re-aiming \
         the importing submission from slot {} to slot {slot} on core {core}",
        hex8(&from.package_hash),
        schedule.slot
    );
    Some(m2_reference::reports::SubmissionSchedule {
        slot,
        core,
        co_guarantors,
        ..schedule
    })
}

/// Introduce N6's preimage as an ordinary, non-validator peer.
///
/// Three things have to be true before the node owes an answer, and only
/// one of them is about the wire. The preimage must be requested on chain
/// by the service (`simple.md:705-707`); the node must not already hold it,
/// which the run arranges by inventing the blob; and the announcer must be
/// a peer whose announcements the node accepts, which here means one whose
/// certificate key is not in the validator set -- polkajam refuses CE 142
/// from a validator it does not neighbour, on the peer class alone.
///
/// So this waits for the solicit to reach a block before it says anything.
/// Announcing earlier would grade the node on a request it had no reason to
/// make, and the row would fail a conforming node for the harness's timing.
async fn announce_preimage(
    addr: SocketAddr,
    expected_san: String,
    genesis_hash: [u8; 32],
    shared: m2_emu::emu::EmuShared,
    solicit_slot: Option<u32>,
) {
    let blob = m2_reference::reports::n6_preimage();

    // The package that carries the solicit, as the builder recorded it.
    // Polled rather than passed, because the builder composes it near its
    // own slot and the hash is not known when the run is planned.
    //
    // Budgeted from the slot the submission goes out in, not from here.
    // This task is spawned when the run is planned and the submission is
    // aimed into the *next* epoch, so a budget counted from now is spent
    // mostly on waiting for the slot to arrive: §31's second attempt
    // expired here, before the package it was waiting for had been built.
    let until_sent = solicit_slot
        .unwrap_or_default()
        .saturating_sub(m2_reference::chain::wall_clock_slot());
    let Some(package) = wait_for(until_sent + SOLICIT_WAIT_SLOTS, || {
        *m2_emu::emu::lock(&shared.solicit_package)
    })
    .await
    else {
        eprintln!("[preimage] the solicit submission never went out; N6 has no precondition");
        return;
    };

    // And then for the request itself to exist in the chain's state.
    //
    // Not for a block carrying the guarantee plus a fixed lead, which is
    // what this did until `findings.md` §41: a package reaches a block at
    // inclusion and the request appears only once it has accumulated, and
    // the distance between the two moved from one slot to five across runs
    // that differed only in validator index. Announcing inside that gap
    // fails a node that is right to say nothing.
    let requested = wait_for(SOLICIT_WAIT_SLOTS, || {
        shared
            .ref_chain
            .preimage_requested(jam_m2_oracle_proto::DEV_BOOTSTRAP_SERVICE_ID, &blob)
            .ok()
            .filter(|requested| *requested)
    })
    .await
    .is_some();
    if !requested {
        // Whether it reached a *block* is the next question after that one,
        // and the two have different answers and different fixes. A package
        // that was never guaranteed was aimed at an engaged core, which is
        // scheduling. One guaranteed and included that still did not
        // accumulate is waiting on availability, which is the plan covering
        // one erasure root (`findings.md` §31, §12). Said here because the
        // first run of this arrangement had to infer it from which core the
        // chain showed engaged.
        let included = shared
            .ref_chain
            .carries_package(&package)
            .map(|carried| {
                if carried {
                    "reached a block"
                } else {
                    "reached no block"
                }
            })
            .unwrap_or("could not be looked up");
        eprintln!(
            "[preimage] the solicit in package {} never reached the chain's state, and it {}; \
             not announcing, so N6 reports itself unexercised rather than failing the node for \
             our timing",
            hex8(&package),
            included
        );
        return;
    }
    *m2_emu::emu::lock(&shared.preimage_solicited) = true;

    // An ordinary peer: a key outside the validator set, and no builder
    // suffix. The builder's connection would do on the wire, but asking for
    // a builder slot is a different claim and this row is about what an
    // ordinary node may introduce.
    let mut seed = [0u8; 32];
    seed[0] = 0x6E;
    seed[1] = 0x06;
    use jamnp_s::transport::Transport as _;
    let connected = jamnp_s::transport::quic::QuicTransport
        .connect(
            jamnp_s::endpoint::EndpointConfig {
                genesis_hash,
                builder: false,
            },
            ed25519_consensus::SigningKey::from(seed),
            expected_san.clone(),
            addr,
        )
        .await;
    let connection = match connected {
        Ok(connection) => connection,
        Err(e) => {
            eprintln!("[preimage] could not connect as an ordinary peer: {e}");
            return;
        }
    };
    let expected_san_for_unsolicited = expected_san.clone();
    // The solicited one first, served honestly. This is the row that says
    // the node follows up, and the control for both rows below it.
    m2_emu::preimage_io::announce_and_serve(
        connection.clone(),
        jam_m2_oracle_proto::DEV_BOOTSTRAP_SERVICE_ID,
        blob,
        m2_emu::preimage_io::Solicited::OnChain,
        m2_emu::preimage_io::ServeAs::Announced,
        Arc::clone(&shared.trace),
        Arc::clone(&shared.obs),
        Arc::clone(&shared.preimages_announced),
        Arc::clone(&shared.preimage_requests),
        m2_scenario::scenarios::n6::ORDINARY_PEER,
    )
    .await;
    drop(connection);

    // Then one nobody asked for, on a connection of its own. The node must
    // not follow up: `simple.md:705-707` makes the follow-up conditional,
    // and without this the lane would pass a node that asked for everything
    // it was told about.
    //
    // A second connection rather than a second announcement on the first,
    // because the first has already been held for its ten seconds and a
    // node is not expected to reopen one it saw close (`:709-710`).
    let unsolicited = m2_reference::reports::n6_unsolicited_preimage();
    let mut seed = [0u8; 32];
    seed[0] = 0x6E;
    seed[1] = 0x07;
    let connected = jamnp_s::transport::quic::QuicTransport
        .connect(
            jamnp_s::endpoint::EndpointConfig {
                genesis_hash,
                builder: false,
            },
            ed25519_consensus::SigningKey::from(seed),
            expected_san_for_unsolicited,
            addr,
        )
        .await;
    let Ok(connection) = connected else {
        eprintln!("[preimage] could not connect to announce the unsolicited preimage");
        return;
    };
    m2_emu::preimage_io::announce_and_serve(
        connection.clone(),
        jam_m2_oracle_proto::DEV_BOOTSTRAP_SERVICE_ID,
        unsolicited,
        m2_emu::preimage_io::Solicited::Never,
        m2_emu::preimage_io::ServeAs::Announced,
        Arc::clone(&shared.trace),
        Arc::clone(&shared.obs),
        Arc::clone(&shared.preimages_announced),
        Arc::clone(&shared.preimage_requests),
        m2_scenario::scenarios::n6::ORDINARY_PEER,
    )
    .await;
    drop(connection);
}

/// Poll `f` once a slot for up to `slots`, returning its first `Some`.
async fn wait_for<T>(slots: u32, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    for _ in 0..slots {
        if let Some(found) = f() {
            return Some(found);
        }
        sleep_until_slot(m2_reference::chain::wall_clock_slot() + 1).await;
    }
    f()
}

/// Watch for a report the NUT guaranteed, and plan this run's availability
/// around it.
///
/// Every other plan is written before the observation window. This one
/// cannot be: it is built around an erasure root, and the only root the node
/// is obliged to serve shards for is one it published itself. A root the
/// harness guaranteed would be a root the node never held, and `NoData` on
/// it would read as a node that refuses to serve.
///
/// Gives up when the window runs out, in which case the N4 lane reports its
/// rules as unexercised -- which is the truth, and not a node that failed.
async fn plan_availability(
    reports: Arc<Mutex<Vec<m2_scenario::scenarios::n3::ReportSeen>>>,
    shard_count: Arc<Mutex<Option<u16>>>,
    planner: m2_emu::emu::AvailPlanner,
    // Where to publish an erasure root whose package exported nothing, once
    // the node has guaranteed one. Filled after the plan, not with it; see
    // the tail of this function.
    exportless_root: Arc<Mutex<Option<[u8; 32]>>>,
    budget_secs: u64,
    // Which index the NUT holds, for the assurance fault assignment: the
    // assurers are every validator but this one.
    nut_index: u16,
) {
    let deadline = jamnp_s::clock::current().wall_ms() + budget_secs * 1000;
    let spec = loop {
        if let Some(spec) = first_package_spec(&reports) {
            break spec;
        }
        if jamnp_s::clock::current().wall_ms() >= deadline {
            eprintln!(
                "[availability] the NUT published no report of its own inside the window; \
                 N4 has nothing to ask it for"
            );
            return;
        }
        jamnp_s::clock::current()
            .sleep(Duration::from_millis(m2_scenario::ctx::SLOT_PERIOD_MS))
            .await;
    };

    // Segment indices only where the package exported something. Asking for
    // segment 0 of a package that exports none is asking for a slice that
    // does not exist, and a node is right to refuse it.
    let segment_indices: Vec<u16> = (0..spec.exports_count.min(MAX_SEGMENTS_ASKED)).collect();
    let now = m2_reference::chain::wall_clock_slot();
    // Assure for the rest of the window, not a fixed stretch of it. The
    // node authors about one slot in six and a run cannot choose which, so
    // the only thing that reliably puts one of its slots among the offers
    // is offering in all of them.
    //
    // A fixed epoch's worth was not enough, and the way it failed is worth
    // keeping: a live run offered across slots 9880681..=9880692 while the
    // node authored 9880662, 9880670, 9880675 and then 9880693 -- one slot
    // past the last offer. Every inclusion row reported itself unexercised,
    // which reads exactly like a node that carried nothing.
    let left = deadline.saturating_sub(jamnp_s::clock::current().wall_ms());
    let assurance_slots = (left / m2_scenario::ctx::SLOT_PERIOD_MS)
        .saturating_sub(u64::from(ASSURANCE_TAIL_SLOTS))
        .max(u64::from(MIN_ASSURANCE_SLOTS)) as u32;
    let plan = m2_emu::avail_io::AvailPlan {
        erasure_root: spec.erasure_root,
        segments_root: spec.exports_root,
        shard_count: spec.erasure_shards,
        segment_indices,
        // The whole coded segment set, which is the tree a justification
        // proves against. Three different numbers meet here and only one is
        // right (`findings.md` §26):
        //
        // - what a run asks for, capped by `MAX_SEGMENTS_ASKED`;
        // - what the package exported, `exports_count`;
        // - what was actually coded, which is the exports **plus their
        //   import-proof pages**. `import_proof_pages` appends one page per
        //   `PROVEN_PER_SEGMENT` segments before the set is shard-coded, and
        //   `jam_types::max_export_segments` is this same formula at the
        //   maximum.
        segment_count: segment_tree_len(spec.exports_count),
        // A slot ahead, so the fetches have somewhere to finish before the
        // assurance that follows them.
        honest_slot: now + 1,
        assurance_slots,
        // Half honest, half spoiled. Either half has to contain a slot the
        // node authors the child of, or its row goes ungraded.
        spoiled_from: now + 1 + assurance_slots / 2,
        nut_index,
    };
    eprintln!(
        "[availability] planning against root {} coded into {} shards, {} segment(s)",
        hex8(&plan.erasure_root),
        plan.shard_count,
        plan.segment_indices.len()
    );
    *lock(&shard_count) = Some(plan.shard_count);
    planner.set(plan);

    // The plan is laid; now wait for a second root of a different shape.
    //
    // N5's CE 147 row checks a served bundle by erasure-coding it and
    // comparing roots, which works only where the package exported no
    // segments: the root pairs each validator's bundle-shard hash with the
    // root of its segment slices, and the harness does not hold the node's
    // segments. The plan's package exports four, deliberately, so that CE
    // 139/140/148 have something to ask for -- so the row needs a *different*
    // package, and the run already submits two that export nothing: the
    // importing submission and the soliciting one (`findings.md` §50).
    //
    // Here rather than in a task of its own because this function already
    // holds the reports, already has the budget, and has nothing left to do.
    loop {
        if let Some(root) = exportless_package_root(&reports) {
            eprintln!(
                "[availability] CE 147 can check a bundle against root {}: \
                 its package exported nothing",
                hex8(&root)
            );
            *lock(&exportless_root) = Some(root);
            return;
        }
        if jamnp_s::clock::current().wall_ms() >= deadline {
            // Said out loud, because the row this feeds reports itself as
            // "not recomputed" either way, and a reader needs to be able to
            // tell a node that served the wrong bytes from a run that never
            // had a root it could check.
            eprintln!(
                "[availability] no package the NUT guaranteed exported nothing; \
                 N5's CE 147 bundle-root row has no subject this run"
            );
            return;
        }
        jamnp_s::clock::current()
            .sleep(Duration::from_millis(m2_scenario::ctx::SLOT_PERIOD_MS))
            .await;
    }
}

/// The erasure root of the first report the NUT guaranteed whose package
/// exported no segments.
///
/// Not the first report: that one is the availability plan's, and it
/// exports. The importing and soliciting submissions both export nothing
/// and are guaranteed on their own cores several slots later, which is why
/// this is looked for over time rather than read once.
fn exportless_package_root(
    reports: &Arc<Mutex<Vec<m2_scenario::scenarios::n3::ReportSeen>>>,
) -> Option<[u8; 32]> {
    let seen = lock(reports);
    seen.iter().find_map(|report| {
        let mut input: &[u8] = &report.encoded_report;
        let decoded = <jam_std_common::WorkReport as jam_types::Decode>::decode(&mut input).ok()?;
        (decoded.package_spec.exports_count == 0).then_some(decoded.package_spec.erasure_root.0)
    })
}

/// Slots left unassured at the end of the window.
///
/// An assurance offered in the last slot of a run has no child block to be
/// carried in, because the run ends before one is authored and fetched. Two
/// slots of headroom keeps the final offers gradeable rather than reporting
/// themselves unexercised.
const ASSURANCE_TAIL_SLOTS: u32 = 2;

/// Fewest slots a run assures for, however little window is left.
///
/// A validator assures the head every slot, and an assurance is carried in
/// exactly one block: the child of the block it anchors. The node authors
/// about one slot in six, so a short stretch of offers leaves the inclusion
/// rows unexercised -- not failing, but saying nothing.
const MIN_ASSURANCE_SLOTS: u32 = 12;

/// Segments a package of `exports` exports is coded into.
///
/// The exports themselves plus one import-proof page per
/// `PROVEN_PER_SEGMENT` of them: `import_proof_pages` appends the pages to
/// the segment vector and the whole thing is erasure-coded together, so the
/// tree a CE 140 justification proves against is this size and not
/// `exports`.
///
/// The engine states the same formula at its maximum, in
/// `jam_types::max_export_segments`.
fn segment_tree_len(exports: u16) -> u32 {
    let exports = u32::from(exports);
    exports + exports.div_ceil(jam_types::PROVEN_PER_SEGMENT as u32)
}

/// Most segment indices a run asks for over CE 139/140.
///
/// A handful is enough to exercise the protocol; the point of the rows is
/// that the slices verify, not that every one of them is fetched.
const MAX_SEGMENTS_ASKED: u16 = 4;

/// What a report the NUT distributed says about its package's availability.
struct AvailSpec {
    erasure_root: [u8; 32],
    erasure_shards: u16,
    /// The root the package's exported segments sit under, which is what a
    /// CE 148 request names. A different root from `erasure_root`, and a
    /// different question.
    exports_root: [u8; 32],
    exports_count: u16,
}

/// Read the package spec out of the first report the NUT distributed.
///
/// Decoded from the bytes that came off the wire rather than from anything
/// the harness computed: the erasure root the node must serve shards for is
/// the one it published, whatever this harness would have derived.
fn first_package_spec(
    reports: &Arc<Mutex<Vec<m2_scenario::scenarios::n3::ReportSeen>>>,
) -> Option<AvailSpec> {
    let seen = lock(reports);
    let report = seen.first()?;
    let mut input: &[u8] = &report.encoded_report;
    let decoded = <jam_std_common::WorkReport as jam_types::Decode>::decode(&mut input).ok()?;
    Some(AvailSpec {
        erasure_root: decoded.package_spec.erasure_root.0,
        erasure_shards: decoded.package_spec.erasure_shards,
        exports_root: decoded.package_spec.exports_root.0,
        exports_count: decoded.package_spec.exports_count,
    })
}

/// Dial the NUT as an emulated validator and keep that connection up for as
/// long as the run lasts.
///
/// [`dial_nut`] returns when the connection ends, and the two call sites used
/// to discard that with `let _ =`. Where the emulated validator is the
/// preferred initiator the node is *right* to sit and wait for it
/// (`simple.md:70-80`), so a connection that died stayed dead: the node had
/// four peers for the rest of the run and the rows that needed the fifth
/// failed, in two different lanes, reading as two unrelated node defects
/// (`findings.md` §29).
///
/// So it re-dials, and says so. The delay is what keeps a node that is
/// refusing connections from being hammered; the run ends by aborting this
/// task, so there is no need to count attempts.
async fn hold_connection(
    index: usize,
    genesis_hash: [u8; 32],
    nut_addr: SocketAddr,
    nut_san: String,
    shared: m2_emu::emu::EmuShared,
) {
    loop {
        match m2_emu::emu::dial_nut(
            index,
            genesis_hash,
            nut_addr,
            nut_san.clone(),
            shared.clone(),
        )
        .await
        {
            Ok(reason) => eprintln!(
                "[connectivity] validator {index}: the connection to the NUT ended ({reason}); re-dialling"
            ),
            Err(e) => eprintln!("[connectivity] validator {index}: connection to the NUT: {e}"),
        }
        jamnp_s::clock::current().sleep(REDIAL_DELAY).await;
    }
}

/// How long to wait before dialling the NUT again after a connection ends.
///
/// Short enough that a run of 300 s loses little, long enough that a node
/// refusing connections is not dialled in a tight loop.
const REDIAL_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

fn hex8(bytes: &[u8; 32]) -> String {
    bytes[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Wait until `slot` begins.
async fn sleep_until_slot(slot: u32) {
    let target_ms = m2_emu::emu::slot_start_ms(slot);
    loop {
        let now = jamnp_s::trace::wall_ts();
        if now >= target_ms {
            return;
        }
        jamnp_s::clock::current()
            .sleep(Duration::from_millis(target_ms - now))
            .await;
    }
}

/// Slots between one scheduled CE 133 submission or CE 134 share and the
/// next.
///
/// Everything the lane schedules has to fit inside one epoch: it aims at the
/// start of `cached + 1`, and the epoch view resolves only that epoch, so a
/// slot past its end has no assignment to plan against and is dropped
/// silently. A rotation apart put the fourth submission at +12 of a
/// twelve-slot epoch, and two faults and both shares fell off the end --
/// they never went out and their rows reported themselves unexercised with
/// nothing to say why.
const SUBMISSION_SPACING_SLOTS: u32 = 1;

/// Slots the preimage announcer will wait for its precondition.
///
/// Generous, because every step it waits on is the node's: guaranteeing the
/// package, distributing the report, collecting assurances, authoring the
/// block that carries it and then accumulating it. A short wait would turn
/// a slow node into a lane that reports itself unexercised.
///
/// It is spent twice over -- once waiting for the submission to go out and
/// again for the request to reach state -- and the second wait starts when
/// the first ends, so the budget is per step rather than shared. The last
/// step alone, inclusion to accumulation, was measured between one and five
/// slots (`findings.md` §41).
const SOLICIT_WAIT_SLOTS: u32 = 12;

/// Slots the importing submission will wait for the guarantee it names to
/// reach a block.
///
/// It waits on the node winning an authoring slot and including the report
/// the harness distributed to it. With six validators that is one slot in
/// six, so the wait is long by construction and a short budget would report
/// the row unexercised on nothing worse than an unlucky rotation. Twelve
/// Twenty-four slots, two epochs. Not measured -- what expired the first
/// three runs was the import naming a package that was never sent, not a
/// budget that was too short, and raising this from twelve did not fix
/// anything. It is kept at the wider value because the cost of waiting is
/// a row that grades either way, while the cost of expiring early is a row
/// that reports itself unexercised, and those are not symmetric.
///
/// The line that reports an expiry prints what the node's blocks did carry,
/// so the next expiry is diagnosable from the log rather than from another
/// run.
const IMPORT_WAIT_SLOTS: u32 = 24;

/// Slots to let an epoch settle before submitting into it.
///
/// Zero, measured. Three was tried and made the lane strictly worse: five
/// consecutive runs scored no passes at all. Aiming that far out puts the
/// slot beyond the cached epoch view, which knows only the current epoch and
/// the next, and the submitted package's anchor ages out of recent history
/// over the longer wait. See findings.md 2.
const EPOCH_SETTLE_SLOTS: u32 = 0;

/// Seconds the node needs after a submission to share, be answered, build a
/// guarantee and distribute it. Measured at a few seconds in practice; this
/// leaves room for a slow one.
const MIN_SECS_AFTER_SUBMISSION: u64 = 30;

/// Reported when the observation window closes before the submission slot.
fn short_window_finding(wait_secs: u64, observe_secs: u64) -> Finding {
    Finding {
        severity: "soft".into(),
        spec_citation: "simple.md :351-376".into(),
        slot: None,
        evidence: "work-package plan".into(),
        message: format!(
            "the submission slot is {wait_secs} s away and the window is {observe_secs} s, so \
             N3 will not be exercised; the lane aims into the next epoch, so it needs at least \
             {} s",
            wait_secs + MIN_SECS_AFTER_SUBMISSION
        ),
    }
}

/// Reported when the harness could not pose the CE 133 row at all.
fn no_package_plan_finding(error: &m2_reference::chain::ChainError) -> Finding {
    Finding {
        severity: "soft".into(),
        spec_citation: "simple.md :351-376".into(),
        slot: None,
        evidence: "work-package plan".into(),
        message: format!("no work package submitted, so N3's CE 133 row is not exercised: {error}"),
    }
}

/// Probe the NUT port until a handshake succeeds or `timeout_secs` elapses.
async fn wait_for_nut(
    addr: SocketAddr,
    san: &str,
    genesis_hash: [u8; 32],
    timeout_secs: u64,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let attempt = connectivity::probe_nut(
            addr,
            san,
            genesis_hash,
            remaining.min(Duration::from_secs(1)),
        )
        .await;
        if attempt.connected {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

/// Map `run_connectivity`'s outcomes back onto emulator indices (outcomes are
/// ordered `initiate_now` then `wait_then_connect`) and report soft findings
/// for probes that never established a connection.
fn connectivity_findings(plan: &ConnectivityPlan, outcomes: &[ProbeOutcome]) -> Vec<Finding> {
    let n_now = plan.initiate_now.len();
    let mut findings = Vec::new();
    for (k, &i) in plan.initiate_now.iter().enumerate() {
        push_connectivity_finding(&mut findings, i, &outcomes[k]);
    }
    for (k, &i) in plan.wait_then_connect.iter().enumerate() {
        push_connectivity_finding(&mut findings, i, &outcomes[n_now + k]);
    }
    findings
}

fn push_connectivity_finding(findings: &mut Vec<Finding>, emu_index: usize, o: &ProbeOutcome) {
    if o.connected {
        return;
    }
    findings.push(Finding {
        severity: "soft".into(),
        spec_citation: "simple.md :5-99".into(),
        slot: None,
        evidence: "connectivity probe".into(),
        message: format!("emulated validator {emu_index} could not handshake with the NUT"),
    });
}

/// §7 `LaunchConfig` for a run: NUT on `base_port + validator_index`, IPv4-mapped loopback
/// public address, session dir as data path.
fn launch_config(
    keys: &keygen::GeneratedKeys,
    cli: &Cli,
    spec_path: std::path::PathBuf,
    m2_spec_path: std::path::PathBuf,
    peer_id: String,
) -> LaunchConfig {
    LaunchConfig {
        spec_path,
        m2_spec_path,
        ed25519_secret_hex: keys.nut_ed25519_secret_hex.clone(),
        bandersnatch_secret_hex: keys.nut_bandersnatch_secret_hex.clone(),
        listen: format!("[::]:{}", cli.base_port + cli.validator_index as u16),
        public_addr: format!(
            "::ffff:127.0.0.1:{}",
            cli.base_port + cli.validator_index as u16
        ),
        data_path: cli.session_dir.clone(),
        log_level: "info".to_string(),
        peer_id,
    }
}

/// The six validators' IPv4-mapped loopback addresses (`::ffff:127.0.0.1`).
fn loopback_ips() -> [[u8; 16]; VALIDATOR_COUNT] {
    let mut ips = [[0u8; 16]; VALIDATOR_COUNT];
    for ip in ips.iter_mut() {
        ip[10] = 0xff;
        ip[11] = 0xff;
        ip[12] = 127;
        ip[15] = 1;
    }
    ips
}

/// Map plan positions onto validator indices.
///
/// `ConnectivityPlan` holds positions into `emu_indices`, not validator
/// indices; the observation log is keyed by validator index.
fn peers_of(positions: &[usize], emu_indices: &[usize]) -> Vec<u16> {
    let mut peers: Vec<u16> = positions.iter().map(|&i| emu_indices[i] as u16).collect();
    peers.sort_unstable();
    peers
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn internal(e: impl std::fmt::Display) -> RunError {
    RunError::Internal(e.to_string())
}

fn startup(e: impl std::fmt::Display) -> RunError {
    RunError::Startup(e.to_string())
}

/// N7's flood: target stream rate, and how long to sustain it.
///
/// DESIGN §11 N7 says 500 CE 141 streams per second. Both numbers are fixed
/// here rather than scaled to the machine, so two runs are comparable; the
/// harness reports how many streams it actually got open, which is normally
/// well under the target because QUIC bounds concurrent streams per
/// connection long before the node has to do anything.
const FLOOD_RATE_PER_SEC: u32 = 500;
const FLOOD_DURATION: std::time::Duration = std::time::Duration::from_secs(5);

/// Flood the node from one connection and watch a second one (N7).
///
/// Two connections, and that is the whole design. A node that throttles or
/// drops the peer opening streams as fast as it can is defending itself,
/// which is correct; what the row asks is whether a *bystander* — an
/// ordinary peer doing nothing unusual — went on being answered. Measuring
/// on the flooder's own connection would grade the defence instead of the
/// damage.
async fn flood_node(
    addr: SocketAddr,
    expected_san: &str,
    genesis_hash: [u8; 32],
    data: Option<&crate::real::RealRunData>,
) -> Option<m2_scenario::scenarios::n7::FloodFacts> {
    use m2_emu::robustness;
    use m2_scenario::scenarios::n7::{FloodFacts, PROVOKER_PEER};

    let data = data?;
    let genesis = data.ref_chain.genesis_hash();
    let trace = std::sync::Mutex::new(jamnp_s::trace::Trace::default());

    let dial = async |nonce: u8| {
        let mut seed = [0u8; 32];
        seed[0] = 0x4F;
        seed[1] = nonce;
        use jamnp_s::transport::Transport as _;
        jamnp_s::transport::quic::QuicTransport
            .connect(
                jamnp_s::endpoint::EndpointConfig {
                    genesis_hash,
                    builder: false,
                },
                ed25519_consensus::SigningKey::from(seed),
                expected_san.to_string(),
                addr,
            )
            .await
    };
    let (Ok(flooder), Ok(bystander)) = (dial(0).await, dial(1).await) else {
        eprintln!("[n7] could not open the two connections the flood needs");
        return None;
    };

    let before: Vec<u32> = m2_emu::emu::lock(&data.nut_blocks)
        .iter()
        .map(|n| n.block.header.slot)
        .collect();
    // The first slot that *begins* once the flood is under way. The slot
    // the flood starts in is part-spent, and a turn the node took early in
    // it was taken before any load arrived, so counting it would attribute
    // to the flood something the flood cannot have caused.
    let window_first = m2_reference::chain::wall_clock_slot() + 1;

    // The flood and the bystander's question run together: asking after it
    // stopped would measure recovery, which is the other row.
    let flooding = robustness::flood_streams(
        &flooder,
        PROVOKER_PEER,
        jamnp_s::framing::CE141,
        FLOOD_RATE_PER_SEC,
        FLOOD_DURATION,
        &trace,
    );
    let watching = async {
        // Let the flood build before asking, or the question lands while
        // the node is still idle and answers something that proves nothing.
        jamnp_s::clock::current().sleep(FLOOD_DURATION / 2).await;
        robustness::connection_answers(&bystander, PROVOKER_PEER, genesis, &trace).await
    };
    let (streams_opened, during) = tokio::join!(flooding, watching);

    let after = robustness::connection_answers(&bystander, PROVOKER_PEER, genesis, &trace).await;
    let flooder_survived = flooder.end_reason().is_none();
    eprintln!(
        "[n7] flood: {streams_opened} streams at a target of {FLOOD_RATE_PER_SEC}/s; \
         bystander answered during: {during}, after: {after}; flooder survived: {flooder_survived}"
    );
    drop(flooder);
    drop(bystander);

    // A couple of slots so an authoring turn can land.
    sleep_until_slot(m2_reference::chain::wall_clock_slot() + 2).await;
    let all_nut_slots: Vec<u32> = m2_emu::emu::lock(&data.nut_blocks)
        .iter()
        .map(|n| n.block.header.slot)
        .collect();
    let authored_during: Vec<u32> = all_nut_slots
        .iter()
        .copied()
        .filter(|slot| !before.contains(slot))
        .collect();
    // The slot now in progress is still the node's to author in, so the
    // window ends with the last one that is over.
    let window_last = m2_reference::chain::wall_clock_slot().saturating_sub(1);
    // A turn the node lost to a pooled false assurance is §22's defect, not
    // the flood's, and both rows can see the same slot: the emulated
    // validators go on offering faulty assurances while the flood runs.
    // Attributing it twice would read as two defects. N4's row owns that
    // slot, so this one gives it up -- the same rule, from the same helper,
    // so the two cannot drift apart.
    let lost = crate::real::LostTurns {
        slots: m2_emu::emu::lock(&data.lost_slots).clone(),
        chain: data
            .ref_chain
            .chain_blocks()
            .unwrap_or_default()
            .iter()
            .map(|block| (block.header.slot, block.header.hash().0))
            .collect(),
    };
    let explained: Vec<u32> = m2_emu::emu::lock(&data.assurances_offered)
        .iter()
        // Only `EmptyCore` reaches block composition; the other two faults
        // are refused on arrival and were never in the pool to cost
        // anything (`findings.md` §22).
        .filter(|offer| {
            matches!(
                offer.fault,
                Some(m2_scenario::scenarios::n4::AssuranceFaultKind::EmptyCore)
            )
        })
        .filter_map(|offer| lost.turn_lost_on(offer.anchor, offer.sent_in_slot))
        .collect();
    let turns_missed = turns_missed_in_window(
        &lost.slots,
        &all_nut_slots,
        &explained,
        window_first,
        window_last,
    );
    if !turns_missed.is_empty() {
        eprintln!(
            "[n7] flood: the node owned slots {turns_missed:?} in {window_first}..={window_last} \
             and no block of its for them reached the harness"
        );
    }

    Some(FloodFacts {
        target_rate_per_sec: FLOOD_RATE_PER_SEC,
        duration_ms: FLOOD_DURATION.as_millis() as u64,
        streams_opened,
        flooder_survived,
        served_bystander_during: Some(during),
        served_bystander_after: Some(after),
        authored_during,
        turns_missed,
    })
}

/// The turns the node dropped inside the flood window.
///
/// Both conditions are necessary and the row's honesty rests on them
/// (`findings.md` §42):
///
/// - **`lost` says the slot was the node's.** `drive_slots` records a slot
///   only where the reference engine declined to author it, which is how
///   the engine says that slot belongs to the NUT, and only where the head
///   had not already passed it.
/// - **No block of the node's for it ever arrived.** The engine looks at
///   the start of a slot and the node may author part-way through it, so
///   `lost` on its own over-counts. Checked against every NUT block of the
///   run rather than the ones inside the window, because a block adopted
///   late still proves the turn was taken.
///
/// Outside `first..=last` nothing is attributed: the slot the flood began
/// in is part-spent before any load arrives, and the slot in progress when
/// the measurement ends is one the node can still author in.
///
/// `explained` are the slots N4's row has already attributed to a pooled
/// false assurance (§22). They are the flood's only where the flood is what
/// cost them, and it is not: the emulated validators go on offering faulty
/// assurances while the flood runs, so without this the same lost slot
/// would be reported twice, by two lanes, as two defects.
fn turns_missed_in_window(
    lost: &[u32],
    nut_slots: &[u32],
    explained: &[u32],
    first: u32,
    last: u32,
) -> Vec<u32> {
    lost.iter()
        .copied()
        .filter(|slot| (first..=last).contains(slot))
        .filter(|slot| !nut_slots.contains(slot))
        .filter(|slot| !explained.contains(slot))
        .collect()
}

/// How long to let the node re-sync and get a chance to author after a
/// restart.
///
/// Eight slots, which is longer than it looks it needs to be. The tiny
/// preset has six validators, so a turn comes round about every six slots —
/// but under Safrole the turns come from tickets, not a rotation, so six is
/// a median rather than a guarantee. `sessions/n7-5` waited four and the
/// node never got a turn, leaving the authoring row with nothing to grade;
/// eight makes that the exception rather than the coin-flip it was.
///
/// A node that needs longer still is reported as not having resumed, which
/// the soft row says in those words rather than calling it broken.
const RESTART_RECOVERY_SLOTS: u32 = 8;

/// Kill the node, start it again, and record what it did (N7).
///
/// Returns the facts and the relaunched process, or `None` for the process
/// if it could not be brought back — in which case the hard row fails, which
/// is the correct verdict rather than an error that abandons the run.
#[allow(clippy::too_many_arguments)]
async fn restart_the_node(
    process: launch::NutProcess,
    cmd: &str,
    session_dir: &std::path::Path,
    nut_addr: SocketAddr,
    nut_san: &str,
    genesis_hash: [u8; 32],
    startup_timeout: u64,
    data: Option<&crate::real::RealRunData>,
) -> (
    Option<m2_scenario::scenarios::n7::RestartFacts>,
    Option<launch::NutProcess>,
) {
    use m2_scenario::scenarios::n7::RestartFacts;

    // The slots it authored in before the kill, which is the only basis this
    // harness has for saying when it was next due.
    let Some(data) = data else {
        return (None, None);
    };
    let before: Vec<u32> = m2_emu::emu::lock(&data.nut_blocks)
        .iter()
        .map(|n| n.block.header.slot)
        .collect();

    let killed_at_wall_ms = jamnp_s::clock::current().wall_ms();
    eprintln!("[n7] killing the node at wall {killed_at_wall_ms} ms");
    if let Err(e) = launch::kill(process).await {
        eprintln!("[n7] could not reap the node: {e}");
    }

    let relaunched = match launch::spawn_tagged(cmd, session_dir, ".restart").await {
        Ok(process) => process,
        Err(e) => {
            eprintln!("[n7] the node could not be relaunched: {e}");
            return (
                Some(RestartFacts {
                    killed_at_wall_ms,
                    restarted_at_wall_ms: jamnp_s::clock::current().wall_ms(),
                    served_again: Some(false),
                    authored_after: Vec::new(),
                    first_due_slot: next_due_slot(&before),
                }),
                None,
            );
        }
    };
    // The restart's own probe writes here. The run's shared trace belongs
    // to the emulator's tasks, which are still running; a second writer at
    // teardown time would interleave into the trace file mid-record.
    let restart_trace = std::sync::Mutex::new(jamnp_s::trace::Trace::default());
    let came_up = wait_for_nut(nut_addr, nut_san, genesis_hash, startup_timeout).await;
    let restarted_at_wall_ms = jamnp_s::clock::current().wall_ms();
    eprintln!("[n7] relaunched; back on its port: {came_up}");

    // Does it serve again? Asked from a connection of its own, as the
    // liveness row is, so this says the node recovered rather than that some
    // earlier connection did.
    let served_again = if came_up {
        let mut seed = [0u8; 32];
        seed[0] = 0x4E;
        seed[1] = 0xFE;
        use jamnp_s::transport::Transport as _;
        match jamnp_s::transport::quic::QuicTransport
            .connect(
                jamnp_s::endpoint::EndpointConfig {
                    genesis_hash,
                    builder: false,
                },
                ed25519_consensus::SigningKey::from(seed),
                nut_san.to_string(),
                nut_addr,
            )
            .await
        {
            Ok(connection) => {
                let serves = m2_emu::robustness::connection_still_serves(
                    &connection,
                    m2_scenario::scenarios::n7::PROVOKER_PEER,
                    data.ref_chain.genesis_hash(),
                    &restart_trace,
                )
                .await;
                drop(connection);
                Some(serves)
            }
            Err(e) => {
                eprintln!("[n7] could not reconnect after the restart: {e}");
                Some(false)
            }
        }
    } else {
        Some(false)
    };

    // Give it slots to catch up and take a turn.
    let resume_from = m2_reference::chain::wall_clock_slot();
    sleep_until_slot(resume_from + RESTART_RECOVERY_SLOTS).await;
    let authored_after: Vec<u32> = m2_emu::emu::lock(&data.nut_blocks)
        .iter()
        .map(|n| n.block.header.slot)
        .filter(|slot| !before.contains(slot))
        .collect();
    eprintln!(
        "[n7] after the restart the node served: {served_again:?}; authored slots {authored_after:?}"
    );

    (
        Some(RestartFacts {
            killed_at_wall_ms,
            restarted_at_wall_ms,
            served_again,
            authored_after,
            first_due_slot: next_due_slot(&before),
        }),
        Some(relaunched),
    )
}

/// When the node is next due to author, inferred from the slots it authored
/// in before the restart.
///
/// **Inference, not schedule.** This harness has no "who authors slot `s`"
/// oracle: the reference chain authors for every validator *but* the node,
/// so the node's turns are the gaps. Where the node took its turns at a
/// steady stride — one per validator-set rotation, which is what the tiny
/// preset produces — the next one is the last plus that stride.
///
/// Returns `None` from fewer than two observed blocks or an irregular
/// stride, and the row then reports itself unexercised. That is the right
/// answer: a due slot guessed wrong would fail a node for the guess.
fn next_due_slot(before: &[u32]) -> Option<u32> {
    let mut slots: Vec<u32> = before.to_vec();
    slots.sort_unstable();
    slots.dedup();
    if slots.len() < 2 {
        return None;
    }
    let strides: Vec<u32> = slots.windows(2).map(|w| w[1] - w[0]).collect();
    let first = strides[0];
    if !strides.iter().all(|s| *s == first) {
        return None;
    }
    slots.last().map(|last| last + first)
}

/// How many slots into the run before N7 provokes the node.
///
/// Late enough that the other lanes have their connections established and
/// their early work done, so a node that answers a provocation by closing
/// connections has already been observed behaving normally — the difference
/// between "it was broken" and "we broke it" is the ordering here.
const PROVOKE_AFTER_SLOTS: u32 = 6;

/// How long N7 holds a stream open saying nothing.
///
/// DESIGN §11 N7 says 30 s. The number is the harness's patience, not a
/// bound the NP sets: a node that reclaims the stream at 31 s is reported
/// as having held it, so the row is soft and says how long it waited.
const SLOW_LORIS_SILENCE: std::time::Duration = std::time::Duration::from_secs(30);

/// Open streams the node should refuse, and record what survived (N7).
///
/// Every provocation gets a **fresh connection**. Two reasons, and the
/// second is the one that matters: a node that closes the connection on the
/// first provocation would otherwise leave the rest with nothing to send on,
/// so the lane would report one finding and three absences; and reuse is
/// measured on the connection the provocation was sent to, which only means
/// anything if that connection carried the provocation and nothing else.
///
/// Liveness is measured last and on a connection of its own, because it asks
/// a different question — whether the *node* survived, not whether the
/// connection did.
async fn provoke_node(
    addr: SocketAddr,
    expected_san: String,
    genesis_hash: [u8; 32],
    shared: m2_emu::emu::EmuShared,
) {
    use m2_emu::robustness;
    sleep_until_slot(m2_reference::chain::wall_clock_slot() + PROVOKE_AFTER_SLOTS).await;
    let genesis = shared.ref_chain.genesis_hash();

    // An ordinary peer, as N6 uses: a key outside the validator set. A
    // validator's connection would do on the wire, but provoking from one
    // conflates "what does it do with a bad stream" with "what does it do
    // with a bad stream from a peer it has duties toward".
    let dial = async |nonce: u8| {
        let mut seed = [0u8; 32];
        seed[0] = 0x4E;
        seed[1] = nonce;
        use jamnp_s::transport::Transport as _;
        jamnp_s::transport::quic::QuicTransport
            .connect(
                jamnp_s::endpoint::EndpointConfig {
                    genesis_hash,
                    builder: false,
                },
                ed25519_consensus::SigningKey::from(seed),
                expected_san.clone(),
                addr,
            )
            .await
    };

    // The faults, in increasing order of how much the node has to read
    // before it can object: a kind byte naming no protocol, then a message
    // that ends early, then one that is complete with junk behind it.
    for (nonce, which) in [(0u8, 0u8), (1, 1), (2, 2), (3, 3), (4, 4)].iter() {
        let connection = match dial(*nonce).await {
            Ok(connection) => connection,
            Err(e) => {
                eprintln!("[n7] could not connect to provoke ({which}): {e}");
                continue;
            }
        };
        let mut provocation = match which {
            0 => {
                robustness::unknown_kind(
                    &connection,
                    m2_scenario::scenarios::n7::PROVOKER_PEER,
                    robustness::UNASSIGNED_IN_RANGE,
                    &shared.trace,
                )
                .await
            }
            1 => {
                robustness::unknown_kind(
                    &connection,
                    m2_scenario::scenarios::n7::PROVOKER_PEER,
                    robustness::UNASSIGNED_OUT_OF_RANGE,
                    &shared.trace,
                )
                .await
            }
            2 => {
                robustness::truncated_message(
                    &connection,
                    m2_scenario::scenarios::n7::PROVOKER_PEER,
                    jamnp_s::framing::CE128,
                    4096,
                    8,
                    &shared.trace,
                )
                .await
            }
            4 => {
                // Opened, named, and then silent. Last of the five because
                // it is the only one that costs real time: the fault is the
                // wait, so the harness has to out-wait the node's protocol
                // timeout to learn whether it has one.
                robustness::slow_loris(
                    &connection,
                    m2_scenario::scenarios::n7::PROVOKER_PEER,
                    jamnp_s::framing::CE128,
                    SLOW_LORIS_SILENCE,
                    &shared.trace,
                )
                .await
            }
            _ => {
                // A real CE 128 request, so what the node objects to is the
                // junk behind it and not the request itself.
                use jam_types::{Encode, HeaderHash};
                use jamnp_s::codec::ce128_129::{BlockRequest, Direction};
                let request = BlockRequest {
                    header_hash: HeaderHash::from(genesis),
                    direction: Direction::AscendingExclusive,
                    max_blocks: 1,
                };
                robustness::trailing_bytes(
                    &connection,
                    m2_scenario::scenarios::n7::PROVOKER_PEER,
                    jamnp_s::framing::CE128,
                    &request.encode(),
                    16,
                    &shared.trace,
                )
                .await
            }
        };
        provocation.connection_reusable = Some(
            robustness::connection_still_serves(
                &connection,
                m2_scenario::scenarios::n7::PROVOKER_PEER,
                genesis,
                &shared.trace,
            )
            .await,
        );
        eprintln!(
            "[n7] {} -> the node {}; connection reusable: {}",
            provocation.fault.describe(),
            provocation.outcome.describe(),
            provocation.connection_reusable.unwrap_or(false)
        );
        m2_emu::emu::lock(&shared.provocations).push(provocation);
        drop(connection);
    }

    // And is the node still there at all? A fresh connection, because the
    // ones above may have been closed on purpose and that is not the
    // question this row asks.
    let alive = match dial(0xFF).await {
        Ok(connection) => {
            let serves = robustness::connection_still_serves(
                &connection,
                m2_scenario::scenarios::n7::PROVOKER_PEER,
                genesis,
                &shared.trace,
            )
            .await;
            drop(connection);
            serves
        }
        Err(e) => {
            eprintln!("[n7] the node refused a fresh connection after the provocations: {e}");
            false
        }
    };
    *m2_emu::emu::lock(&shared.nut_alive_after) = Some(alive);
}

/// The first four bytes of a hash, hex, for a log line.
fn short_hash(hash: &[u8; 32]) -> String {
    hash[..4].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `current_epoch_start_slot` divides the wall-clock slot by
    /// `epoch_period`, which is process-wide state. Read before the tiny
    /// parameters are applied it uses 600 instead of 12, and genesis lands up
    /// to 599 slots back rather than 11 -- a chain the node must import and
    /// finalize before it will accept a single ticket.
    #[test]
    fn the_genesis_anchor_uses_the_tiny_epoch_period() {
        jamnp_s::params::fuzz()
            .apply()
            .expect("tiny parameters apply");
        let period = jam_types::epoch_period();
        let anchor = m2_reference::chain::current_epoch_start_slot();
        let now = m2_reference::chain::wall_clock_slot();
        assert_eq!(anchor % period, 0, "the anchor is an epoch boundary");
        assert!(
            now - anchor < period,
            "genesis is anchored inside the current epoch: {now} - {anchor} >= {period}"
        );
    }

    /// A slot the engine declined and the node then filled is not a turn
    /// dropped. The engine looks at the start of a slot and the node may
    /// author part-way through it, so without this the row would fail a
    /// node that authored every block it owed.
    #[test]
    fn a_slot_the_node_filled_late_is_not_a_missed_turn() {
        assert_eq!(
            turns_missed_in_window(&[100, 101, 102], &[101], &[], 100, 102),
            vec![100, 102]
        );
    }

    /// And the window is closed at both ends: the slot the flood started in
    /// is part-spent before any load arrives, and the one in progress when
    /// the measurement ends is still the node's to author in.
    #[test]
    fn turns_outside_the_flood_window_are_not_attributed_to_it() {
        assert_eq!(
            turns_missed_in_window(&[99, 100, 103], &[], &[], 100, 102),
            vec![100]
        );
        assert!(turns_missed_in_window(&[99, 103], &[], &[], 100, 102).is_empty());
    }

    /// A turn N4's row has already attributed to a pooled false assurance
    /// belongs to that row, not this one. The live run of 2026-11-27 shows
    /// why it matters: the node lost slot 10007820 to validator 2's
    /// `EmptyCore` assurance, and the emulated validators go on offering
    /// those while the flood runs, so the two windows can hold the same
    /// slot (`findings.md` §22, §42).
    #[test]
    fn a_turn_a_false_assurance_cost_is_not_the_floods() {
        assert_eq!(
            turns_missed_in_window(&[100, 101], &[], &[101], 100, 102),
            vec![100]
        );
        assert!(turns_missed_in_window(&[101], &[], &[101], 100, 102).is_empty());
    }

    /// A node that owned nothing in the window has dropped nothing, which
    /// is the arm that keeps the row from failing a node for the harness's
    /// timing (`findings.md` §5).
    #[test]
    fn an_empty_window_reports_no_missed_turns() {
        assert!(turns_missed_in_window(&[], &[100, 101], &[], 100, 102).is_empty());
        assert!(turns_missed_in_window(&[100], &[100], &[], 100, 102).is_empty());
    }

    /// The planner and the lane have to mean the same thing by "early enough
    /// to forward". They are in different crates and neither can see the
    /// other's constant, so the phases they admit are compared directly here:
    /// a planner that ran ahead of the rule would schedule deliveries the
    /// lane then declines to judge, and one that lagged would wait out epochs
    /// it had no need to.
    #[test]
    fn forwardable_phases_match_the_judged_rule() {
        jamnp_s::params::fuzz()
            .apply()
            .expect("tiny parameters apply");
        let period = jam_types::epoch_period();
        let tail = jam_types::epoch_tail_start();
        let last =
            m2_reference::tickets::last_forwardable_phase().expect("tiny leaves room to forward");
        for phase in 0..period {
            assert_eq!(
                phase <= last,
                m2_scenario::ctx::leaves_room_to_forward(41 * period + phase, period, tail),
                "phase {phase} is judged one way and planned the other"
            );
        }
    }

    /// The lane grades which validator the node proxied a ticket to, and the
    /// reference assigns which validator the emulator proxies to. They are in
    /// different crates -- `m2-scenario` holds `m2-reference` only as a
    /// dev-dependency, so the lane carries its own copy of the rule -- and a
    /// drift between them would have the harness send a ticket to one
    /// validator while faulting the node for not choosing another.
    #[test]
    fn proxy_rule_matches_the_reference() {
        jamnp_s::params::fuzz()
            .apply()
            .expect("tiny parameters apply");
        let val_count = usize::from(jam_types::max_val_count());
        // Ids that exercise the whole modulus, the boundaries of the four
        // bytes the rule reads, and bytes outside them that it must ignore.
        let mut ids: Vec<[u8; 32]> = (0u8..=32).map(|b| [b; 32]).collect();
        for tail in [
            [0u8, 0, 0, 0],
            [0xff, 0xff, 0xff, 0xff],
            [1, 0, 0, 7],
            [0, 0, 0, 5],
        ] {
            let mut id = [0xa5u8; 32];
            id[28..32].copy_from_slice(&tail);
            ids.push(id);
        }
        for id in ids {
            assert_eq!(
                usize::from(m2_scenario::ctx::proxy_index(&id, val_count)),
                m2_reference::tickets::proxy_index(&id, val_count),
                "the lane and the reference disagree about the proxy for {:02x?}",
                &id[28..32],
            );
        }
    }

    /// A plan that proxies nothing to the NUT has no forwarding duty to
    /// exercise, so a late window is as good as an early one and waiting an
    /// epoch for it buys nothing. A plan that does proxy to the NUT is worth
    /// the wait, because every CE 131 in it goes out at the window's first
    /// slot and a late first slot owes no forward at all.
    #[test]
    fn a_late_window_is_traded_only_when_a_ticket_is_proxied_to_the_nut() {
        jamnp_s::params::fuzz()
            .apply()
            .expect("tiny parameters apply");
        let period = jam_types::epoch_period();
        let target_epoch = 42;
        let scheduled = |delivery| ScheduledTicket {
            ticket: m2_reference::tickets::EmulatedTicket {
                id: [0u8; 32],
                author: 0,
                attempt: 0,
                proof: [0u8; 784],
                proxy: 0,
            },
            delivery,
            fault: None,
            plan_index: 0,
            slot: 0,
            target_epoch,
        };
        let proxied = [scheduled(TicketDelivery::Ce131)];
        let broadcast_only = [scheduled(TicketDelivery::Ce132)];

        assert!(
            this_epoch_is_a_waste(41 * period, &[], target_epoch),
            "an empty plan measures nothing whatever the phase"
        );
        // Phase 0: the whole lottery is ahead, so nothing is traded.
        assert!(!this_epoch_is_a_waste(41 * period, &proxied, target_epoch));
        // Phase 8: still inside the submission window, but a CE 131 landing
        // there is one no proxy owes a forward for.
        assert!(this_epoch_is_a_waste(
            41 * period + 8,
            &proxied,
            target_epoch
        ));
        assert!(
            !this_epoch_is_a_waste(41 * period + 8, &broadcast_only, target_epoch),
            "no CE 131 in the plan means no duty to wait for"
        );
    }

    /// Seeding has to be callable again once the clock has moved: ticket
    /// generation that overran its epoch tops the chain up before proving
    /// afresh. Seeding from genesis each time re-authors a slot the chain
    /// already holds, which is an error — and that error aborted the whole
    /// run before any report was written.
    ///
    /// Anchored to the current epoch, exactly as a live run anchors it: on the
    /// slot-0 dev spec the gap between genesis and now is nine million slots,
    /// and seeding it would author every one of them.
    #[test]
    fn seed_past_slots_can_be_called_again() -> Result<(), m2_reference::chain::ChainError> {
        // Before the anchor is read, exactly as `run` does it. The parameters
        // are process-wide, so a test that reads the anchor first gets
        // whichever set some other test happened to install: with the default
        // 600-slot epoch genesis lands up to 599 slots back, `tiny_spec` then
        // installs the tiny set anyway, and seeding authors every one of those
        // slots until the test is killed. That is a flake in the suite, not in
        // the harness -- `run` applies these first -- but it has aborted a
        // whole test run twice.
        jamnp_s::params::fuzz()
            .apply()
            .expect("tiny parameters apply");
        let chain = anchored_chain_for(40000, 5)?;
        let head = chain.best_slot()?;

        // The second call is the regression: seeding from genesis would try to
        // re-author a slot the chain already holds, which `author_block`
        // rejects. It may legitimately fill a slot or two -- seeding takes
        // seconds and a slot is six of them -- but never one at or behind the
        // head, and it must not fail.
        let second = seed_past_slots(&chain).expect("seeding resumes instead of re-authoring");
        assert!(
            chain.best_slot()? >= head,
            "the head only ever moves forward"
        );
        assert_eq!(
            chain.best_slot()? - head,
            second as u32,
            "the second call authored exactly the slots the clock had moved on by"
        );
        Ok(())
    }

    /// The whole guaranteeing path on one trivial work item: a package, the
    /// report it refines to, the bundle, and a guarantee signed by the
    /// validators holding the core.
    ///
    /// Here rather than in `m2-reference` because it needs a chain whose
    /// genesis is anchored to the current epoch. An unanchored one refuses
    /// twice over -- the guarantee's slot names an epoch the state has never
    /// heard of, and once past that, genesis is far too old to be a lookup
    /// anchor -- and anchoring is `spec::tiny_spec`'s job, which lives here.
    ///
    /// It also measures what refining costs on the interpreter backend, which
    /// `RefChain` forces because the compiler backend needs a userfaultfd
    /// sandbox. N3 schedules work packages into slots, so the figure decides
    /// whether that calendar is realistic.
    /// The NUT's validator index in the anchored test chain.
    const TEST_NUT_INDEX: u16 = 5;

    /// A reference chain anchored to the current epoch, seeded to the present.
    ///
    /// Everything about guaranteeing needs one: assignments come from the
    /// storage for a slot, and an unanchored chain's state is at epoch 0 while
    /// its clock is eight hundred thousand epochs later, so it has no
    /// assignment for any slot the harness would ask about.
    /// An anchored chain on a spec file of its own, seeded to the present.
    ///
    /// Written out and reopened rather than handed over in memory, because
    /// that is the only way the oracle can be given one: it is another
    /// process, and a file is what both ends can read.
    fn anchored_chain(base_port: u16) -> Result<RefChain, m2_reference::chain::ChainError> {
        anchored_chain_for(base_port, TEST_NUT_INDEX as usize)
    }

    fn anchored_chain_for(
        base_port: u16,
        nut_index: usize,
    ) -> Result<RefChain, m2_reference::chain::ChainError> {
        jamnp_s::params::fuzz()
            .apply()
            .expect("tiny parameters apply");
        let oracle = m2_reference::oracle::Oracle::for_tests();
        let ports: Vec<u16> = (0..VALIDATOR_COUNT).map(|i| base_port + i as u16).collect();
        let anchor = m2_reference::chain::current_epoch_start_slot();
        let spec = spec::tiny_spec(&loopback_ips(), &ports, anchor)
            .map_err(|e| m2_reference::chain::ChainError::Chain(e.to_string()))?;
        let dir =
            std::env::temp_dir().join(format!("m2-run-spec-{}-{base_port}", std::process::id()));
        let path = spec::write_polkajam_spec(&dir, &spec)
            .map_err(|e| m2_reference::chain::ChainError::Chain(e.to_string()))?;
        let chain = RefChain::with_spec(&oracle, nut_index, &path)?;
        seed_past_slots(&chain)?;
        Ok(chain)
    }

    /// Every validator holds exactly one core, and the two directions of the
    /// assignment agree. A harness that read them apart would grade a node
    /// against a split the engine never made.
    #[test]
    fn the_assignment_is_a_partition_and_both_directions_agree(
    ) -> Result<(), m2_reference::chain::ChainError> {
        let chain = anchored_chain(42000)?;
        let slot = chain.best_slot()?;
        let mut seen = Vec::new();
        for core in 0..jam_types::core_count() {
            let holders = chain
                .guarantors_for(core, slot)?
                .expect("an active core has holders");
            for val in &holders {
                assert_eq!(
                    chain.core_for(*val, slot)?,
                    Some(core),
                    "validator {val} is listed under core {core} but does not name it"
                );
            }
            seen.extend(holders);
        }
        seen.sort_unstable();
        assert_eq!(
            seen,
            (0..jam_types::max_val_count()).collect::<Vec<_>>(),
            "every validator holds exactly one core"
        );
        assert!(
            chain
                .guarantors_for(jam_types::core_count(), slot)?
                .is_none(),
            "a core outside the active set has no holders"
        );
        Ok(())
    }

    /// The assignment rotates within an epoch, which is the half of the rule a
    /// harness caching one lookup would silently lose.
    #[test]
    fn the_assignment_rotates_within_an_epoch() -> Result<(), m2_reference::chain::ChainError> {
        let chain = anchored_chain(43000)?;
        let slot = chain.best_slot()?;
        assert_ne!(
            chain.core_for(0, slot)?,
            chain.core_for(0, slot + jam_types::rotation_period())?,
            "the core a validator holds must change across a rotation boundary"
        );
        Ok(())
    }

    #[test]
    fn a_work_item_refines_into_a_signed_guarantee() -> Result<(), m2_reference::chain::ChainError>
    {
        let chain = anchored_chain(41000)?;

        let item = m2_reference::reports::trivial_work_item();
        let core = 0;
        let started = std::time::Instant::now();
        let work = chain.guarantee_work(vec![item], core)?;
        eprintln!("refine took {:?}", started.elapsed());

        assert!(!work.bundle.is_empty(), "the bundle carries the package");
        assert!(
            !work.guarantee.signatures.is_empty(),
            "the guarantee is signed"
        );
        // Every signer must hold the core -- at the guarantee's *own* slot, not
        // the chain head's. The assignment rotates every `rotation_period`, so
        // the two disagree whenever a run straddles a boundary, and asserting
        // against the head made this test fail about half the time.
        let holders = chain
            .guarantors_for(core, work.guarantee.slot)?
            .expect("an active core has holders");
        for signature in work.guarantee.signatures.iter() {
            assert!(
                holders.contains(&signature.val_index),
                "validator {} signed for a core it does not hold ({holders:?})",
                signature.val_index
            );
        }
        Ok(())
    }

    /// The submission slot keeps the NUT on one core for the whole window.
    ///
    /// That is the only thing the margin is for. A package submitted in the
    /// last slot of a rotation names a core the node stops holding before it
    /// can share and distribute, and the lane would record a node that did
    /// nothing wrong as having failed to share.
    #[test]
    fn a_submission_slot_holds_its_core_for_the_whole_margin(
    ) -> Result<(), m2_reference::chain::ChainError> {
        let chain = anchored_chain(47000)?;
        let margin = 2u32;
        let rotation = jam_types::rotation_period();

        // Every starting point in a rotation, so the one that has to skip
        // ahead is covered rather than whichever the clock happens to land on.
        for offset in 0..rotation {
            let from = chain.best_slot()? + offset;
            let plan = chain
                .submission_slot_for(TEST_NUT_INDEX, from, margin)?
                .expect("a slot within one rotation always qualifies");
            assert!(plan.slot >= from, "the plan never aims into the past");
            assert!(
                plan.slot < from + rotation,
                "and never further than one rotation out"
            );
            assert_eq!(
                chain.core_for(TEST_NUT_INDEX, plan.slot)?,
                Some(plan.core),
                "the plan names the core the NUT actually holds"
            );
            for slot in plan.slot..plan.slot + margin {
                assert_eq!(
                    chain.core_for(TEST_NUT_INDEX, slot)?,
                    Some(plan.core),
                    "the core must not move under the node during the window \
                     (start {}, slot {slot})",
                    plan.slot
                );
            }
        }
        Ok(())
    }

    /// A block the node authored counts towards the import's precondition.
    ///
    /// The half that was missing, and missing in the way that is hardest to
    /// see: the wait read the reference chain alone, nothing imports the
    /// node's blocks into it, and the package the import names is one only
    /// the node ever includes. So the predicate could not become true, the
    /// wait spent its whole budget every run, and the rows behind it
    /// reported themselves unexercised -- which on a green report is
    /// indistinguishable from a node that answered.
    ///
    /// The block here is authored by the reference because that is the
    /// cheap way to get a real one; what is under test is reading a
    /// guarantee out of a block, not where the block came from.
    #[test]
    fn a_guarantee_in_a_block_the_node_authored_satisfies_the_import(
    ) -> Result<(), m2_reference::chain::ChainError> {
        let chain = anchored_chain(48400)?;
        let work = chain.guarantee_work(vec![m2_reference::reports::trivial_work_item()], 0)?;
        let package = m2_reference::reports::package_hash(&work.package).0;
        chain.submit_guarantee(&work.guarantee)?;

        let mut slot = chain.best_slot()? + 1;
        let mut carrying = None;
        for _ in 0..24 {
            let authored = chain.author_block(slot)?;
            slot += 1;
            if let Some(block) = authored {
                if !block.extrinsic.guarantees.is_empty() {
                    carrying = Some(block);
                    break;
                }
            }
        }
        let block = carrying.ok_or_else(|| {
            m2_reference::chain::ChainError::Chain("no block carried the guarantee".into())
        })?;

        let blocks = vec![m2_scenario::ctx::NutBlock {
            block,
            announced_wall_ms: 1000,
        }];
        assert!(
            a_nut_block_carries(&blocks, &package),
            "a block carrying the guarantee answers for the package it names"
        );
        assert!(
            !a_nut_block_carries(&blocks, &[0xab; 32]),
            "and for no other package"
        );
        assert!(
            !a_nut_block_carries(&[], &package),
            "a node that authored nothing carries nothing"
        );
        Ok(())
    }

    /// The hash the import waits on is the hash a block carries.
    ///
    /// Two different 32-byte values live side by side on a guarantee: the
    /// report's own hash, which `n3_ce135_report_included` matches on, and
    /// its package's, which the import names and the wait looks for.
    /// Nothing in the types tells them apart, so a wait reading the wrong
    /// one would expire every run while the inclusion row beside it passed.
    /// That is a failure with no symptom other than a row quietly reporting
    /// itself unexercised, so it is pinned here rather than left to a live
    /// run to maybe show.
    ///
    /// The other half -- that a block's guarantee really shows
    /// `package_spec.hash` -- is
    /// [`a_guarantee_in_a_block_the_node_authored_satisfies_the_import`].
    #[test]
    fn the_distributed_plan_names_its_package_and_not_its_report(
    ) -> Result<(), m2_reference::chain::ChainError> {
        let chain = anchored_chain(48600)?;
        let slot = chain.best_slot()? + 1;
        let plan = chain
            .report_to_distribute(
                vec![m2_emu::report_io::distributed_item()],
                TEST_NUT_INDEX,
                slot,
            )?
            .expect("more than one core, and the NUT holds one");

        let report =
            <jam_std_common::WorkReport as jam_types::Decode>::decode(&mut &plan.report_wire[..])
                .expect("the plan carries its report in wire form");

        assert_eq!(
            plan.package_hash, report.package_spec.hash.0,
            "the plan's package hash is the one a guarantee for it would show"
        );
        assert_eq!(
            plan.report_hash,
            report.hash().0,
            "and its report hash is the other value, which the inclusion row uses"
        );
        assert_ne!(
            plan.package_hash, plan.report_hash,
            "the two are genuinely different, or this proves nothing"
        );
        assert_eq!(
            plan.exports_root, report.package_spec.exports_root.0,
            "and the exports root travels with them"
        );
        Ok(())
    }

    /// The importing submission is last, behind N6's solicit.
    ///
    /// It is the one submission that waits on the node -- for a block
    /// carrying the guarantee it names -- and the submissions go out in
    /// order on one task. Anything scheduled behind it inherits that wait
    /// and goes out after its own slot has passed, which for the solicit
    /// means a package addressed to a core the rotation has since moved.
    /// So its position in the plan is load-bearing, and said here rather
    /// than left to the order of a literal.
    #[test]
    fn the_importing_submission_is_planned_behind_everything_that_waits_on_a_clock(
    ) -> Result<(), m2_reference::chain::ChainError> {
        let chain = anchored_chain(48200)?;
        for solicit in [false, true] {
            let plans = plan_package_for_this_run(&chain, TEST_NUT_INDEX as usize, solicit)?;
            let importing: Vec<usize> = plans
                .iter()
                .enumerate()
                .filter(|(_, p)| p.imports)
                .map(|(i, _)| i)
                .collect();
            assert_eq!(
                importing,
                vec![plans.len() - 1],
                "exactly one submission imports, and it is the last (solicit {solicit})"
            );
            assert_eq!(
                plans.iter().filter(|p| p.solicits).count(),
                usize::from(solicit),
                "the solicit is planned only when asked for"
            );
            // And it is genuinely behind them in time, not merely in the
            // vector: the wait re-aims from this slot forwards and never
            // backwards, so a floor that sat early would let the import
            // overtake a submission still waiting for its own slot.
            let last = plans.last().expect("the plan is never empty");
            for earlier in &plans[..plans.len() - 1] {
                assert!(
                    earlier.slot < last.slot,
                    "slot {} is not behind the importing submission's {}",
                    earlier.slot,
                    last.slot
                );
            }
        }
        Ok(())
    }

    /// A margin no rotation can satisfy has no answer, rather than a slot
    /// that silently fails to hold.
    #[test]
    fn a_margin_longer_than_a_rotation_has_no_submission_slot(
    ) -> Result<(), m2_reference::chain::ChainError> {
        let chain = anchored_chain(48000)?;
        assert!(
            chain
                .submission_slot_for(
                    TEST_NUT_INDEX,
                    chain.best_slot()?,
                    jam_types::rotation_period() + 1
                )?
                .is_none(),
            "no slot has more than a rotation left in its rotation"
        );
        Ok(())
    }

    /// CE 133's extrinsic message is the bodies concatenated, and the only
    /// thing that says where one ends is the package's own declared lengths.
    ///
    /// Against a real package, not a hand-made one: `extrinsic_lens` reads a
    /// nested field of the engine's `WorkPackage`, and a hand-made package
    /// would only prove that my own two sides agree.
    #[test]
    fn the_extrinsic_message_is_split_by_the_packages_declared_lengths(
    ) -> Result<(), m2_reference::chain::ChainError> {
        use jamnp_s::codec::ce131_136::{extrinsic_lens, WorkPackageSubmission};

        let chain = anchored_chain(46000)?;
        let bodies = vec![vec![1u8, 2, 3], vec![4u8, 5]];
        let item = jam_m2_oracle_proto::WireItem {
            xts: bodies.clone(),
            ..m2_reference::reports::trivial_work_item()
        };
        let built = chain.build_work_package(vec![item])?;

        assert_eq!(
            built.extrinsics, bodies,
            "the builder hands back the bodies it was given"
        );
        let lens = extrinsic_lens(&built.package);
        assert_eq!(
            lens,
            vec![3u32, 2],
            "the package declares each body's length, in wire order"
        );
        assert_eq!(
            lens.iter().sum::<u32>(),
            built.package.saturated_extrinsic_size(),
            "and they sum to the size the message must have"
        );

        let submission =
            WorkPackageSubmission::from_package(0, &built.package, built.extrinsics.clone());
        let wire = submission.encode_extrinsics();
        assert_eq!(
            wire,
            vec![1u8, 2, 3, 4, 5],
            "the message is the bodies and nothing else"
        );
        assert_eq!(
            WorkPackageSubmission::decode_extrinsics(&wire, &lens).unwrap(),
            bodies,
            "and the declared lengths cut it back apart"
        );
        Ok(())
    }

    /// The builder-side package is submittable: it fits under the CE 133 cap,
    /// and the unauthorized variant differs from it *only* in the authorizer.
    ///
    /// That last part is the whole value of the fault. If the two packages
    /// differed anywhere else, a node refusing the unauthorized one would
    /// prove nothing about authorization -- it could be rejecting the
    /// difference instead.
    #[test]
    fn the_unauthorized_package_differs_only_in_its_authorizer(
    ) -> Result<(), m2_reference::chain::ChainError> {
        use jamnp_s::codec::ce131_136::WorkPackageSubmission;

        let chain = anchored_chain(45000)?;
        let item = || m2_reference::reports::trivial_work_item();
        let good = chain.build_work_package(vec![item()])?;
        let bad = chain.build_unauthorized_package(vec![item()])?;

        let submission = WorkPackageSubmission::from_package(0, &good.package, Vec::new());
        assert!(
            submission.validate_initial_size(),
            "a one-item package must fit the CE 133 initial message"
        );
        assert_eq!(
            good.extrinsics, bad.extrinsics,
            "the two packages carry the same extrinsic bodies"
        );

        assert_ne!(
            good.package.authorizer.code_hash, bad.package.authorizer.code_hash,
            "the unauthorized package must name an authorizer the core does not have"
        );
        assert_eq!(
            codec::Encode::encode(&good.package.items),
            codec::Encode::encode(&bad.package.items),
            "the work items must be identical, or the fault proves nothing"
        );
        assert_eq!(
            codec::Encode::encode(&good.package.context),
            codec::Encode::encode(&bad.package.context),
            "the refine context must be identical too"
        );

        // CE 133 addresses a core, so the lane needs the NUT to hold one at
        // the slot it submits in. Without this the submission has nowhere to
        // go and the lane's first row is unreachable.
        let slot = chain.best_slot()?;
        assert!(
            chain.core_for(TEST_NUT_INDEX, slot)?.is_some(),
            "the NUT must guarantee some core at the slot a package is submitted in"
        );
        Ok(())
    }

    /// The key `preimage_requested` reads is the one the engine writes, and
    /// a solicit reaches state at **accumulation** rather than at inclusion.
    ///
    /// The assertion that matters is the middle one: the request is absent
    /// while the block carrying the soliciting package is already on the
    /// chain. That is the ordering `findings.md` §41's N6 half turns on --
    /// the lane used to announce at inclusion plus two slots, and the
    /// request does not exist there.
    ///
    /// It drives the real engine rather than asserting against a key
    /// computed twice. A hand-made expectation would agree with a key this
    /// harness derived wrongly, since both sides would be mine; the engine
    /// writing the entry and this reading it back is the only version of
    /// the check with two parties in it.
    ///
    /// **It does not reproduce the failure.** Here the gap is one slot,
    /// because the assurances go in the moment the core engages, and the
    /// old two-slot lead would have cleared it. What made the lane
    /// index-dependent is that the gap reached five slots in a real run
    /// (`findings.md` §41), and only a real run shows that. What this test
    /// pins is the part a unit test can own: the key, and that inclusion is
    /// not accumulation.
    #[test]
    fn a_solicit_reaches_state_only_once_it_accumulates(
    ) -> Result<(), m2_reference::chain::ChainError> {
        let chain = anchored_chain(45000)?;
        let blob = m2_reference::reports::n6_preimage();
        let service = jam_m2_oracle_proto::DEV_BOOTSTRAP_SERVICE_ID;
        assert!(
            !chain.preimage_requested(service, &blob)?,
            "nothing has solicited the blob at genesis"
        );

        let item = m2_reference::reports::work_item_that_solicits(&blob, [0x41; 32]);
        let work = chain.guarantee_work(vec![item], 0)?;
        let package = m2_reference::reports::package_hash(&work.package).0;
        chain.submit_guarantee(&work.guarantee)?;

        // Past the head rather than at the wall clock: seeding has already
        // authored up to now, and `author_block` refuses a slot it holds.
        let mut slot = chain.best_slot()? + 1;
        let mut included = false;
        for _ in 0..24 {
            chain.author_block(slot)?;
            slot += 1;
            if chain.carries_package(&package)? {
                included = true;
                break;
            }
        }
        assert!(included, "the guarantee reaches a block within 24 slots");

        assert!(
            !chain.preimage_requested(service, &blob)?,
            "a block carries the solicit and the request does not exist yet: inclusion is not \
             accumulation, and this is the window the old gate announced in"
        );

        // Assure the engaged core, which is what accumulation waits on, and
        // keep authoring. The anchor is re-read each slot because the pool
        // files by it and the author reads only the entry for its parent.
        let mut requested = false;
        for _ in 0..24 {
            let (anchor, _) = chain.best_block()?;
            let engaged = chain.engaged_cores()?;
            if !engaged.is_empty() {
                let assurances: Vec<_> = (0..jam_types::max_val_count())
                    .map(|v| {
                        m2_reference::assurance::as_received(
                            &m2_reference::assurance::sign_assurance(v, anchor, &engaged),
                            v,
                        )
                    })
                    .collect();
                chain.submit_assurances(&assurances)?;
            }
            chain.author_block(slot)?;
            slot += 1;
            if chain.preimage_requested(service, &blob)? {
                requested = true;
                break;
            }
        }
        assert!(
            requested,
            "the request appears in state once the package accumulates; if this is the \
             assertion that fails, the key may be right and the chain merely slow, so check \
             `engaged_cores` before changing the key"
        );

        // A blob nobody solicited is not requested, so the gate cannot be
        // passing on the mere presence of some entry.
        assert!(
            !chain
                .preimage_requested(service, &m2_reference::reports::n6_unsolicited_preimage())?,
            "a blob nobody solicited has no request"
        );
        // Nor on the hash alone: the request is keyed on length too.
        let mut longer = blob.clone();
        longer.push(0);
        assert!(
            !chain.preimage_requested(service, &longer)?,
            "a different blob of a different length has no request"
        );
        Ok(())
    }

    /// A block with a report that just became available, and the pieces a
    /// caller needs to reason about it.
    struct Available {
        chain: RefChain,
        block: jam_std_common::Block,
        q: Vec<Option<jam_types::WorkReportHash>>,
        report: jam_types::WorkReportHash,
        /// `q` at a block authored before anything was assured, which is the
        /// control: it must name nothing.
        quiet_block: Option<Vec<Option<jam_types::WorkReportHash>>>,
    }

    /// Guarantee one trivial package and assure it to availability, and
    /// return the block that made it so.
    ///
    /// Shared by the two `q` tests rather than written twice, because the
    /// loop is the expensive part of both and neither is testing it: the
    /// assurances only start once the core is engaged, which leaves the
    /// blocks before it carrying none at all, and one of those is what shows
    /// `q` is not simply reporting ρ.
    fn drive_one_report_to_availability(
        base_port: u16,
    ) -> Result<Available, m2_reference::chain::ChainError> {
        let chain = anchored_chain(base_port)?;
        let item = m2_reference::reports::trivial_work_item();
        let work = chain.guarantee_work(vec![item], 0)?;
        let report = work.guarantee.report.hash();
        chain.submit_guarantee(&work.guarantee)?;

        let mut slot = chain.best_slot()? + 1;
        let mut available_in = None;
        let mut quiet_block = None;
        for _ in 0..24 {
            let (anchor, _) = chain.best_block()?;
            let engaged = chain.engaged_cores()?;
            if !engaged.is_empty() {
                let assurances: Vec<_> = (0..jam_types::max_val_count())
                    .map(|v| {
                        m2_reference::assurance::as_received(
                            &m2_reference::assurance::sign_assurance(v, anchor, &engaged),
                            v,
                        )
                    })
                    .collect();
                chain.submit_assurances(&assurances)?;
            }
            let Some(block) = chain.author_block(slot)? else {
                slot += 1;
                continue;
            };
            slot += 1;
            let q = chain
                .newly_available_at(&block)?
                .expect("the parent of an authored block is on the chain");
            if q.iter().any(Option::is_some) {
                available_in = Some((block, q));
                break;
            }
            if block.extrinsic.assurances.is_empty() {
                quiet_block = Some(q);
            }
        }
        let (block, q) = available_in.expect("the report becomes available within 24 slots");
        Ok(Available {
            chain,
            block,
            q,
            report,
            quiet_block,
        })
    }

    /// `q` names the core a report became available on, and names it in the
    /// block that made it available and in no other.
    ///
    /// N5's selection is a function of `q`, so a `q` read one block early or
    /// late selects nothing and the lane would grade every announcement as
    /// unjustified. The two ways to get it wrong are both reads of the wrong
    /// state: ρ at the block instead of at its parent, from which every
    /// newly available report has already been removed; and counting
    /// assurances from the pool instead of from the block's own extrinsic.
    /// This drives a real package to availability and pins both.
    ///
    /// Not a test of the rule -- `audit::just_became_available` owns that and
    /// is tested against the graypaper's arithmetic directly. This is a test
    /// of the plumbing either side of it.
    #[test]
    fn q_names_the_core_in_the_block_that_made_its_report_available(
    ) -> Result<(), m2_reference::chain::ChainError> {
        let Available {
            chain,
            block,
            q,
            report,
            quiet_block,
        } = drive_one_report_to_availability(45200)?;
        let named: Vec<(usize, jam_types::WorkReportHash)> = q
            .iter()
            .enumerate()
            .filter_map(|(core, r)| r.map(|r| (core, r)))
            .collect();
        assert_eq!(
            named,
            vec![(0, report)],
            "q names core 0 and the report that was guaranteed there, and nothing else"
        );
        assert_eq!(
            q.len(),
            jam_types::core_count() as usize,
            "q is one entry per active core"
        );

        // The block that made it available is the posterior with it gone, so
        // reading ρ there rather than at the parent would have found nothing.
        let hash: [u8; 32] = block.header.hash().0;
        let after = chain
            .availability_at(&hash)?
            .expect("the authored block is on the chain");
        assert!(
            after[0].is_none(),
            "the core is free again in the block's own state, which is why q reads its parent"
        );

        // And a block carrying no assurances names nothing, so q is not
        // reporting ρ under another name.
        assert_eq!(
            quiet_block.expect("a block was authored before the core was assured"),
            vec![None; jam_types::core_count() as usize],
            "a block with no assurances makes nothing available"
        );
        Ok(())
    }

    /// What a conforming auditor is *required* to announce for that block,
    /// computed rather than inferred.
    ///
    /// The harness generates the NUT's Bandersnatch secret and hands it over
    /// at launch, so it can evaluate `a₀` for the node's own key. That is
    /// what makes a CE 144 row a conformance check instead of a shape check:
    /// the cores an announcement declares can be compared against the ones
    /// the protocol obliges that validator to audit.
    ///
    /// At tiny the two active cores sit inside a ten-core sample, so every
    /// auditor is required to announce everything available -- see
    /// `findings.md` §48 on what that costs the row. The assertion worth
    /// making here is the plumbing one: the requirement is non-empty exactly
    /// when `q` is, and it names the report `q` named.
    #[test]
    fn an_auditor_is_required_to_announce_the_report_that_just_became_available(
    ) -> Result<(), m2_reference::chain::ChainError> {
        let Available {
            chain,
            block,
            report,
            ..
        } = drive_one_report_to_availability(45260)?;

        let keys = jam_std_common::SecretKeyset::trivial(TEST_NUT_INDEX as u32);
        let required = chain
            .required_announcement_at(&block, &keys.bandersnatch)?
            .expect("the parent of an authored block is on the chain");
        assert_eq!(
            required,
            vec![(0, report)],
            "the auditor owes an audit of the report that just became available on core 0"
        );

        // Every validator, not just the NUT: at tiny the sample covers the
        // chain, so a key that selected nothing would mean the entropy or
        // the shuffle was wired wrong rather than that this validator was
        // lucky.
        for v in 0..jam_types::max_val_count() {
            let keys = jam_std_common::SecretKeyset::trivial(v as u32);
            let theirs = chain
                .required_announcement_at(&block, &keys.bandersnatch)?
                .expect("the parent is on the chain");
            assert_eq!(
                theirs,
                vec![(0, report)],
                "validator {v} owes the same audit"
            );
        }

        // And the parent made nothing available, so it obliges nobody. A
        // requirement that did not depend on the block would show up here.
        let parent = chain
            .chain_blocks()?
            .into_iter()
            .find(|b| b.header.hash().0 == block.header.parent.0)
            .expect("the parent is on the chain");
        let keys = jam_std_common::SecretKeyset::trivial(TEST_NUT_INDEX as u32);
        assert!(
            chain
                .required_announcement_at(&parent, &keys.bandersnatch)?
                .expect("the grandparent is on the chain")
                .is_empty(),
            "the block before the one that made the report available obliges no audit"
        );
        Ok(())
    }

    /// A CE 133 submission carries the real package, and `package()` is the
    /// exact inverse of `from_package`.
    ///
    /// The typed view is only worth having if it survives a package the
    /// engine actually built: a hand-made one would agree with a codec that
    /// got the field order wrong, because both sides would be mine.
    #[test]
    fn a_submission_round_trips_the_real_work_package(
    ) -> Result<(), m2_reference::chain::ChainError> {
        use jamnp_s::codec::ce131_136::WorkPackageSubmission;

        let chain = anchored_chain(44000)?;
        let item = m2_reference::reports::trivial_work_item();
        let work = chain.guarantee_work(vec![item], 0)?;

        let mut sub = WorkPackageSubmission::from_package(0, &work.package, Vec::new());
        let decoded = sub.package().expect("the package decodes");
        assert_eq!(
            codec::Encode::encode(&decoded),
            codec::Encode::encode(&work.package),
            "decoding and re-encoding must return the same bytes"
        );
        assert!(
            sub.validate_initial_size(),
            "a one-item package is far below the CE 133 cap"
        );

        // The initial message is the core index and then the package, with no
        // length prefix on the package: it runs to the end of the message.
        let wire = sub.encode_initial();
        let (core_index, work_package) =
            WorkPackageSubmission::decode_initial(&mut &wire[..]).expect("message 1 decodes");
        assert_eq!(core_index, 0);
        assert_eq!(work_package, sub.work_package);

        // Because the package is not length-prefixed, a node could append junk
        // and a plain `Decode` would stop short and never notice.
        sub.work_package.push(0xff);
        assert!(
            codec::Decode::decode(&mut &sub.work_package[..])
                .map(|p: jam_types::WorkPackage| codec::Encode::encode(&p))
                .is_ok(),
            "a plain decode accepts the junk, which is what `package` has to catch"
        );
        assert!(
            sub.package().is_err(),
            "trailing bytes after the package must be rejected"
        );
        Ok(())
    }

    /// The exportless lookup skips the plan's package and finds the one
    /// behind it.
    ///
    /// Both halves matter, and the first is the one that would break
    /// silently. `first_package_spec` reads `seen.first()`, and that report
    /// is the availability plan's -- it exports, by construction, so that CE
    /// 139/140/148 have something to ask for. A lookup that read the first
    /// report here too would hand CE 147 a root it cannot recompute and the
    /// bundle row would report itself not recomputed every run, which reads
    /// on a report exactly like a node that served nothing checkable
    /// (`findings.md` §50).
    ///
    /// The reports are real: refined and guaranteed by the engine, encoded
    /// as they go on the wire, and decoded back out by the function under
    /// test. A fixture with a hand-set `exports_count` would be asserting
    /// the test's own arithmetic.
    #[test]
    fn the_exportless_root_skips_the_exporting_package(
    ) -> Result<(), m2_reference::chain::ChainError> {
        let chain = anchored_chain(45200)?;
        let exporting = chain.guarantee_work(
            vec![m2_reference::reports::work_item_that_exports(2, [3u8; 32])],
            0,
        )?;
        let plain = chain.guarantee_work(
            vec![m2_reference::reports::work_item_with_payload(
                b"exports nothing".to_vec(),
            )],
            0,
        )?;
        assert_ne!(
            exporting.report.package_spec.exports_count, 0,
            "the leading package must export, or this test has no subject"
        );
        assert_eq!(
            plain.report.package_spec.exports_count, 0,
            "the second package must export nothing, or neither does the lookup"
        );

        let seen = |report: &jam_std_common::WorkReport| m2_scenario::scenarios::n3::ReportSeen {
            peer: 1,
            report_hash: [0u8; 32],
            slot: 0,
            signatures: Vec::new(),
            encoded_report: jam_types::Encode::encode(report),
            at_wall_ms: 0,
        };

        // Nothing to find while the run has only the plan's package.
        let reports = Arc::new(Mutex::new(vec![seen(&exporting.report)]));
        assert_eq!(
            exportless_package_root(&reports),
            None,
            "a run that has guaranteed only an exporting package has no checkable root yet"
        );

        lock(&reports).push(seen(&plain.report));
        assert_eq!(
            exportless_package_root(&reports),
            Some(plain.report.package_spec.erasure_root.0),
            "the lookup must reach past the exporting report to the one behind it"
        );
        Ok(())
    }

    /// Defect 2: at every NUT position the harness emulates the other five
    /// validators and never the NUT itself. The old contiguous range gave
    /// `0..nut_index`, which both lost the validators above the NUT and
    /// included the NUT at index 0.
    #[test]
    fn emulated_indices_cover_every_validator_but_the_nut() {
        for nut_index in 0..VALIDATOR_COUNT {
            let emu = emulated_indices(nut_index);
            assert_eq!(
                emu.len(),
                VALIDATOR_COUNT - 1,
                "NUT index {nut_index}: every other validator must be emulated"
            );
            assert!(
                !emu.contains(&nut_index),
                "NUT index {nut_index}: the harness must not emulate the NUT"
            );
            let expected: Vec<usize> = (0..VALIDATOR_COUNT).filter(|&i| i != nut_index).collect();
            assert_eq!(emu, expected, "NUT index {nut_index}: indices stay ordered");
        }
    }
}
