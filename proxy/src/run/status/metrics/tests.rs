use std::collections::HashSet;

use tukuyomi_kernel::{Engine, Reason};

use super::*;
use crate::forward::group::HealthState;
use crate::inspect::driver::State;
use crate::log::counters::{Policy, ProxyProtocolRefusal, ReloadResult, RuleHit};
use crate::log::ship::Unshipped;
use crate::rules::bundle::{Fingerprint, Mode};

/// The state of the kernel of `engine`, which runs the generation of 64 times the digit `digit`.
fn state_of(engine: Engine, digit: u8, mode: Mode, restarts: u32, phase: Phase) -> State {
    State {
        phase,
        restarts,
        generation: Fingerprint::from_hex(&[digit; 64]).unwrap(),
        engine,
        mode,
    }
}

/// Both engines run and are ready: Coraza detects and has restarted 3 times, ModSecurity blocks and has restarted 2.
fn both() -> States {
    let mut states = States::none();
    let coraza = state_of(Engine::Coraza, b'a', Mode::Detect, 3, Phase::Ready);
    let modsecurity = state_of(Engine::ModSecurity, b'b', Mode::Block, 2, Phase::Ready);
    states.set(Engine::Coraza, Some(coraza));
    states.set(Engine::ModSecurity, Some(modsecurity));
    states
}

fn scrape<'a>(counters: &'a Counters, groups: Vec<(&'a str, u64)>) -> Scrape<'a> {
    Scrape {
        counters,
        states: both(),
        connections_open: 2,
        permit_waits: 5,
        body_buffer_bytes: 4096,
        inspections_waiting: 1,
        upstream_failures: groups,
        upstream_servers: Vec::new(),
        rate_limit_keys: 12,
        rate_limit_evicted: 13,
        records_dropped: 7,
        record_write_errors: 8,
        record_file_errors: 9,
        records_healthy: true,
        records_admitting: true,
        records_unshipped: Some(Unshipped::Bytes(11)),
    }
}

#[test]
fn a_label_value_has_the_backslash_the_quote_and_the_line_feed_escaped() {
    assert_eq!(escaped("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    assert_eq!(escaped("plain-name_1"), "plain-name_1");

    let counters = Counters::start();
    let text = render(&scrape(&counters, vec![("a\"b\\c\nd", 3)]));
    assert!(
        text.contains("tukuyomi_upstream_failures_total{group=\"a\\\"b\\\\c\\nd\"} 3\n"),
        "{text}"
    );
    // The escaped value is one line.
    assert!(text.lines().all(|line| !line.is_empty()));
}

#[test]
fn every_family_has_its_help_and_type_once_and_its_samples_follow_them() {
    let counters = Counters::start();
    counters.add_request("forwarded");
    counters.add_request("blocked");
    counters.add_rule_hit(RuleHit::Block);
    counters.add_uninspectable(Reason::InspectorLost);
    counters.add_policy_refusal(Policy::Access);
    counters.add_proxy_protocol_refusal(ProxyProtocolRefusal::Invalid);
    counters.add_config_reload(ReloadResult::Refused);
    counters.accepted.add();
    counters.records_refused.add();
    counters.records_refused.add();
    let text = render(&scrape(&counters, vec![("main", 0), ("api", 2)]));

    let mut families = HashSet::new();
    let mut current = "";
    let mut samples = 0;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let name = rest.split(' ').next().unwrap();
            assert!(families.insert(name.to_string()), "{name} twice");
            current = name;
        } else if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').unwrap();
            assert_eq!(name, current, "TYPE does not follow its HELP");
            assert!(kind == "counter" || kind == "gauge", "{line}");
        } else {
            // A sample belongs to the family whose lines came last.
            let name = line.split(['{', ' ']).next().unwrap();
            assert_eq!(name, current, "{line}");
            samples += 1;
        }
    }
    assert_eq!(families.len(), 35);
    assert!(samples >= 33, "{samples}");

    for line in [
        "tukuyomi_requests_total{class=\"forwarded\"} 1",
        "tukuyomi_requests_total{class=\"blocked\"} 1",
        "tukuyomi_requests_total{class=\"closed\"} 0",
        "tukuyomi_waf_rule_hits_total{decision=\"block\"} 1",
        "tukuyomi_uninspectable_total{reason=\"inspector_lost\"} 1",
        "tukuyomi_policy_refusals_total{policy=\"access\"} 1",
        "tukuyomi_policy_refusals_total{policy=\"rate_limit\"} 0",
        "tukuyomi_proxy_protocol_refusals_total{reason=\"untrusted\"} 0",
        "tukuyomi_proxy_protocol_refusals_total{reason=\"invalid\"} 1",
        "tukuyomi_config_reloads_total{result=\"replaced\"} 0",
        "tukuyomi_config_reloads_total{result=\"refused\"} 1",
        "tukuyomi_rate_limit_keys 12",
        "tukuyomi_rate_limit_evicted_total 13",
        "tukuyomi_connections_accepted_total 1",
        "tukuyomi_connections_open 2",
        "tukuyomi_connection_permit_waits_total 5",
        "tukuyomi_body_buffer_bytes 4096",
        "tukuyomi_inspections_waiting 1",
        "tukuyomi_inspector_up 1",
        "tukuyomi_inspector_restarts_total 5",
        "tukuyomi_inspector_engine_up{engine=\"coraza\"} 1",
        "tukuyomi_inspector_engine_up{engine=\"modsecurity\"} 1",
        "tukuyomi_inspector_engine_restarts_total{engine=\"coraza\"} 3",
        "tukuyomi_inspector_engine_restarts_total{engine=\"modsecurity\"} 2",
        "tukuyomi_rules_generation_info{generation=\"aaaaaaaaaaaaaaaa\",mode=\"detect\",engine=\"coraza\"} 1",
        "tukuyomi_rules_generation_info{generation=\"bbbbbbbbbbbbbbbb\",mode=\"block\",engine=\"modsecurity\"} 1",
        "tukuyomi_upstream_failures_total{group=\"api\"} 2",
        "tukuyomi_records_dropped_total 7",
        "tukuyomi_record_write_errors_total 8",
        "tukuyomi_record_file_errors_total 9",
        "tukuyomi_records_refused_total 2",
        "tukuyomi_records_healthy 1",
        "tukuyomi_records_admitting 1",
        "tukuyomi_records_unshipped_bytes 11",
    ] {
        assert!(text.lines().any(|have| have == line), "{line} in {text}");
    }
}

#[test]
fn the_health_of_the_records_is_1_or_0_and_the_unshipped_bytes_are_there_only_with_a_shipper() {
    let counters = Counters::start();
    let mut seen = scrape(&counters, Vec::new());
    seen.records_healthy = false;
    assert!(render(&seen).contains("\ntukuyomi_records_healthy 0\n"));
    // Whether a request that needs its record kept is let in is a fact of its own.
    seen.records_admitting = false;
    assert!(render(&seen).contains("\ntukuyomi_records_admitting 0\n"));
    // A shipper whose position cannot be read: the family, and no sample.
    seen.records_unshipped = Some(Unshipped::Unknown);
    let text = render(&seen);
    assert!(text.contains("# TYPE tukuyomi_records_unshipped_bytes gauge\n"));
    assert!(!text.contains("\ntukuyomi_records_unshipped_bytes "));
    // No shipper: nothing of it.
    seen.records_unshipped = None;
    assert!(!render(&seen).contains("tukuyomi_records_unshipped_bytes"));
}

#[test]
fn the_inspector_is_up_only_when_the_kernel_of_every_engine_that_runs_is_in_the_phase_ready() {
    let counters = Counters::start();
    let mut seen = scrape(&counters, Vec::new());
    let text = render(&seen);
    assert!(text.contains("\ntukuyomi_inspector_up 1\n"));
    // One engine that is not ready: the total is 0 and so is the sample of that engine, and the other engine's is 1.
    let mut states = both();
    states.set(
        Engine::ModSecurity,
        Some(state_of(
            Engine::ModSecurity,
            b'b',
            Mode::Block,
            2,
            Phase::Starting,
        )),
    );
    seen.states = states;
    let text = render(&seen);
    for line in [
        "tukuyomi_inspector_up 0",
        "tukuyomi_inspector_engine_up{engine=\"coraza\"} 1",
        "tukuyomi_inspector_engine_up{engine=\"modsecurity\"} 0",
    ] {
        assert!(text.lines().any(|have| have == line), "{line} in {text}");
    }
    // An engine that does not run has no sample at all, and the one that runs is judged alone.
    let mut states = States::none();
    states.set(
        Engine::Coraza,
        Some(state_of(Engine::Coraza, b'a', Mode::Block, 0, Phase::Ready)),
    );
    seen.states = states;
    let text = render(&seen);
    assert!(text.contains("\ntukuyomi_inspector_up 1\n"));
    assert!(!text.contains("engine=\"modsecurity\""));
}

fn server_state(index: usize, usable: bool, excluded_ms: u64, in_progress: u64) -> ServerState {
    ServerState {
        index,
        address: "127.0.0.1:9000".parse().unwrap(),
        weight: 1,
        weight_override: None,
        backup: false,
        max_fails: 1,
        fail_timeout_ms: 10_000,
        drain: false,
        usable,
        excluded_ms,
        fails: 1,
        in_progress,
        health: None,
    }
}

#[test]
fn the_gauges_of_the_servers_have_a_sample_for_each_server_under_the_group_and_its_place_in_it() {
    let counters = Counters::start();
    let mut seen = scrape(&counters, Vec::new());
    // The third server is drained, so it cannot be chosen, and it is not left out for that.
    let drained = ServerState {
        drain: true,
        ..server_state(2, false, 0, 0)
    };
    // The checks found the fourth unhealthy, so it cannot be chosen, and it is not left out or drained for that; the
    // fifth passes its checks, and the sixth has not been checked yet.
    let health = |down: bool, reason: Option<&'static str>| {
        Some(HealthState {
            down,
            streak: 0,
            status: None,
            reason,
            checked_ms: reason.map(|_| 100),
        })
    };
    let unhealthy = ServerState {
        health: health(true, Some("status")),
        ..server_state(3, false, 0, 0)
    };
    let healthy = ServerState {
        health: health(false, Some("ok")),
        ..server_state(4, true, 0, 0)
    };
    let unchecked = ServerState {
        health: health(false, None),
        ..server_state(5, true, 0, 0)
    };
    seen.upstream_servers = vec![
        GroupState {
            name: "main",
            balance: "round_robin",
            servers: vec![
                server_state(0, true, 0, 3),
                server_state(1, false, 5_000, 0),
                drained,
                unhealthy,
                healthy,
                unchecked,
            ],
        },
        // The only server of a group is not left out, and the state says so: no sample says otherwise.
        GroupState {
            name: "solo",
            balance: "hash",
            servers: vec![server_state(0, true, 0, 0)],
        },
    ];
    let text = render(&seen);
    for line in [
        "# TYPE tukuyomi_upstream_server_usable gauge",
        "# TYPE tukuyomi_upstream_server_excluded gauge",
        "# TYPE tukuyomi_upstream_server_draining gauge",
        "# TYPE tukuyomi_upstream_server_unhealthy gauge",
        "# TYPE tukuyomi_upstream_server_requests_in_progress gauge",
        "tukuyomi_upstream_server_usable{group=\"main\",server=\"0\"} 1",
        "tukuyomi_upstream_server_usable{group=\"main\",server=\"1\"} 0",
        "tukuyomi_upstream_server_usable{group=\"main\",server=\"2\"} 0",
        "tukuyomi_upstream_server_usable{group=\"solo\",server=\"0\"} 1",
        "tukuyomi_upstream_server_excluded{group=\"main\",server=\"0\"} 0",
        "tukuyomi_upstream_server_excluded{group=\"main\",server=\"1\"} 1",
        "tukuyomi_upstream_server_excluded{group=\"main\",server=\"2\"} 0",
        "tukuyomi_upstream_server_excluded{group=\"solo\",server=\"0\"} 0",
        "tukuyomi_upstream_server_draining{group=\"main\",server=\"0\"} 0",
        "tukuyomi_upstream_server_draining{group=\"main\",server=\"1\"} 0",
        "tukuyomi_upstream_server_draining{group=\"main\",server=\"2\"} 1",
        "tukuyomi_upstream_server_draining{group=\"solo\",server=\"0\"} 0",
        "tukuyomi_upstream_server_unhealthy{group=\"main\",server=\"0\"} 0",
        "tukuyomi_upstream_server_unhealthy{group=\"main\",server=\"2\"} 0",
        "tukuyomi_upstream_server_unhealthy{group=\"main\",server=\"3\"} 1",
        "tukuyomi_upstream_server_unhealthy{group=\"main\",server=\"4\"} 0",
        "tukuyomi_upstream_server_unhealthy{group=\"main\",server=\"5\"} 0",
        "tukuyomi_upstream_server_unhealthy{group=\"solo\",server=\"0\"} 0",
        "tukuyomi_upstream_server_usable{group=\"main\",server=\"3\"} 0",
        "tukuyomi_upstream_server_excluded{group=\"main\",server=\"3\"} 0",
        "tukuyomi_upstream_server_draining{group=\"main\",server=\"3\"} 0",
        "tukuyomi_upstream_server_requests_in_progress{group=\"main\",server=\"0\"} 3",
        "tukuyomi_upstream_server_requests_in_progress{group=\"main\",server=\"1\"} 0",
        "tukuyomi_upstream_server_requests_in_progress{group=\"main\",server=\"2\"} 0",
        "tukuyomi_upstream_server_requests_in_progress{group=\"solo\",server=\"0\"} 0",
    ] {
        assert!(text.lines().any(|have| have == line), "{line} in {text}");
    }
    // A configuration with no state of its servers has the families and no sample.
    seen.upstream_servers = Vec::new();
    let text = render(&seen);
    assert!(text.contains("# TYPE tukuyomi_upstream_server_excluded gauge\n"));
    assert!(!text.contains("tukuyomi_upstream_server_excluded{"));
}
