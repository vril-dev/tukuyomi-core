use std::collections::VecDeque;
use std::fs;
use std::sync::Arc;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{Semaphore, oneshot};
use tukuyomi_kernel::Engine;

use super::*;
use crate::config::{
    self, AdminWay, Balance, ForwardConfig, GroupConfig, Keep, PolicyConfig, ServerConfig,
};
use crate::forward::client_ip::Access;
use crate::forward::group::{Change, Secret};
use crate::inbound::conn::SharedSetup;
use crate::inbound::session::RequestIds;
use crate::inbound::transport::tls::Tls;
use crate::inspect::driver::Ingress;
use crate::inspect::engines::Gates;
use crate::log::recording;
use crate::managed::store::tests::Fixture;
use crate::rules::switch::tests::{made_in, scratch, switcher};
use crate::run::control::{GroupName, Operation};
use crate::run::signals::tests::{fixture, runtime};

#[test]
fn sigusr1_while_a_switch_is_under_way_is_a_line_and_changes_nothing() {
    runtime().block_on(async {
        let root = scratch();
        let (_, made) = made_in(&root.0, &["a"]);
        let mut switcher = switcher(&root.0, made[0]);
        let mut f = fixture();
        let (_reply, told) = oneshot::channel();
        f.waits.switch = Some((Engine::Coraza, told));
        // The engines that an earlier SIGUSR1 has still to switch.
        f.waits.queue = VecDeque::from([Engine::ModSecurity]);
        let (ingress, taken) = sync_channel(1);
        let (log, lines) = recording();
        let counters = Counters::start();

        reload(&mut f.waits, &mut switcher, &ingress, &counters, &log);

        assert_eq!(
            lines.texts(),
            [
                "reload: SIGUSR1",
                "reload: a switch is in progress, ignored"
            ]
        );
        assert_eq!(f.waits.queue, VecDeque::from([Engine::ModSecurity]));
        assert!(f.waits.switch.is_some());
        assert!(taken.try_recv().is_err());
        assert_eq!(counters.switches.total(), 0);
    });
}

fn server(port: u16) -> ServerConfig {
    ServerConfig {
        address: format!("127.0.0.1:{port}").parse().unwrap(),
        weight: 1,
        max_fails: 1,
        fail_timeout: Duration::from_secs(10),
        backup: false,
    }
}

/// What the connections share, with a setup whose groups are `a` (one server) and `b` (two), and the way to the admin
/// process, which is no group of the configuration. The file of the setup has the SHA-256 of 32 times `ab`.
fn shared() -> Shared {
    let fixture = Fixture::new();
    let main = fs::read(fixture.main_file(|_| {})).unwrap();
    let proxy = config::main_file(&main).unwrap().main.proxy;
    let mut forward = ForwardConfig::of(&[]);
    forward.groups = ["a", "b"]
        .into_iter()
        .zip([vec![server(1)], vec![server(2), server(3)]])
        .map(|(name, servers)| GroupConfig {
            name: name.to_owned(),
            servers,
            tls: None,
            engine: Engine::Coraza,
            balance: Balance::RoundRobin,
            health: None,
            sticky: None,
        })
        .collect();
    forward.admin = Some(AdminWay {
        host: "admin.example".to_owned(),
        access: Access::default(),
        server: "127.0.0.1:9180".parse().unwrap(),
        engine: Engine::Coraza,
    });
    let (to_driver, _) = sync_channel(1);
    Shared {
        budget: Arc::new(Semaphore::new(proxy.max_buffered_bytes)),
        gates: Gates::new(1),
        log: recording().0,
        ingress: Arc::new(Ingress::new(to_driver)),
        ids: RequestIds::new().unwrap(),
        counters: Counters::start(),
        setup: SharedSetup::new(Setup::new(
            proxy,
            [0xab; 32],
            &forward,
            Tls::none(),
            None,
            PolicyConfig::default(),
            Keep::BestEffort,
            &Secret::fixed(),
            None,
        )),
        sticky: Secret::fixed(),
        reputation: None,
    }
}

#[test]
fn the_groups_and_the_servers_are_told_from_the_setup_in_force_also_before_the_listeners_are_bound()
{
    runtime().block_on(async {
        let root = scratch();
        let (_, made) = made_in(&root.0, &["a"]);
        let switcher = switcher(&root.0, made[0]);
        let f = fixture();
        let shared = shared();
        let told = |make: &dyn Fn(oneshot::Sender<Answer>) -> Order| -> Answer {
            let (reply, mut told) = oneshot::channel();
            control_while_starting(make(reply), &f.waits, &switcher, &shared);
            told.try_recv().expect("the order is answered at once")
        };
        let json = |answer: Answer| -> Value { serde_json::from_str(&answer.line()).unwrap() };

        // The groups in the order of the configuration, without the way to the admin process.
        let groups = json(told(&|reply| Order::Upstreams(0, reply)));
        let listed: Vec<(&str, u64)> = groups["upstreams"]
            .as_array()
            .unwrap()
            .iter()
            .map(|group| {
                (
                    group["name"].as_str().unwrap(),
                    group["servers"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(listed, [("a", 1), ("b", 2)]);
        assert_eq!(
            (groups["groups"].as_u64(), groups["pages"].as_u64()),
            (Some(2), Some(1))
        );
        // All of an answer is of the setup in force: its file, no managed version, no replacement, and the time.
        assert_eq!(groups["config"], "ab".repeat(32));
        assert_eq!(groups["managed"], Value::Null);
        assert_eq!(groups["replaced"], 0);
        assert!(groups["uptime_ms"].is_u64());

        // The servers of a group, in its order, and a group that the setup has not.
        let name = |text: &str| GroupName::parse(text).unwrap();
        let servers = json(told(&|reply| Order::Servers(name("b"), 0, reply)));
        let ports: Vec<u64> = servers["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|server| server["index"].as_u64().unwrap())
            .collect();
        assert_eq!(servers["group"], "b");
        assert_eq!(ports, [0, 1]);
        assert_eq!(servers["entries"][1]["address"], "127.0.0.1:3");
        assert_eq!(
            told(&|reply| Order::Servers(name("c"), 0, reply)),
            Answer::Error("unknown group")
        );
        // The name of the way to the admin process is not the form of a name of a group, so it is not asked for.
        assert!(GroupName::parse("admin route").is_none());
    });
}

#[test]
fn an_operation_is_done_to_the_setup_in_force_if_it_has_seen_it_and_has_the_server_and_is_not_done_otherwise()
 {
    runtime().block_on(async {
        let mut shared = shared();
        let (log, lines) = recording();
        shared.log = log;
        let name = |text: &str| GroupName::parse(text).unwrap();
        let operation =
            |group: &str, index: usize, address: &str, replaced: u64, change: Change| Operation {
                group: name(group),
                index,
                address: address.parse().unwrap(),
                replaced,
                change,
            };
        // The operation is done by `operate`; the answer is what the client is told.
        let run = |operation: Operation| -> Answer {
            let (reply, mut told) = oneshot::channel();
            operate(&shared, OperateOrder::new(operation, reply));
            told.try_recv().expect("the order is answered at once")
        };
        let drained = |group: &str, index: usize| {
            let setup = shared.setup.current();
            let state = setup.upstreams.state_of(group, Instant::now()).unwrap();
            state.servers[index].drain
        };

        // The server of the group `b` at place 1, as the setup in force has it, and the readings that it has seen.
        let done = run(operation("b", 1, "127.0.0.1:3", 0, Change::Drain(true)));
        assert_eq!(done, Answer::Operated(Operated::Done(0)));
        assert!(drained("b", 1) && !drained("b", 0));
        // Not done, and nothing changed: another number of readings, a place or an address that is not that of a
        // server, and a group that the setup has not. The number of readings is looked at first.
        for (operation, reason) in [
            (
                operation("b", 0, "127.0.0.1:2", 1, Change::Drain(true)),
                "configuration changed",
            ),
            (
                operation("c", 0, "127.0.0.1:2", 1, Change::Drain(true)),
                "configuration changed",
            ),
            (
                operation("b", 0, "127.0.0.1:3", 0, Change::Drain(true)),
                "server changed",
            ),
            (
                operation("b", 2, "127.0.0.1:2", 0, Change::Drain(true)),
                "server changed",
            ),
            (
                operation("c", 0, "127.0.0.1:2", 0, Change::Drain(true)),
                "unknown group",
            ),
        ] {
            let answer = run(operation);
            assert_eq!(
                answer,
                Answer::Operated(Operated::Refused(reason)),
                "{reason}"
            );
            assert!(!drained("b", 0));
        }
        // The way to the admin process is not a group that an order can name.
        assert!(GroupName::parse("admin route").is_none());

        // After a reading of the configuration has replaced it, the number to give is 1, and 0 is refused.
        shared.counters.add_config_reload(ReloadResult::Replaced);
        let old = run(operation("b", 0, "127.0.0.1:2", 0, Change::Drain(true)));
        assert_eq!(
            old,
            Answer::Operated(Operated::Refused("configuration changed"))
        );
        let new = run(operation("b", 0, "127.0.0.1:2", 1, Change::Weight(None)));
        assert_eq!(new, Answer::Operated(Operated::Done(1)));

        // An order that nobody waits for is not done, and is written as dropped.
        let (reply, told) = oneshot::channel();
        drop(told);
        operate(
            &shared,
            OperateOrder::new(
                operation("b", 0, "127.0.0.1:2", 1, Change::Drain(true)),
                reply,
            ),
        );
        assert!(!drained("b", 0));

        // Before the listeners are bound nothing is done: `busy`, `starting`.
        let (reply, mut told) = oneshot::channel();
        let root = scratch();
        let (_, made) = made_in(&root.0, &["a"]);
        let switcher = switcher(&root.0, made[0]);
        let f = fixture();
        let order = Order::Operate(OperateOrder::new(
            operation("b", 0, "127.0.0.1:2", 1, Change::Drain(true)),
            reply,
        ));
        control_while_starting(order, &f.waits, &switcher, &shared);
        assert_eq!(
            told.try_recv().unwrap(),
            Answer::Operated(Operated::Busy("starting"))
        );
        assert!(!drained("b", 0));

        let record = |what: &str, group: &str, index: usize, address: &str, outcome: &str| {
            format!(
                "control: {what} upstream {group} server {index} 127.0.0.1:{address}: {outcome}"
            )
        };
        assert_eq!(
            lines.texts(),
            [
                record("drain", "b", 1, "3", "on (done)"),
                record("drain", "b", 0, "2", "on (refused configuration changed)"),
                record("drain", "c", 0, "2", "on (refused configuration changed)"),
                record("drain", "b", 0, "3", "on (refused server changed)"),
                record("drain", "b", 2, "2", "on (refused server changed)"),
                record("drain", "c", 0, "2", "on (refused unknown group)"),
                record("drain", "b", 0, "2", "on (refused configuration changed)"),
                record("weight", "b", 0, "2", "none (done)"),
                record("drain", "b", 0, "2", "on (dropped)"),
                record("drain", "b", 0, "2", "on (busy starting)"),
            ]
        );
    });
}
