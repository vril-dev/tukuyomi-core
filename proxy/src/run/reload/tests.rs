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
use crate::inbound::conn::SharedSetup;
use crate::inbound::session::RequestIds;
use crate::inbound::transport::tls::Tls;
use crate::inspect::driver::Ingress;
use crate::inspect::engines::Gates;
use crate::log::recording;
use crate::managed::store::tests::Fixture;
use crate::rules::switch::tests::{made_in, scratch, switcher};
use crate::run::control::GroupName;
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
            None,
        )),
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
