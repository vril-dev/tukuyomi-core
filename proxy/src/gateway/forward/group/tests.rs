use std::time::Duration;

use tukuyomi_kernel::Engine;

use super::*;
use crate::config::{CaptureMode, HashKey, SameSite, Sticky as Settings};
use crate::forward::origin::tests::config;

const FAIL_TIMEOUT: Duration = Duration::from_secs(10);

fn server(i: usize, max_fails: u32, backup: bool) -> ServerConfig {
    ServerConfig {
        address: format!("127.0.0.1:{}", 9000 + i).parse().unwrap(),
        weight: 1,
        max_fails,
        fail_timeout: FAIL_TIMEOUT,
        backup,
    }
}

/// A group of these servers, and the instant `ms` milliseconds after its start.
fn build(servers: Vec<ServerConfig>) -> (Upstreams, impl Fn(u64) -> Instant) {
    let mut forward = ForwardConfig::of(&[]);
    forward.groups[0].servers = servers;
    let upstreams = Upstreams::new(&forward, &config(), &Secret::fixed());
    let start = Instant::now();
    (upstreams, move |ms| start + Duration::from_millis(ms))
}

/// The servers that `pick` gives over `n` choices, none tried.
fn chosen(group: &Group, now: Instant, n: usize) -> Vec<usize> {
    (0..n)
        .filter_map(|_| group.pick(Tried::default(), now, None, None))
        .collect()
}

#[test]
fn a_server_with_max_fails_failures_in_the_window_is_left_out_for_the_fail_timeout_and_then_comes_back()
 {
    let (upstreams, at) = build(vec![server(0, 2, false), server(1, 2, false)]);
    let group = upstreams.group(0);
    group.fail(0, at(0));
    assert!(chosen(group, at(1), 4).contains(&0), "one failure of two");
    group.fail(0, at(1000));
    // Left out until 1000 ms plus the fail timeout.
    assert_eq!(chosen(group, at(1001), 4), [1, 1, 1, 1]);
    assert_eq!(chosen(group, at(10_999), 4), [1, 1, 1, 1]);
    assert!(chosen(group, at(11_000), 4).contains(&0));
    // After it came back it needs max_fails new failures.
    group.fail(0, at(11_000));
    assert!(chosen(group, at(11_001), 4).contains(&0));
    group.fail(0, at(11_002));
    assert_eq!(chosen(group, at(11_003), 4), [1, 1, 1, 1]);
}

#[test]
fn failures_that_are_further_apart_than_the_fail_timeout_do_not_add_up() {
    let (upstreams, at) = build(vec![server(0, 2, false), server(1, 2, false)]);
    let group = upstreams.group(0);
    group.fail(0, at(0));
    group.fail(0, at(10_000));
    group.fail(0, at(20_000));
    assert!(chosen(group, at(20_001), 4).contains(&0));
}

#[test]
fn a_server_is_not_left_out_if_it_is_the_only_one_or_does_not_count_failures() {
    let (upstreams, at) = build(vec![server(0, 1, false)]);
    let group = upstreams.group(0);
    for ms in 0..5 {
        group.fail(0, at(ms));
    }
    assert_eq!(chosen(group, at(10), 3), [0, 0, 0]);

    let (upstreams, at) = build(vec![server(0, 0, false), server(1, 1, false)]);
    let group = upstreams.group(0);
    for ms in 0..5 {
        group.fail(0, at(ms));
    }
    assert!(chosen(group, at(10), 4).contains(&0));
    // The failures are counted for the group also when the server does not count them to leave itself out.
    assert_eq!(group.failures(), 5);
    assert_eq!(
        upstreams.failures().map(|(_, n)| n).collect::<Vec<_>>(),
        [5]
    );
}

#[test]
fn a_server_that_was_tried_is_not_given_again_and_a_backup_serves_when_the_others_are_out() {
    let (upstreams, at) = build(vec![
        server(0, 1, false),
        server(1, 1, false),
        server(2, 1, true),
    ]);
    let group = upstreams.group(0);
    let mut tried = Tried::default();
    let mut order = Vec::new();
    while let Some(i) = group.pick(tried, at(1), None, None) {
        tried.add(i);
        order.push(i);
    }
    // Every server once, the backup last; then none.
    assert_eq!(order.len(), 3);
    assert_eq!(order[2], 2);
    // Both primaries out: the backup serves; all out: none.
    group.fail(0, at(2));
    group.fail(1, at(2));
    assert_eq!(chosen(group, at(3), 3), [2, 2, 2]);
    group.fail(2, at(3));
    assert_eq!(group.pick(Tried::default(), at(4), None, None), None);
    assert!(
        group
            .pick(Tried::default(), at(10_004), None, None)
            .is_some()
    );
}

use http::{HeaderMap, Uri};

use crate::config::RouteConfig;
use crate::forward::rewrite::{Headers, Query, Rewrite};
use crate::route::{Rule, Table};

#[test]
fn a_target_read_in_more_than_one_way_takes_no_route_with_a_path_and_so_no_edit() {
    let mut forward = ForwardConfig::of(&["127.0.0.1:9000".parse().unwrap()]);
    let rewrite = Rewrite::new(
        Some("/api/"),
        None,
        Some("/v2/"),
        Query::default(),
        Headers::default(),
        Headers::default(),
    )
    .unwrap();
    let route = RouteConfig {
        rewrite,
        ..RouteConfig::plain(0)
    };
    let rule = Rule::forward(None, Some("/api/")).unwrap();
    forward.routes = Table::new(vec![(rule, route)]).unwrap();
    let upstreams = Upstreams::new(&forward, &config(), &Secret::fixed());
    // The default route holds for what the route with the path does not, and it edits nothing.
    let sent = |target: &str| {
        let route = upstreams.find(None, target.as_bytes()).unwrap();
        let (_, uri) = route
            .rewrite
            .request(HeaderMap::new(), target.parse::<Uri>().unwrap())
            .unwrap();
        uri.to_string()
    };
    assert_eq!(sent("/api/x?a=1"), "/v2/x?a=1");
    for target in ["/api/../x", "/api//x", "/api/%2e/x", "/api/a;b", "/api/%2F"] {
        assert_eq!(sent(target), target);
    }
}

#[test]
fn the_upstreams_are_guarded_only_when_some_route_has_an_access_list() {
    use crate::forward::client_ip::{Access, Cidr};
    let guarded = |lists: &[(&[&str], &[&str])]| {
        let mut forward = ForwardConfig::of(&["127.0.0.1:9000".parse().unwrap()]);
        let nets = |list: &[&str]| list.iter().map(|net| Cidr::parse(net).unwrap()).collect();
        let entries = lists
            .iter()
            .enumerate()
            .map(|(i, &(deny, allow))| {
                let route = RouteConfig {
                    access: Access::new(nets(deny), nets(allow)),
                    ..RouteConfig::plain(0)
                };
                (
                    Rule::forward(None, Some(&format!("/r{i}/"))).unwrap(),
                    route,
                )
            })
            .collect();
        forward.routes = Table::new(entries).unwrap();
        Upstreams::new(&forward, &config(), &Secret::fixed()).guarded()
    };
    assert!(!guarded(&[]));
    assert!(!guarded(&[(&[], &[]), (&[], &[])]));
    assert!(guarded(&[(&[], &[]), (&["10.0.0.0/8"], &[])]));
    assert!(guarded(&[(&[], &["10.0.0.0/8"])]));
}

#[test]
fn the_way_to_the_admin_process_is_taken_by_the_name_of_its_host_alone() {
    let mut forward = ForwardConfig::of(&["127.0.0.1:9000".parse().unwrap()]);
    forward.admin = Some(AdminWay {
        host: "admin.example".to_owned(),
        access: Access::default(),
        server: "127.0.0.1:9180".parse().unwrap(),
        engine: Engine::Coraza,
    });
    let upstreams = Upstreams::new(&forward, &config(), &Secret::fixed());
    let way = |host: &[u8]| {
        upstreams
            .admin(Some(host))
            .map(|(route, _)| route.group.servers[0].address())
    };
    let admin = Some("127.0.0.1:9180".parse().unwrap());
    for host in [
        &b"admin.example"[..],
        b"ADMIN.Example",
        b"admin.example:8443",
        b"admin.example.",
    ] {
        assert_eq!(way(host), admin, "{host:?}");
    }
    for host in [
        &b"xadmin.example"[..],
        b"admin.example.evil",
        b"a.admin.example",
        b"admin.example:0",
        b"[::1",
    ] {
        assert_eq!(way(host), None, "{host:?}");
    }
    assert!(upstreams.admin(None).is_none());
    // Its requests are never copied, whatever `capture.requests` says; those of a route that says nothing follow it.
    let route = upstreams.admin(Some(b"admin.example")).unwrap().0;
    assert_eq!(route.capture, Some(CaptureMode::Off));
    assert_eq!(upstreams.find(None, b"/").unwrap().capture, None);
    // A configuration without the way has none.
    let plain = Upstreams::new(&ForwardConfig::of(&[]), &config(), &Secret::fixed());
    assert!(plain.admin(Some(b"admin.example")).is_none());
}

/// The group `main` of these servers, made from the groups `earlier` when the configuration is read again.
fn reread(earlier: &Upstreams, servers: Vec<ServerConfig>) -> Upstreams {
    let mut forward = ForwardConfig::of(&[]);
    forward.groups[0].servers = servers;
    Upstreams::following(&forward, &config(), &Secret::fixed(), earlier)
}

#[test]
fn a_server_that_is_left_out_stays_left_out_when_the_configuration_is_read_again() {
    let servers = || vec![server(0, 1, false), server(1, 1, false)];
    let (earlier, at) = build(servers());
    earlier.group(0).fail(0, at(1000));
    let later = reread(&earlier, servers());
    let group = later.group(0);
    // Left out until 1000 ms plus the fail timeout, as it was.
    assert_eq!(chosen(group, at(1001), 4), [1, 1, 1, 1]);
    assert_eq!(chosen(group, at(10_999), 4), [1, 1, 1, 1]);
    assert!(chosen(group, at(11_000), 4).contains(&0));
    assert_eq!(later.anew(&earlier).count(), 0);

    // The failures of the only server of a group are counted too: with a second server added, it is left out.
    let (earlier, at) = build(vec![server(0, 1, false)]);
    earlier.group(0).fail(0, at(1000));
    let later = reread(&earlier, servers());
    assert_eq!(chosen(later.group(0), at(1001), 4), [1, 1, 1, 1]);
}

#[test]
fn a_failure_counted_for_the_group_it_replaces_counts_for_the_new_group_and_the_other_way_round() {
    let servers = || vec![server(0, 2, false), server(1, 2, false)];
    let (earlier, at) = build(servers());
    let later = reread(&earlier, servers());
    // One failure for each group makes the 2 that leave the server out, for both.
    earlier.group(0).fail(0, at(0));
    assert!(chosen(later.group(0), at(1), 4).contains(&0));
    later.group(0).fail(0, at(1));
    assert_eq!(chosen(earlier.group(0), at(2), 4), [1, 1, 1, 1]);
    assert_eq!(chosen(later.group(0), at(2), 4), [1, 1, 1, 1]);
    // The failures of a group are its own, and start from 0 with the new group.
    assert_eq!(earlier.group(0).failures(), 1);
    assert_eq!(later.group(0).failures(), 1);
}

#[test]
fn a_server_counts_from_nothing_when_its_limits_change_or_it_is_in_a_group_with_another_name() {
    let (earlier, at) = build(vec![server(0, 1, false), server(1, 1, false)]);
    earlier.group(0).fail(0, at(0));
    let more_fails = |server: &mut ServerConfig| server.max_fails = 2;
    let longer_timeout = |server: &mut ServerConfig| server.fail_timeout = Duration::from_secs(11);
    let edits: [&dyn Fn(&mut ServerConfig); 2] = [&more_fails, &longer_timeout];
    for edit in edits {
        // A third server is added; it has nothing before it, so it is not counted among those that start anew.
        let mut servers = vec![
            server(0, 1, false),
            server(1, 1, false),
            server(2, 1, false),
        ];
        edit(&mut servers[0]);
        let later = reread(&earlier, servers);
        assert!(chosen(later.group(0), at(1), 6).contains(&0));
        assert_eq!(later.anew(&earlier).collect::<Vec<_>>(), [("main", 1)]);
    }

    let mut renamed = ForwardConfig::of(&[]);
    renamed.groups[0].name = "other".to_owned();
    renamed.groups[0].servers = vec![server(0, 1, false), server(1, 1, false)];
    let later = Upstreams::following(&renamed, &config(), &Secret::fixed(), &earlier);
    assert!(chosen(later.group(0), at(1), 4).contains(&0));
    assert_eq!(later.anew(&earlier).count(), 0);
}

#[test]
fn a_server_counts_from_nothing_when_it_is_spoken_to_in_another_way() {
    use std::fs;
    use std::path::PathBuf;

    use crate::config::Address;
    use crate::forward::tls::tests::Pki;
    use crate::forward::tls::{self, Authorities, Client, Settings};

    let pki = Pki::new();
    let bytes = fs::read(pki.ca()).unwrap();
    let copy = pki.file("copy.pem", &bytes);
    // The same authorities in other bytes: a line feed more.
    let longer = pki.file("longer.pem", &[bytes.as_slice(), b"\n"].concat());
    let by = |path: PathBuf, name: &str| Settings {
        authorities: Authorities::File(path),
        server_name: Some(name.to_owned()),
    };
    // The group of two servers, spoken to as `settings` say (plainly for `None`), made from `earlier` if there is one.
    let group = |settings: Option<Settings>, earlier: Option<&Upstreams>| {
        let mut forward = ForwardConfig::of(&[]);
        forward.groups[0].servers = vec![server(0, 1, false), server(1, 1, false)];
        if let Some(settings) = &settings {
            let names = forward.groups[0]
                .servers
                .iter()
                .map(|server| tls::name_of(settings, &Address::Literal(server.address)).unwrap())
                .collect();
            forward.groups[0].tls = Some(Client::new(tls::config(settings).unwrap(), names));
        }
        match earlier {
            Some(earlier) => Upstreams::following(&forward, &config(), &Secret::fixed(), earlier),
            None => Upstreams::new(&forward, &config(), &Secret::fixed()),
        }
    };

    let earlier = group(Some(by(pki.ca(), "app.test")), None);
    earlier.group(0).fail(0, Instant::now());
    assert!(earlier.group(0).left_out(0));
    for (what, settings, same) in [
        ("the same file", Some(by(pki.ca(), "app.test")), true),
        ("a copy of the file", Some(by(copy, "app.test")), true),
        ("another name", Some(by(pki.ca(), "other.test")), false),
        ("other bytes", Some(by(longer, "app.test")), false),
        ("no TLS", None, false),
    ] {
        let later = group(settings, Some(&earlier));
        assert_eq!(later.group(0).left_out(0), same, "{what}");
        assert_eq!(later.anew(&earlier).count(), usize::from(!same), "{what}");
    }

    // A server that was plain is spoken to over TLS: it counts from nothing too.
    let plain = group(None, None);
    plain.group(0).fail(0, Instant::now());
    assert!(plain.group(0).left_out(0));
    let later = group(Some(by(pki.ca(), "app.test")), Some(&plain));
    assert!(!later.group(0).left_out(0));
}

#[test]
fn a_server_is_the_same_by_its_address_and_its_place_among_those_at_that_address_not_by_its_index()
{
    // The first address is written twice, and it is the second of the two that fails.
    let (earlier, at) = build(vec![
        server(0, 1, false),
        server(1, 1, false),
        server(0, 1, false),
    ]);
    earlier.group(0).fail(2, at(0));
    // Read again with another order, and the first of the two as an IPv4 address written as IPv6.
    let mut servers = vec![
        server(0, 1, false),
        server(0, 1, false),
        server(1, 1, false),
    ];
    servers[0].address = "[::ffff:127.0.0.1]:9000".parse().unwrap();
    let later = reread(&earlier, servers);
    let picked = chosen(later.group(0), at(1), 6);
    assert!(picked.contains(&0) && picked.contains(&2), "{picked:?}");
    assert!(!picked.contains(&1), "{picked:?}");
    assert_eq!(later.anew(&earlier).count(), 0);
}

/// The group of these servers with this `balance`, and the instant `ms` milliseconds after its start.
fn balanced(servers: Vec<ServerConfig>, balance: Balance) -> (Upstreams, impl Fn(u64) -> Instant) {
    let mut forward = ForwardConfig::of(&[]);
    forward.groups[0].servers = servers;
    forward.groups[0].balance = balance;
    let upstreams = Upstreams::new(&forward, &config(), &Secret::fixed());
    let start = Instant::now();
    (upstreams, move |ms| start + Duration::from_millis(ms))
}

/// How many times each of the three servers is among `picked`.
fn shares(picked: &[usize]) -> [usize; 3] {
    [0, 1, 2].map(|server| picked.iter().filter(|&&p| p == server).count())
}

#[test]
fn the_balance_chooses_the_first_server_of_a_request_and_the_next_ones_go_by_weight() {
    let servers = || {
        vec![
            server(0, 1, false),
            server(1, 1, false),
            server(2, 1, false),
        ]
    };
    // The fewest requests: server 2 has none, 0 has one and 1 has two. After it was tried, the others take turns
    // although 0 has fewer requests than 1.
    let (upstreams, at) = balanced(servers(), Balance::LeastConn);
    let group = upstreams.group(0);
    let _busy = [0, 1, 1].map(|server| group.server(server).count_request());
    assert_eq!(group.pick(Tried::default(), at(1), None, None), Some(2));
    let mut tried = Tried::default();
    tried.add(2);
    let next: Vec<usize> = (0..4)
        .filter_map(|_| group.pick(tried, at(1), None, None))
        .collect();
    assert_eq!(shares(&next), [2, 2, 0]);

    // The key chooses one server, always the same; the next one is not the next best of the key but the weighted
    // order. A group that has no key for the request chooses by weight.
    let (upstreams, at) = balanced(servers(), Balance::Hash(HashKey::ClientIp));
    let group = upstreams.group(0);
    let client = "203.0.113.9".parse().unwrap();
    let key = group.key(client, &HeaderMap::new()).unwrap();
    let home = group
        .pick(Tried::default(), at(1), Some(&key), None)
        .unwrap();
    for _ in 0..4 {
        assert_eq!(
            group.pick(Tried::default(), at(1), Some(&key), None),
            Some(home)
        );
    }
    let mut tried = Tried::default();
    tried.add(home);
    let next: Vec<usize> = (0..4)
        .filter_map(|_| group.pick(tried, at(1), Some(&key), None))
        .collect();
    assert_eq!(next.iter().filter(|&&server| server == home).count(), 0);
    assert_eq!(next.iter().filter(|&&server| server == next[0]).count(), 2);
    let none: Vec<usize> = (0..6)
        .filter_map(|_| group.pick(Tried::default(), at(1), None, None))
        .collect();
    assert_eq!(shares(&none), [2, 2, 2]);

    // The server of the key is left out: the key goes to another server, and back when it comes back.
    group.fail(home, at(2));
    let moved = group
        .pick(Tried::default(), at(3), Some(&key), None)
        .unwrap();
    assert_ne!(moved, home);
    assert_eq!(
        group.pick(Tried::default(), at(4), Some(&key), None),
        Some(moved)
    );
    assert_eq!(
        group.pick(Tried::default(), at(10_003), Some(&key), None),
        Some(home)
    );
}

#[test]
fn the_requests_that_a_server_has_are_counted_together_by_the_old_group_and_the_new_whatever_changed()
 {
    let (earlier, _) = build(vec![server(0, 1, false), server(1, 1, false)]);
    let began = earlier.group(0).server(0).count_request();
    // The limits of the server change, so its failures count from nothing, and its requests do not.
    let later = reread(&earlier, vec![server(0, 2, false), server(1, 1, false)]);
    assert_eq!(later.anew(&earlier).collect::<Vec<_>>(), [("main", 1)]);
    let has = |upstreams: &Upstreams, server: usize| upstreams.group(0).server(server).in_use();
    assert_eq!((has(&earlier, 0), has(&later, 0)), (1, 1));
    let again = later.group(0).server(0).count_request();
    assert_eq!((has(&earlier, 0), has(&later, 0)), (2, 2));
    // A request that began under the old configuration ends: it is counted down for the new one.
    drop(began);
    assert_eq!((has(&earlier, 0), has(&later, 0)), (1, 1));
    drop(again);
    assert_eq!(
        (has(&earlier, 0), has(&later, 0), has(&later, 1)),
        (0, 0, 0)
    );
}

/// The state of the group `main` of `upstreams` at the instant `now`.
fn state_at(upstreams: &Upstreams, now: Instant) -> GroupState<'_> {
    upstreams.state_of("main", now).unwrap()
}

#[test]
fn a_server_shows_how_long_it_is_left_out_and_the_failures_that_left_it_out_after_their_window_is_over()
 {
    // Three failures leave the server out, within the window of 10 s.
    let (upstreams, at) = build(vec![server(0, 3, false), server(1, 3, false)]);
    let group = upstreams.group(0);
    for ms in [0, 4_000, 8_000] {
        group.fail(0, at(ms));
    }
    // The times are those of a start a moment before `at(0)`, so the rests are a little short, never long.
    let first = &state_at(&upstreams, at(9_000)).servers[0];
    assert!((8_900..=9_000).contains(&first.excluded_ms), "{first:?}");
    assert_eq!((first.usable, first.fails), (false, 3));
    // The window is over, and the server is left out still: it shows the failures that left it out.
    let first = &state_at(&upstreams, at(12_000)).servers[0];
    assert!((5_900..=6_000).contains(&first.excluded_ms), "{first:?}");
    assert_eq!((first.usable, first.fails), (false, 3));
    // It is back, and its window is over: the next failure begins a new one.
    let first = &state_at(&upstreams, at(18_100)).servers[0];
    assert_eq!((first.usable, first.excluded_ms, first.fails), (true, 0, 0));
    // The other server counted nothing.
    let second = &state_at(&upstreams, at(9_000)).servers[1];
    assert_eq!(
        (second.usable, second.excluded_ms, second.fails),
        (true, 0, 0)
    );
}

#[test]
fn the_only_server_of_a_group_is_never_shown_left_out_and_a_server_that_counts_none_shows_no_failures()
 {
    let (upstreams, at) = build(vec![server(0, 1, false)]);
    for ms in 0..5 {
        upstreams.group(0).fail(0, at(ms));
    }
    // It counts its failures while their window is open, and is not left out for them.
    let only = &state_at(&upstreams, at(10)).servers[0];
    assert_eq!((only.usable, only.excluded_ms, only.fails), (true, 0, 5));
    let only = &state_at(&upstreams, at(10_100)).servers[0];
    assert_eq!((only.usable, only.excluded_ms, only.fails), (true, 0, 0));

    let (upstreams, at) = build(vec![server(0, 0, false), server(1, 1, false)]);
    for ms in 0..5 {
        upstreams.group(0).fail(0, at(ms));
    }
    let silent = &state_at(&upstreams, at(10)).servers[0];
    assert_eq!(
        (silent.usable, silent.excluded_ms, silent.fails),
        (true, 0, 0)
    );
    // The group counted them all the same.
    assert_eq!(upstreams.group(0).failures(), 5);
}

#[test]
fn the_state_of_a_group_has_its_servers_in_order_with_their_settings_and_the_requests_they_have() {
    // The first and the third server are at one address: they are told apart by their places.
    let mut servers = vec![server(0, 1, false), server(1, 2, true), server(2, 1, false)];
    servers[2].address = servers[0].address;
    servers[1].weight = 7;
    let (upstreams, at) = build(servers);
    let request = upstreams.group(0).server(1).count_request();
    let state = state_at(&upstreams, at(1));
    assert_eq!((state.name, state.balance), ("main", "round_robin"));
    assert_eq!(
        state
            .servers
            .iter()
            .map(|server| (server.index, server.address.port(), server.backup))
            .collect::<Vec<_>>(),
        [(0, 9000, false), (1, 9001, true), (2, 9000, false)]
    );
    let second = &state.servers[1];
    assert_eq!(
        (second.weight, second.max_fails, second.fail_timeout_ms),
        (7, 2, 10_000)
    );
    assert_eq!((state.usable(), state.in_progress()), (3, 1));
    drop(request);
    assert_eq!(state_at(&upstreams, at(1)).in_progress(), 0);

    // The word of each balance.
    for (balance, word) in [
        (Balance::LeastConn, "least_conn"),
        (Balance::Hash(HashKey::ClientIp), "hash"),
    ] {
        let (upstreams, at) = balanced(vec![server(0, 1, false)], balance);
        assert_eq!(state_at(&upstreams, at(1)).balance, word);
    }
}

#[test]
fn the_way_to_the_admin_process_and_a_group_that_is_not_there_have_no_state() {
    let mut forward = ForwardConfig::of(&["127.0.0.1:9000".parse().unwrap()]);
    forward.admin = Some(AdminWay {
        host: "admin.example".to_owned(),
        access: Access::default(),
        server: "127.0.0.1:9180".parse().unwrap(),
        engine: Engine::Coraza,
    });
    let upstreams = Upstreams::new(&forward, &config(), &Secret::fixed());
    let now = Instant::now();
    assert_eq!(upstreams.group_count(), 1);
    let names: Vec<&str> = upstreams.states(now).map(|group| group.name).collect();
    assert_eq!(names, ["main"]);
    assert!(upstreams.state_of(ADMIN_GROUP, now).is_none());
    assert!(upstreams.state_of("other", now).is_none());
}

/// The address of the server that `server(i, ..)` makes.
fn addr(i: usize) -> SocketAddr {
    format!("127.0.0.1:{}", 9000 + i).parse().unwrap()
}

/// Does `change` to the server at `index` of the group `main`, which is there.
fn operate(upstreams: &Upstreams, index: usize, change: Change) {
    upstreams
        .operate("main", index, addr(index), change)
        .unwrap();
}

#[test]
fn a_drained_server_is_chosen_for_no_request_also_the_only_one_or_a_backup_and_comes_back_with_the_drain_taken_away()
 {
    let (upstreams, at) = build(vec![
        server(0, 1, false),
        server(1, 1, false),
        server(2, 1, true),
    ]);
    let group = upstreams.group(0);
    operate(&upstreams, 0, Change::Drain(true));
    assert_eq!(chosen(group, at(1), 4), [1, 1, 1, 1]);
    // It is shown drained and not usable, and it is not left out for that.
    let first = &state_at(&upstreams, at(1)).servers[0];
    assert_eq!(
        (first.drain, first.usable, first.excluded_ms),
        (true, false, 0)
    );
    assert_eq!(state_at(&upstreams, at(1)).usable(), 2);
    // Both primaries drained: the backup serves. The backup drained too: nothing is chosen.
    operate(&upstreams, 1, Change::Drain(true));
    assert_eq!(chosen(group, at(1), 3), [2, 2, 2]);
    operate(&upstreams, 2, Change::Drain(true));
    assert_eq!(group.pick(Tried::default(), at(1), None, None), None);
    // The drain taken away: the server is chosen again, and a drained backup stays unused while a primary can serve.
    operate(&upstreams, 0, Change::Drain(false));
    assert_eq!(chosen(group, at(1), 2), [0, 0]);
    assert!(!state_at(&upstreams, at(1)).servers[0].drain);

    // The only server of a group is drained too: the group has none to give.
    let (upstreams, at) = build(vec![server(0, 1, false)]);
    operate(&upstreams, 0, Change::Drain(true));
    assert_eq!(
        upstreams.group(0).pick(Tried::default(), at(1), None, None),
        None
    );
    operate(&upstreams, 0, Change::Drain(false));
    assert_eq!(
        upstreams.group(0).pick(Tried::default(), at(1), None, None),
        Some(0)
    );
}

#[test]
fn a_weight_that_an_operator_sets_takes_the_place_of_the_configured_one_and_the_turn_begins_again()
{
    assert_eq!(
        [0, 1, 100, 101].map(|number| Weight::new(number).map(Weight::get)),
        [None, Some(1), Some(100), None]
    );
    let set = |weight: u64| Change::Weight(Weight::new(weight));

    // Two servers of the weights 1 and 1, one choice made, then the first is set to 3: the choices go as those of a
    // new group with the weights 3 and 1, whatever the choice before left in the numbers.
    let (upstreams, at) = build(vec![server(0, 1, false), server(1, 1, false)]);
    let group = upstreams.group(0);
    assert_eq!(chosen(group, at(1), 1), [0]);
    operate(&upstreams, 0, set(3));
    let mut weighted = vec![server(0, 1, false), server(1, 1, false)];
    weighted[0].weight = 3;
    let (fresh, _) = build(weighted);
    assert_eq!(chosen(group, at(1), 8), chosen(fresh.group(0), at(1), 8));
    // The state shows both weights; the weight of the configuration is the same as it was.
    let first = &state_at(&upstreams, at(1)).servers[0];
    assert_eq!((first.weight, first.weight_override), (1, Some(3)));
    // Taken away, the weight of the configuration is the one: the same shares as before.
    operate(&upstreams, 0, Change::Weight(None));
    assert_eq!(state_at(&upstreams, at(1)).servers[0].weight_override, None);
    let shares = chosen(group, at(1), 8);
    assert_eq!(shares.iter().filter(|&&index| index == 0).count(), 4);

    // The fewest requests for the weight reads the weight that was set: 2 requests for 3 are fewer than 1 for 1.
    let (upstreams, at) = balanced(
        vec![server(0, 1, false), server(1, 1, false)],
        Balance::LeastConn,
    );
    let group = upstreams.group(0);
    let _held = [
        group.server(0).count_request(),
        group.server(0).count_request(),
        group.server(1).count_request(),
    ];
    assert_eq!(group.pick(Tried::default(), at(1), None, None), Some(1));
    operate(&upstreams, 0, set(3));
    assert_eq!(group.pick(Tried::default(), at(1), None, None), Some(0));
}

#[test]
fn clearing_the_failures_makes_a_server_that_was_left_out_chosen_at_once_and_leaves_the_drain_and_the_weight()
 {
    let (upstreams, at) = build(vec![server(0, 2, false), server(1, 2, false)]);
    let group = upstreams.group(0);
    group.fail(0, at(0));
    group.fail(0, at(1));
    assert_eq!(chosen(group, at(2), 4), [1, 1, 1, 1]);
    operate(&upstreams, 0, Change::Weight(Weight::new(5)));
    operate(&upstreams, 0, Change::Drain(true));
    operate(&upstreams, 0, Change::Clear);
    // It is drained still, and the weight that was set is still set; the failures are gone.
    let first = &state_at(&upstreams, at(3)).servers[0];
    assert_eq!(
        (
            first.drain,
            first.weight_override,
            first.excluded_ms,
            first.fails
        ),
        (true, Some(5), 0, 0)
    );
    operate(&upstreams, 0, Change::Drain(false));
    assert!(chosen(group, at(3), 4).contains(&0));
    // It needs `max_fails` new failures to be left out again.
    group.fail(0, at(4));
    assert!(chosen(group, at(5), 4).contains(&0));
    group.fail(0, at(6));
    assert_eq!(chosen(group, at(7), 4), [1, 1, 1, 1]);
    // A server that counts no failures has none to clear, and the order is done all the same.
    let (upstreams, _) = build(vec![server(0, 0, false), server(1, 1, false)]);
    operate(&upstreams, 0, Change::Clear);
}

#[test]
fn a_server_is_found_by_its_group_its_place_and_its_address_and_not_otherwise() {
    let mut servers = vec![server(0, 1, false), server(1, 1, false)];
    // An IPv4 address that the configuration writes as IPv6 is the IPv4 address, as the state shows it.
    servers[0].address = "[::ffff:127.0.0.1]:9000".parse().unwrap();
    let (upstreams, _) = build(servers);
    assert_eq!(upstreams.operate("main", 0, addr(0), Change::Clear), Ok(()));
    assert_eq!(
        upstreams.operate("other", 0, addr(0), Change::Clear),
        Err(Missing::Group)
    );
    assert_eq!(
        upstreams.operate(ADMIN_GROUP, 0, addr(0), Change::Clear),
        Err(Missing::Group)
    );
    // The place past the last server, the address of the other server, and an address written another way.
    for (index, address) in [
        (2, addr(2)),
        (0, addr(1)),
        (0, "[::ffff:127.0.0.1]:9000".parse().unwrap()),
    ] {
        assert_eq!(
            upstreams.operate("main", index, address, Change::Drain(true)),
            Err(Missing::Server),
            "{index} {address}"
        );
    }
    // Nothing was done by those.
    assert_eq!(state_at(&upstreams, Instant::now()).usable(), 2);
}

#[test]
fn a_drain_and_a_weight_go_on_when_the_configuration_is_read_again_and_are_dropped_with_the_server()
{
    let servers = || {
        vec![
            server(0, 1, false),
            server(1, 1, false),
            server(2, 1, false),
        ]
    };
    let (earlier, at) = build(servers());
    operate(&earlier, 0, Change::Drain(true));
    operate(&earlier, 1, Change::Weight(Weight::new(4)));
    // The limits of the first server change, so its failures start anew, and its drain goes on.
    let mut changed = servers();
    changed[0].max_fails = 2;
    let later = reread(&earlier, changed);
    let state = state_at(&later, at(1));
    assert_eq!(
        (state.servers[0].drain, state.servers[1].weight_override),
        (true, Some(4))
    );
    assert_eq!(state.servers[1].weight, 1);
    assert_eq!(later.dropped(&earlier).count(), 0);
    // The groups share them: a change through the new one is a change of the old one, which still serves requests.
    operate(&later, 0, Change::Drain(false));
    assert!(!state_at(&earlier, at(1)).servers[0].drain);
    operate(&later, 0, Change::Drain(true));

    // The first server is gone: its drain is dropped, and the weight of the second goes on.
    let fewer = reread(&later, vec![server(1, 1, false), server(2, 1, false)]);
    assert_eq!(fewer.dropped(&later).collect::<Vec<_>>(), [("main", 1)]);
    assert_eq!(state_at(&fewer, at(1)).servers[0].weight_override, Some(4));
    // It comes back with a rollback: nothing is put back on it.
    let back = reread(&fewer, servers());
    assert_eq!(back.dropped(&fewer).count(), 0);
    assert!(!state_at(&back, at(1)).servers[0].drain);
    // A group that the new configuration does not have is dropped whole: both servers that had something.
    let mut renamed = ForwardConfig::of(&[]);
    renamed.groups[0].name = "other".to_owned();
    renamed.groups[0].servers = servers();
    let elsewhere = Upstreams::following(&renamed, &config(), &Secret::fixed(), &later);
    assert_eq!(elsewhere.dropped(&later).collect::<Vec<_>>(), [("main", 2)]);
}

use super::health::{Checked, Reason};

/// The checks that the tests give a group: a status of 200 to 399 passes.
fn watched(fails: u32, passes: u32) -> Health {
    Health {
        path: "/health".to_owned(),
        host: None,
        interval: Duration::from_secs(5),
        timeout: Duration::from_secs(2),
        fails,
        passes,
        status: 200..=399,
    }
}

/// What a check that was answered with `status` finds.
fn answered(status: u16) -> Checked {
    Checked {
        reason: if (200..=399).contains(&status) {
            Reason::Ok
        } else {
            Reason::Status
        },
        status: Some(status),
    }
}

/// The group `main` of these servers with `health`, made from the groups `earlier` when there are some.
fn checked(
    servers: Vec<ServerConfig>,
    health: Option<Health>,
    earlier: Option<&Upstreams>,
) -> Upstreams {
    let mut forward = ForwardConfig::of(&[]);
    forward.groups[0].servers = servers;
    forward.groups[0].health = health;
    match earlier {
        Some(earlier) => Upstreams::following(&forward, &config(), &Secret::fixed(), earlier),
        None => Upstreams::new(&forward, &config(), &Secret::fixed()),
    }
}

#[test]
fn a_server_that_the_checks_found_unhealthy_is_chosen_for_no_request_also_the_only_one_or_a_backup()
{
    let health = watched(1, 1);
    let servers = || vec![server(0, 1, false), server(1, 1, false), server(2, 1, true)];
    let upstreams = checked(servers(), Some(health.clone()), None);
    let group = upstreams.group(0);
    let now = Instant::now();
    let record = |index: usize, status: u16| {
        group
            .server(index)
            .active()
            .record(answered(status), &health, 5);
    };
    // A server that was not checked is chosen, and one that fails the check is not.
    assert!(chosen(group, now, 6).contains(&0));
    record(0, 500);
    assert_eq!(chosen(group, now, 4), [1, 1, 1, 1]);
    let state = upstreams.state_of("main", now).unwrap();
    let first = &state.servers[0];
    assert_eq!(
        (first.usable, first.excluded_ms, first.drain),
        (false, 0, false)
    );
    assert_eq!(first.health.as_ref().map(|h| h.down), Some(true));
    assert_eq!(state.usable(), 2);
    // The failures of the requests and what an operator clears are another thing: the verdict stays.
    for _ in 0..3 {
        group.fail(0, now);
    }
    operate(&upstreams, 0, Change::Clear);
    assert!(group.server(0).unhealthy());
    assert_eq!(chosen(group, now, 4), [1, 1, 1, 1]);
    // Both primaries unhealthy: the backup serves. The backup too: nothing is chosen.
    record(1, 503);
    assert_eq!(chosen(group, now, 3), [2, 2, 2]);
    record(2, 500);
    assert_eq!(group.pick(Tried::default(), now, None, None), None);
    // A server is healthy again by the checks alone.
    record(0, 200);
    assert_eq!(chosen(group, now, 2), [0, 0]);

    // The only server of a group is found unhealthy too, which a request's failures never do: the group has none to give.
    let upstreams = checked(vec![server(0, 1, false)], Some(health.clone()), None);
    let only = upstreams.group(0);
    for _ in 0..3 {
        only.fail(0, now);
    }
    assert_eq!(only.pick(Tried::default(), now, None, None), Some(0));
    only.server(0).active().record(answered(500), &health, 5);
    assert_eq!(only.pick(Tried::default(), now, None, None), None);
    assert_eq!(upstreams.state_of("main", now).unwrap().usable(), 0);

    // A group without checks has no `health` in its state.
    let plain = checked(servers(), None, None);
    let state = plain.state_of("main", now).unwrap();
    assert!(state.servers.iter().all(|server| server.health.is_none()));
}

#[test]
fn what_the_checks_found_goes_on_when_the_configuration_is_read_again_if_the_health_and_the_way_to_the_server_are_the_same()
 {
    let servers = || vec![server(0, 1, false), server(1, 1, false)];
    let health = watched(1, 1);
    let earlier = checked(servers(), Some(health.clone()), None);
    let down = |upstreams: &Upstreams, index: usize| upstreams.group(0).server(index).unhealthy();
    earlier
        .group(0)
        .server(0)
        .active()
        .record(answered(500), &health, 7);
    // The same `health`: the server is unhealthy still, and the two groups share what they find.
    let later = checked(servers(), Some(health.clone()), Some(&earlier));
    assert!(down(&later, 0) && !down(&later, 1));
    assert_eq!(later.health_anew(&earlier).count(), 0);
    later
        .group(0)
        .server(0)
        .active()
        .record(answered(200), &health, 8);
    assert!(!down(&earlier, 0));
    // The last check is the time that the checks go on from.
    assert_eq!(later.group(0).server(0).active().checked(), Some(8));
    earlier
        .group(0)
        .server(0)
        .active()
        .record(answered(500), &health, 9);
    // Any other `health`, and none: the server begins again as healthy and not checked, and a line says that the
    // servers that were unhealthy do. A server that was healthy, and one that has no counterpart, are not counted.
    let mut slower = health.clone();
    slower.interval = Duration::from_secs(6);
    let mut stricter = health.clone();
    stricter.status = 200..=299;
    for (what, other) in [
        ("another interval", Some(slower)),
        ("other statuses", Some(stricter)),
        ("none", None),
    ] {
        let mut more = servers();
        more.push(server(2, 1, false));
        let later = checked(more, other, Some(&earlier));
        assert!(!down(&later, 0), "{what}");
        assert_eq!(later.group(0).server(0).active().checked(), None, "{what}");
        assert_eq!(
            later.health_anew(&earlier).collect::<Vec<_>>(),
            [("main", 1)],
            "{what}"
        );
    }
    // A group with checks that follows one without has nothing to go on with, and counts nothing.
    let unchecked = checked(servers(), None, None);
    let later = checked(servers(), Some(health), Some(&unchecked));
    assert_eq!(later.health_anew(&unchecked).count(), 0);
}

#[test]
fn what_the_checks_found_does_not_go_on_for_a_server_that_is_spoken_to_in_another_way() {
    use crate::config::Address;
    use crate::forward::tls::tests::Pki;
    use crate::forward::tls::{self, Authorities, Client, Settings};

    let pki = Pki::new();
    let health = watched(1, 1);
    let by = |name: &str| Settings {
        authorities: Authorities::File(pki.ca()),
        server_name: Some(name.to_owned()),
    };
    let group = |settings: Option<Settings>, earlier: Option<&Upstreams>| {
        let mut forward = ForwardConfig::of(&[]);
        forward.groups[0].servers = vec![server(0, 1, false), server(1, 1, false)];
        forward.groups[0].health = Some(health.clone());
        if let Some(settings) = &settings {
            let names = forward.groups[0]
                .servers
                .iter()
                .map(|server| tls::name_of(settings, &Address::Literal(server.address)).unwrap())
                .collect();
            forward.groups[0].tls = Some(Client::new(tls::config(settings).unwrap(), names));
        }
        match earlier {
            Some(earlier) => Upstreams::following(&forward, &config(), &Secret::fixed(), earlier),
            None => Upstreams::new(&forward, &config(), &Secret::fixed()),
        }
    };
    let earlier = group(Some(by("app.test")), None);
    earlier
        .group(0)
        .server(0)
        .active()
        .record(answered(500), &health, 1);
    for (what, settings, same) in [
        ("the same", Some(by("app.test")), true),
        ("another name", Some(by("other.test")), false),
        ("no TLS", None, false),
    ] {
        let later = group(settings, Some(&earlier));
        assert_eq!(later.group(0).server(0).unhealthy(), same, "{what}");
        assert_eq!(
            later.health_anew(&earlier).count(),
            usize::from(!same),
            "{what}"
        );
    }
}

/// The configuration whose group `main` has these servers and `sticky` with the cookie `sid`.
fn sticky_forward(servers: Vec<ServerConfig>) -> ForwardConfig {
    let mut forward = ForwardConfig::of(&[]);
    forward.groups[0].servers = servers;
    forward.groups[0].sticky = Some(Settings {
        cookie: "sid".to_owned(),
        ttl: Duration::from_secs(3600),
        path: "/".to_owned(),
        domain: None,
        same_site: SameSite::Lax,
        http_only: true,
    });
    forward
}

/// The fields of a request that comes with the cookie that the group `main` of `upstreams` sets for the server at
/// `index`.
fn cookied(upstreams: &Upstreams, index: usize) -> HeaderMap {
    let mut answer = HeaderMap::new();
    upstreams.group(0).stick(&mut answer, index, None, false);
    let line = answer
        .get(http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    let mut request = HeaderMap::new();
    request.insert(
        http::header::COOKIE,
        line.split(';').next().unwrap().parse().unwrap(),
    );
    request
}

#[test]
fn the_server_that_the_cookie_names_is_chosen_first_while_it_can_be_chosen() {
    let servers = || {
        vec![
            server(0, 1, false),
            server(1, 1, false),
            server(2, 1, false),
            server(3, 1, true),
        ]
    };
    let upstreams = Upstreams::new(&sticky_forward(servers()), &config(), &Secret::fixed());
    let group = upstreams.group(0);
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let first = |ms: u64, fields: &HeaderMap| {
        group.pick(
            Tried::default(),
            at(ms),
            None,
            group.pinned(fields).as_ref(),
        )
    };
    // The cookie of server 1 is followed again and again, where the weighted round robin would go round.
    let named = cookied(&upstreams, 1);
    for ms in 1..=6 {
        assert_eq!(first(ms, &named), Some(1));
    }
    // A request with no cookie, or one that does not fit, is chosen by the balance of the group.
    let none: Vec<_> = (0..6)
        .filter_map(|ms| first(ms, &HeaderMap::new()))
        .collect();
    assert_eq!(shares(&none), [2, 2, 2]);
    // A server that is drained, left out or found unhealthy is not chosen, and is again when it can be.
    operate(&upstreams, 1, Change::Drain(true));
    let moved = first(7, &named).unwrap();
    assert_ne!(moved, 1);
    // The answer of the server that was chosen instead names that server.
    let mut answer = HeaderMap::new();
    group.stick(&mut answer, moved, group.pinned(&named).as_ref(), false);
    assert_eq!(answer.get_all(http::header::SET_COOKIE).iter().count(), 1);
    operate(&upstreams, 1, Change::Drain(false));
    assert_eq!(first(8, &named), Some(1));
    group.fail(1, at(9));
    assert_ne!(first(10, &named), Some(1));
    assert_eq!(first(10_009, &named), Some(1));
    group
        .server(1)
        .active()
        .record(answered(500), &watched(1, 1), 10_010);
    assert_ne!(first(10_010, &named), Some(1));
    group
        .server(1)
        .active()
        .record(answered(200), &watched(1, 1), 10_011);
    assert_eq!(first(10_011, &named), Some(1));
    // A `backup` server that the cookie names is not used while another server can be chosen, and is when none can.
    let backup = cookied(&upstreams, 3);
    assert_ne!(first(10_011, &backup), Some(3));
    for index in 0..3 {
        operate(&upstreams, index, Change::Drain(true));
    }
    assert_eq!(first(10_012, &backup), Some(3));
    // Only the first try follows the cookie: after a failure on server 0 the next one is chosen by weight, which in a
    // group that has not chosen yet is the first of the servers left.
    let upstreams = Upstreams::new(&sticky_forward(servers()), &config(), &Secret::fixed());
    let group = upstreams.group(0);
    let pinned = group.pinned(&cookied(&upstreams, 2));
    assert_eq!(
        group.pick(Tried::default(), at(1), None, pinned.as_ref()),
        Some(2)
    );
    let mut tried = Tried::default();
    tried.add(0);
    assert_eq!(group.pick(tried, at(1), None, pinned.as_ref()), Some(1));
}

#[test]
fn a_cookie_names_the_same_server_when_the_configuration_is_read_again_and_not_after_a_restart_or_a_rename()
 {
    let servers = || vec![server(0, 1, false), server(1, 1, false)];
    let forward = sticky_forward(servers());
    let earlier = Upstreams::new(&forward, &config(), &Secret::fixed());
    let request = cookied(&earlier, 1);
    // The server that the first try of the request goes to, if its cookie fits. A group that has not chosen yet would
    // begin with server 0, so a cookie that names server 1 is told from a request that has no cookie.
    let named = |upstreams: &Upstreams| {
        let group = upstreams.group(0);
        let pinned = group.pinned(&request)?;
        group.pick(Tried::default(), Instant::now(), None, Some(&pinned))
    };
    assert_eq!(named(&earlier), Some(1));
    // The same key: the groups of the new reading take the cookies of the old ones, and so do servers in another order.
    let later = Upstreams::following(&forward, &config(), &Secret::fixed(), &earlier);
    assert_eq!(named(&later), Some(1));
    let mut reordered = sticky_forward(servers());
    reordered.groups[0].servers.reverse();
    assert_eq!(
        named(&Upstreams::following(
            &reordered,
            &config(),
            &Secret::fixed(),
            &earlier
        )),
        Some(0)
    );
    // Another start of the proxy has another key, and another name of the group makes another identity.
    assert_eq!(
        named(&Upstreams::new(&forward, &config(), &Secret::other())),
        None
    );
    let mut renamed = sticky_forward(servers());
    renamed.groups[0].name = "other".to_owned();
    assert_eq!(
        named(&Upstreams::new(&renamed, &config(), &Secret::fixed())),
        None
    );
    // A cookie that is shorter than it was made for a time is set again at once.
    let mut shorter = sticky_forward(servers());
    shorter.groups[0].sticky.as_mut().unwrap().ttl = Duration::from_secs(60);
    let shorter = Upstreams::following(&shorter, &config(), &Secret::fixed(), &earlier);
    let mut answer = HeaderMap::new();
    let pinned = shorter.group(0).pinned(&request);
    shorter
        .group(0)
        .stick(&mut answer, 1, pinned.as_ref(), false);
    assert_eq!(answer.get_all(http::header::SET_COOKIE).iter().count(), 1);
    let mut answer = HeaderMap::new();
    let pinned = later.group(0).pinned(&request);
    later.group(0).stick(&mut answer, 1, pinned.as_ref(), false);
    assert_eq!(answer.get_all(http::header::SET_COOKIE).iter().count(), 0);
}
