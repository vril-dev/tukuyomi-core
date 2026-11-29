use std::fs;
use std::time::{Duration, Instant};

use super::*;
use crate::admin::file_store::tests::scratch;
use crate::admin::waf::control::tests::{closing, control, serve};

/// The fields that every answer has, which say which configuration it was read from.
fn mark_fields() -> String {
    format!(
        "\"config\":\"{}\",\"managed\":null,\"replaced\":5,\"uptime_ms\":1234",
        "ab".repeat(32)
    )
}

fn group_row(name: &str, balance: &str, servers: u32, usable: u32) -> String {
    format!(
        "{{\"name\":\"{name}\",\"balance\":\"{balance}\",\"servers\":{servers},\"usable\":{usable},\"in_progress\":2}}"
    )
}

/// A server row of the second server of a group of two, left out for 5 s, drained, with a weight set, and found
/// unhealthy by the checks.
fn server_row() -> String {
    "{\"index\":1,\"address\":\"[::1]:9001\",\"weight\":3,\"weight_override\":5,\"backup\":true,\"max_fails\":2,\"fail_timeout_ms\":10000,\"drain\":true,\"usable\":false,\"excluded_ms\":5000,\"fails\":2,\"in_progress\":0,\"health\":{\"down\":true,\"streak\":0,\"status\":503,\"reason\":\"status\",\"checked_ms\":1250}}".to_owned()
}

fn groups_line() -> String {
    format!(
        "{{\"groups\":2,\"pages\":1,\"page\":0,{},\"upstreams\":[{},{}]}}\n",
        mark_fields(),
        group_row("main", "round_robin", 1, 1),
        group_row("api", "hash", 2, 1)
    )
}

fn servers_line() -> String {
    format!(
        "{{\"group\":\"main\",\"balance\":\"least_conn\",\"servers\":2,\"pages\":1,\"page\":0,{},\"entries\":[{}]}}\n",
        mark_fields(),
        server_row()
    )
}

/// What `control` makes of `reply` as the answer to the groups at page 0.
fn groups_of_reply(reply: String) -> Asked<GroupsPage> {
    let dir = scratch();
    let (path, thread) = serve(dir.path(), Some(reply), Duration::ZERO);
    let asked = control(&path).upstreams(0);
    thread.join().unwrap();
    asked
}

/// The same for the servers of the group `main` at page 0.
fn servers_of_reply(reply: String) -> Asked<ServersPage> {
    let dir = scratch();
    let (path, thread) = serve(dir.path(), Some(reply), Duration::ZERO);
    let asked = control(&path).servers("main", 0);
    thread.join().unwrap();
    asked
}

#[test]
fn the_groups_and_the_servers_are_asked_by_their_lines_and_read_without_the_fields_that_are_not_known()
 {
    let dir = scratch();
    // The question is one line, with the page; an answer for page 0 is not the answer for page 63.
    let (path, thread) = serve(dir.path(), Some(groups_line()), Duration::ZERO);
    assert_eq!(control(&path).upstreams(63), Asked::Unreachable);
    assert_eq!(
        thread.join().unwrap(),
        "{\"op\":\"upstreams\",\"page\":63}\n"
    );
    fs::remove_file(&path).unwrap();

    let Asked::Answer(groups) = groups_of_reply(groups_line()) else {
        panic!("not an answer");
    };
    assert_eq!(groups.groups, 2);
    assert_eq!(
        (
            groups.mark.replaced,
            groups.mark.uptime_ms,
            groups.mark.managed
        ),
        (5, 1234, None)
    );
    assert_eq!(groups.upstreams[1].name, "api");
    assert_eq!(groups.upstreams[1].balance, "hash");
    // The JSON is the answer of the proxy, in the words of the proxy.
    let sent: Value = serde_json::from_str(&groups_line()).unwrap();
    assert_eq!(groups.json(), sent);

    // A field that this process does not know, in the answer and in a row, is left out.
    let richer = groups_line()
        .replace("\"groups\":2,", "\"groups\":2,\"drained\":0,")
        .replace(
            "\"in_progress\":2}",
            "\"in_progress\":2,\"weight_total\":9}",
        );
    assert_ne!(richer, groups_line());
    let Asked::Answer(again) = groups_of_reply(richer) else {
        panic!("a richer answer is not read");
    };
    assert_eq!(again.json(), sent);

    // The servers of a group: the question names the group, and the answer is read in the same way.
    let (path, thread) = serve(dir.path(), Some(servers_line()), Duration::ZERO);
    let Asked::Answer(servers) = control(&path).servers("main", 0) else {
        panic!("not an answer");
    };
    assert_eq!(
        thread.join().unwrap(),
        "{\"group\":\"main\",\"op\":\"servers\",\"page\":0}\n"
    );
    let entry = &servers.entries[0];
    assert_eq!(
        (entry.index, entry.address, entry.weight, entry.backup),
        (1, "[::1]:9001".parse().unwrap(), 3, true)
    );
    assert_eq!(
        (
            entry.usable,
            entry.excluded_ms,
            entry.fails,
            entry.fail_timeout_ms
        ),
        (false, 5000, 2, 10_000)
    );
    assert_eq!((entry.drain, entry.weight_override), (true, Some(5)));
    assert_eq!(
        entry.health,
        Some(HealthLine {
            down: true,
            streak: 0,
            status: Some(503),
            reason: Some("status"),
            checked_ms: Some(1250),
        })
    );
    assert_eq!(
        servers.json(),
        serde_json::from_str::<Value>(&servers_line()).unwrap()
    );
    let richer = servers_line().replace("\"fails\":2,", "\"fails\":2,\"weight_total\":9,");
    assert_ne!(richer, servers_line());
    let Asked::Answer(again) = servers_of_reply(richer) else {
        panic!("a richer answer is not read");
    };
    assert_eq!(again, servers);
}

#[test]
fn a_line_with_a_value_out_of_its_range_or_a_field_missing_is_not_an_answer_and_the_limits_are() {
    // The greatest of every value that the proxy may send (a name of 64 characters among them), and the least.
    let rows: Vec<String> = (0..16)
        .map(|n| {
            let name = if n == 0 {
                "g".repeat(64)
            } else {
                format!("g{n}")
            };
            group_row(&name, "round_robin", 64, 64)
        })
        .collect();
    let greatest = format!(
        "{{\"groups\":64,\"pages\":64,\"page\":0,{},\"upstreams\":[{}]}}\n",
        mark_fields(),
        rows.join(",")
    );
    assert!(matches!(
        groups_of_reply(greatest.clone()),
        Asked::Answer(_)
    ));
    let fewest = groups_line()
        .replace("\"groups\":2", "\"groups\":1")
        .replace(&format!(",{}", group_row("api", "hash", 2, 1)), "");
    assert!(matches!(groups_of_reply(fewest), Asked::Answer(_)));
    let seventeen = greatest.replace("]}\n", &format!(",{}]}}\n", group_row("g16", "hash", 1, 1)));
    // Each of these is one step past a limit, or leaves a field out, or makes it of another kind.
    let bad_groups = [
        seventeen,
        greatest.replace("\"groups\":64", "\"groups\":65"),
        groups_line().replace("\"groups\":2", "\"groups\":0"),
        groups_line().replace("\"pages\":1", "\"pages\":65"),
        groups_line().replace("\"page\":0", "\"page\":1"),
        groups_line().replace("\"servers\":2", "\"servers\":65"),
        groups_line().replace(
            "\"usable\":1,\"in_progress\":2}]",
            "\"usable\":3,\"in_progress\":2}]",
        ),
        groups_line().replace("\"main\"", &format!("\"{}\"", "m".repeat(65))),
        groups_line().replace("\"main\"", "\"a b\""),
        groups_line().replace("\"hash\"", "\"loud\""),
        groups_line().replace(&"ab".repeat(32), &format!("{}a", "ab".repeat(32))),
        groups_line().replace("\"managed\":null,", ""),
        groups_line().replace("\"replaced\":5", "\"replaced\":-1"),
    ];
    for line in bad_groups {
        assert_eq!(groups_of_reply(line.clone()), Asked::Unreachable, "{line}");
    }

    // The servers: the greatest of each value is read, and so is the least.
    let entry = |index: u32, weight: u32, max_fails: u32, fail_ms: u64, excluded: u64| {
        format!(
            "{{\"index\":{index},\"address\":\"127.0.0.1:1\",\"weight\":{weight},\"weight_override\":null,\"backup\":false,\"max_fails\":{max_fails},\"fail_timeout_ms\":{fail_ms},\"drain\":false,\"usable\":true,\"excluded_ms\":{excluded},\"fails\":0,\"in_progress\":0,\"health\":null}}"
        )
    };
    let page = |servers: u32, entries: Vec<String>| {
        format!(
            "{{\"group\":\"main\",\"balance\":\"hash\",\"servers\":{servers},\"pages\":8,\"page\":0,{},\"entries\":[{}]}}\n",
            mark_fields(),
            entries.join(",")
        )
    };
    let top: Vec<String> = (0..7)
        .map(|n| entry(57 + n, 100, 100, 3_600_000, 3_600_000))
        .collect();
    assert!(matches!(
        servers_of_reply(page(64, top.clone())),
        Asked::Answer(_)
    ));
    let bottom = vec![entry(0, 1, 0, 1, 0)];
    assert!(matches!(
        servers_of_reply(page(1, bottom)),
        Asked::Answer(_)
    ));
    // A weight that was set is 1 to 100.
    for set in ["1", "100"] {
        let line = page(1, vec![entry(0, 1, 1, 1, 0)]).replace(
            "\"weight_override\":null",
            &format!("\"weight_override\":{set}"),
        );
        assert!(matches!(servers_of_reply(line), Asked::Answer(_)), "{set}");
    }
    let eight: Vec<String> = (0..8).map(|n| entry(n, 1, 1, 1, 0)).collect();
    let one = page(1, vec![entry(0, 1, 1, 1, 0)]);
    let bad_servers = [
        page(64, eight),
        page(65, top.clone()),
        page(64, vec![entry(64, 1, 1, 1, 0)]),
        page(2, vec![entry(0, 101, 1, 1, 0)]),
        page(2, vec![entry(0, 1, 101, 1, 0)]),
        page(2, vec![entry(0, 1, 1, 3_600_001, 0)]),
        page(2, vec![entry(0, 1, 1, 1, 3_600_001)]),
        one.replace("\"pages\":8", "\"pages\":65"),
        one.replace("\"page\":0", "\"page\":1"),
        one.replace("\"group\":\"main\"", "\"group\":\"other\""),
        one.replace("\"hash\"", "\"loud\""),
        one.replace("127.0.0.1:1", "localhost:1"),
        one.replace("\"fails\":0", "\"fails\":-1"),
        one.replace("\"weight_override\":null", "\"weight_override\":0"),
        one.replace("\"weight_override\":null", "\"weight_override\":101"),
        // `weight_override`, `drain` and `health` are in every server.
        one.replace("\"weight_override\":null,", ""),
        one.replace("\"drain\":false,", ""),
        one.replace("\"drain\":false", "\"drain\":null"),
        one.replace(",\"health\":null", ""),
    ];
    for line in bad_servers {
        assert_eq!(servers_of_reply(line.clone()), Asked::Unreachable, "{line}");
    }
    // The `health` of a server: five keys, and the least and the greatest of their values are read.
    let health = |text: &str| one.replace("\"health\":null", &format!("\"health\":{text}"));
    for text in [
        r#"{"down":false,"streak":100,"status":null,"reason":null,"checked_ms":null}"#,
        r#"{"down":true,"streak":0,"status":599,"reason":"ok","checked_ms":18446744073709551615}"#,
        r#"{"down":true,"streak":0,"status":100,"reason":"timeout","checked_ms":0}"#,
    ] {
        let reply = health(text);
        assert!(
            matches!(servers_of_reply(reply), Asked::Answer(_)),
            "{text}"
        );
    }
    for text in [
        r#"{"down":false,"streak":101,"status":null,"reason":null,"checked_ms":null}"#,
        r#"{"down":false,"streak":0,"status":99,"reason":"ok","checked_ms":0}"#,
        r#"{"down":false,"streak":0,"status":600,"reason":"ok","checked_ms":0}"#,
        r#"{"down":false,"streak":0,"status":null,"reason":"loud","checked_ms":0}"#,
        // A server that was checked has both a reason and a time, and one that was not has neither.
        r#"{"down":false,"streak":0,"status":null,"reason":"ok","checked_ms":null}"#,
        r#"{"down":false,"streak":0,"status":null,"reason":null,"checked_ms":0}"#,
        // Every key is there.
        r#"{"down":false,"streak":0,"reason":null,"checked_ms":null}"#,
        r#"{"down":null,"streak":0,"status":null,"reason":null,"checked_ms":null}"#,
        r#"{}"#,
    ] {
        let reply = health(text);
        assert_eq!(servers_of_reply(reply), Asked::Unreachable, "{text}");
    }
}

#[test]
fn a_proxy_that_does_not_know_the_question_is_older_and_one_that_has_no_such_group_says_so() {
    let error = |reason: &str| format!("{{\"result\":\"error\",\"reason\":\"{reason}\"}}\n");
    // A proxy of an older version reads four keys only, and says `malformed request` to the line of a question that
    // has `page` or `group`; a proxy that has read the keys and does not know the op says `unknown op`.
    for reason in ["malformed request", "unknown op"] {
        assert_eq!(groups_of_reply(error(reason)), Asked::Older, "{reason}");
        assert_eq!(servers_of_reply(error(reason)), Asked::Older, "{reason}");
    }
    // `unknown group` is the answer to a question that names a group, and to that alone.
    assert_eq!(servers_of_reply(error("unknown group")), Asked::Unknown);
    assert_eq!(groups_of_reply(error("unknown group")), Asked::Unreachable);
    // Any other word, another result and a line that is no JSON are not the proxy's.
    for line in [
        error("no answer"),
        error("bad page"),
        error("bad group"),
        "{\"result\":\"busy\",\"reason\":\"malformed request\"}\n".to_owned(),
        "{\"result\":\"error\"}\n".to_owned(),
        "not json\n".to_owned(),
        status_line_of_the_proxy(),
    ] {
        assert_eq!(groups_of_reply(line.clone()), Asked::Unreachable, "{line}");
        assert_eq!(servers_of_reply(line.clone()), Asked::Unreachable, "{line}");
    }
    // No socket is no proxy.
    let dir = scratch();
    assert_eq!(
        control(&dir.path().join("none.sock")).upstreams(0),
        Asked::Unreachable
    );
}

/// The answer to a status question: a line that is the proxy's, and no answer to these.
fn status_line_of_the_proxy() -> String {
    format!(
        "{{\"generation\":\"{}\",\"mode\":\"block\",\"engine\":\"coraza\",\"phase\":\"ready\",\"switching\":false,\"ready\":true}}\n",
        "a".repeat(64)
    )
}

#[test]
fn a_proxy_with_no_place_for_the_question_is_asked_again_once_and_is_then_busy() {
    let dir = scratch();
    // Closed once, then it answers: the question is asked again after a pause.
    let (path, thread) = closing(dir.path(), 1, Some(groups_line()));
    let began = Instant::now();
    assert!(matches!(control(&path).upstreams(0), Asked::Answer(_)));
    assert!(began.elapsed() >= ASK_AGAIN);
    thread.join().unwrap();
    fs::remove_file(&path).unwrap();
    // Closed both times: busy, which is a proxy that takes connections.
    let (path, thread) = closing(dir.path(), 2, None);
    assert_eq!(control(&path).servers("main", 0), Asked::Busy);
    thread.join().unwrap();
}
