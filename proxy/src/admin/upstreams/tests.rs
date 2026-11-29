use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::thread::{self, JoinHandle};

use super::*;
use crate::admin::file_store::tests::scratch;
use crate::admin::server::tests::request;

/// A socket in `dir` that takes `connections` connections, reads the line of each and answers `reply` if there is one
/// (else closes at once). The thread gives back the lines it read.
fn serve(
    dir: &Path,
    connections: usize,
    reply: Option<String>,
) -> (PathBuf, JoinHandle<Vec<String>>) {
    let path = dir.join("c.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let thread = thread::spawn(move || {
        let mut lines = Vec::new();
        for _ in 0..connections {
            let (mut sock, _) = listener.accept().unwrap();
            let Some(text) = &reply else {
                continue;
            };
            let mut line = String::new();
            BufReader::new(sock.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            lines.push(line);
            sock.write_all(text.as_bytes()).unwrap();
        }
        lines
    });
    (path, thread)
}

fn routes(path: &Path) -> Upstreams {
    Upstreams::new(path, Duration::from_secs(1))
}

/// A request for `path` with the query `query`.
fn get(path: &str, query: &str) -> Req {
    let mut req = request("GET", path, &[], "");
    req.query = query.to_owned();
    req
}

fn mark_fields(page: u32) -> String {
    format!(
        "\"page\":{page},\"config\":\"{}\",\"managed\":null,\"replaced\":5,\"uptime_ms\":1234",
        "ab".repeat(32)
    )
}

/// The answer of a proxy with one group, `main`, at `page`.
fn groups_line(page: u32) -> String {
    format!(
        "{{\"groups\":1,\"pages\":1,{},\"upstreams\":[{{\"name\":\"main\",\"balance\":\"round_robin\",\"servers\":1,\"usable\":1,\"in_progress\":0}}]}}\n",
        mark_fields(page)
    )
}

fn servers_line() -> String {
    format!(
        "{{\"group\":\"main\",\"balance\":\"round_robin\",\"servers\":1,\"pages\":1,{},\"entries\":[{{\"index\":0,\"address\":\"127.0.0.1:9000\",\"weight\":1,\"backup\":false,\"max_fails\":1,\"fail_timeout_ms\":10000,\"usable\":true,\"excluded_ms\":0,\"fails\":0,\"in_progress\":0}}]}}\n",
        mark_fields(0)
    )
}

#[test]
fn the_page_is_a_whole_number_from_0_to_63_alone_in_the_query_and_0_without_one() {
    assert_eq!(page_of("").ok(), Some(0));
    assert_eq!(page_of("page=0").ok(), Some(0));
    assert_eq!(page_of("page=63").ok(), Some(63));
    // One past the greatest page, a value that is no number, and a field that is not `page` next to one that is.
    for query in ["page=64", "page=a", "page=1&x=2"] {
        let Err(answer) = page_of(query) else {
            panic!("{query:?} is taken");
        };
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{query:?}");
        assert_eq!(answer.body["error"], BAD_PAGE);
    }
}

#[test]
fn the_groups_and_the_servers_are_what_the_proxy_says_and_whether_it_could_be_asked_and_knows_the_question()
 {
    let dir = scratch();
    // The proxy is asked once for the page of the query.
    let (path, thread) = serve(dir.path(), 1, Some(groups_line(2)));
    let answer = routes(&path).handle(Op::Groups, &get("/api/upstreams", "page=2"));
    assert_eq!(
        thread.join().unwrap(),
        ["{\"op\":\"upstreams\",\"page\":2}\n"]
    );
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["reachable"], true);
    assert_eq!(answer.body["older"], false);
    assert_eq!(
        answer.body["proxy"],
        serde_json::from_str::<Value>(&groups_line(2)).unwrap()
    );
    fs::remove_file(&path).unwrap();

    let (path, thread) = serve(dir.path(), 1, Some(servers_line()));
    let answer = routes(&path).handle(Op::Group, &get("/api/upstreams/main", ""));
    assert_eq!(
        thread.join().unwrap(),
        ["{\"group\":\"main\",\"op\":\"servers\",\"page\":0}\n"]
    );
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.body["proxy"],
        serde_json::from_str::<Value>(&servers_line()).unwrap()
    );
    fs::remove_file(&path).unwrap();

    // A proxy of an older version: it is reached, and it has nothing to say.
    let older = "{\"result\":\"error\",\"reason\":\"malformed request\"}\n".to_owned();
    let (path, thread) = serve(dir.path(), 1, Some(older));
    let answer = routes(&path).handle(Op::Groups, &get("/api/upstreams", ""));
    thread.join().unwrap();
    assert_eq!(
        answer.body,
        json!({"reachable": true, "older": true, "proxy": null})
    );
    fs::remove_file(&path).unwrap();

    // A proxy with no place for the question, twice: reached, and nothing to say.
    let (path, thread) = serve(dir.path(), 2, None);
    let answer = routes(&path).handle(Op::Group, &get("/api/upstreams/main", ""));
    thread.join().unwrap();
    assert_eq!(
        answer.body,
        json!({"reachable": true, "older": false, "proxy": null})
    );
    fs::remove_file(&path).unwrap();

    // No proxy, or a line that is not the proxy's: not reached.
    let none = routes(&dir.path().join("none.sock"));
    for (op, path) in [
        (Op::Groups, "/api/upstreams"),
        (Op::Group, "/api/upstreams/main"),
    ] {
        let answer = none.handle(op, &get(path, ""));
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(
            answer.body,
            json!({"reachable": false, "older": false, "proxy": null})
        );
    }
    let (path, thread) = serve(dir.path(), 1, Some("not json\n".to_owned()));
    let answer = routes(&path).handle(Op::Groups, &get("/api/upstreams", ""));
    thread.join().unwrap();
    assert_eq!(answer.body["reachable"], false);
    fs::remove_file(&path).unwrap();

    // A group that the proxy has not is 404.
    let unknown = "{\"result\":\"error\",\"reason\":\"unknown group\"}\n".to_owned();
    let (path, thread) = serve(dir.path(), 1, Some(unknown));
    let answer = routes(&path).handle(Op::Group, &get("/api/upstreams/other", ""));
    thread.join().unwrap();
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[test]
fn a_name_that_is_not_the_form_of_a_group_is_404_and_a_page_out_of_range_is_400_and_the_proxy_is_not_asked()
 {
    // No socket is there: a question that was asked would be an answer with `reachable` false.
    let dir = scratch();
    let routes = routes(&dir.path().join("none.sock"));
    for path in [
        "/api/upstreams/",
        "/api/upstreams/a.b",
        "/api/upstreams/a%41",
        "/api/upstreams/a/b",
        "/api/upstreams/admin route",
    ] {
        let answer = routes.handle(Op::Group, &get(path, ""));
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
    }
    let longest = format!("/api/upstreams/{}", "g".repeat(64));
    assert_eq!(
        routes.handle(Op::Group, &get(&longest, "page=64")).status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        routes
            .handle(Op::Group, &get(&format!("{longest}x"), ""))
            .status,
        StatusCode::NOT_FOUND
    );
    for (op, path) in [
        (Op::Groups, "/api/upstreams"),
        (Op::Group, "/api/upstreams/main"),
    ] {
        let answer = routes.handle(op, &get(path, "page=64"));
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{path}");
    }
}
