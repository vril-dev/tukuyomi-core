use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixListener;
use std::thread::{self, JoinHandle};

use super::*;
use crate::admin::file_store::tests::scratch;

fn fp(n: u8) -> Fingerprint {
    Fingerprint::of(&[n])
}

/// A socket in `dir` that takes one connection, reads its line and, if `reply` is there, answers with it and closes.
/// Without a reply it keeps the connection open for `hold`. The thread gives back the line it read.
pub(super) fn serve(
    dir: &Path,
    reply: Option<String>,
    hold: Duration,
) -> (PathBuf, JoinHandle<String>) {
    let path = dir.join("c.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let thread = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(sock.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        match reply {
            Some(text) => sock.write_all(text.as_bytes()).unwrap(),
            None => thread::sleep(hold),
        }
        line
    });
    (path, thread)
}

fn status_line(mode: &str) -> String {
    format!(
        "{{\"generation\":\"{}\",\"mode\":\"{mode}\",\"engine\":\"coraza\",\"phase\":\"ready\",\"switching\":false,\"ready\":true}}\n",
        fp(1).hex()
    )
}

/// The line of a proxy that sends the figures as well.
fn figures_line() -> String {
    status_line("block").replace(
        "\"ready\":true",
        &format!(
            "\"ready\":true,\"reloading\":true,\"uptime_ms\":1234,\"requests\":50,\"blocked\":3,\"policy_refused\":2,\"upstream_failures\":4,\"config\":\"{}\",\"managed\":\"{}\",\"resolve_timeout_ms\":30000,\"config_reloads\":{{\"replaced\":5,\"refused\":1}}",
            fp(3).hex(),
            fp(4).hex()
        ),
    )
}

pub(super) fn control(path: &Path) -> Control {
    Control::new(path, Duration::from_secs(1))
}

#[test]
fn a_status_and_the_answers_to_a_switch_are_read_from_the_lines_of_the_proxy() {
    let dir = scratch();
    let (path, thread) = serve(dir.path(), Some(status_line("detect")), Duration::ZERO);
    let status = control(&path).status().state().unwrap();
    assert_eq!(thread.join().unwrap(), "{\"op\":\"status\"}\n");
    assert_eq!(
        status,
        Status {
            generation: fp(1),
            mode: "detect",
            engine: "coraza",
            phase: "ready",
            switching: false,
            ready: true,
            // A proxy that does not send the figures, nor its engines.
            engines: None,
            reloading: None,
            uptime_ms: None,
            requests: None,
            blocked: None,
            policy_refused: None,
            upstream_failures: None,
            config: None,
            managed: None,
            resolve_timeout_ms: None,
            config_reloads: None,
            reputation: None,
        }
    );
    for key in [
        "engines",
        "config",
        "reloading",
        "resolve_timeout_ms",
        "config_reloads",
    ] {
        assert_eq!(status.json()[key], Value::Null, "{key}");
    }
    fs::remove_file(&path).unwrap();
    // A proxy that sends them: they are read, and shown as they are.
    let (path, thread) = serve(dir.path(), Some(figures_line()), Duration::ZERO);
    let status = control(&path).status().state().unwrap();
    thread.join().unwrap();
    assert_eq!(
        status.json(),
        json!({
            "generation": fp(1).hex(),
            "mode": "block",
            "engine": "coraza",
            "phase": "ready",
            "switching": false,
            "reloading": true,
            "ready": true,
            "engines": null,
            "uptime_ms": 1234,
            "requests": 50,
            "blocked": 3,
            "policy_refused": 2,
            "upstream_failures": 4,
            "config": fp(3).hex(),
            "managed": fp(4).hex(),
            "resolve_timeout_ms": 30000,
            "config_reloads": {"replaced": 5, "refused": 1},
        })
    );
    fs::remove_file(&path).unwrap();
    for (word, reply) in [
        ("switched", Reply::Switched),
        ("unchanged", Reply::Unchanged),
        ("refused", Reply::Refused),
        ("failed", Reply::Failed),
        ("busy", Reply::Busy),
    ] {
        let line = format!(
            "{{\"result\":\"{word}\",\"reason\":\"x\",\"generation\":\"{}\"}}\n",
            fp(2).hex()
        );
        let (path, thread) = serve(dir.path(), Some(line), Duration::ZERO);
        assert_eq!(
            control(&path).switch(Engine::ModSecurity, fp(2)),
            Some(reply),
            "{word}"
        );
        assert_eq!(
            thread.join().unwrap(),
            format!(
                "{{\"op\":\"switch\",\"engine\":\"modsecurity\",\"expect\":\"{}\"}}\n",
                fp(2).hex()
            )
        );
        fs::remove_file(&path).unwrap();
    }
}

/// The line of a proxy that sends its engines as well: Coraza serves the generation 1 and ModSecurity serves the
/// generation 6, in detect mode, still starting.
fn engines_line() -> String {
    status_line("block").replace(
        "\"ready\":true",
        &format!(
            "\"ready\":true,\"engines\":[{{\"engine\":\"coraza\",\"generation\":\"{}\",\"mode\":\"block\",\"phase\":\"ready\"}},{{\"engine\":\"modsecurity\",\"generation\":\"{}\",\"mode\":\"detect\",\"phase\":\"starting\"}}]",
            fp(1).hex(),
            fp(6).hex()
        ),
    )
}

#[test]
fn the_engines_of_a_status_are_read_by_engine_and_a_line_with_a_wrong_entry_is_not_the_proxys() {
    let dir = scratch();
    let (path, thread) = serve(dir.path(), Some(engines_line()), Duration::ZERO);
    let status = control(&path).status().state().unwrap();
    thread.join().unwrap();
    fs::remove_file(&path).unwrap();
    let engines = status.engines.expect("the proxy sends its engines");
    assert_eq!(
        engines.of(Engine::Coraza),
        Some(&EngineStatus {
            generation: fp(1),
            mode: "block",
            phase: "ready"
        })
    );
    assert_eq!(
        engines.of(Engine::ModSecurity),
        Some(&EngineStatus {
            generation: fp(6),
            mode: "detect",
            phase: "starting"
        })
    );
    assert_eq!(
        status.json()["engines"],
        json!([
            {"engine": "coraza", "generation": fp(1).hex(), "mode": "block", "phase": "ready"},
            {"engine": "modsecurity", "generation": fp(6).hex(), "mode": "detect", "phase": "starting"},
        ])
    );
    // An engine that the proxy does not run is not there; an empty list is a proxy that runs none, which is not
    // the same as one that does not say.
    let one = engines_line().replace(
        &format!(",{{\"engine\":\"modsecurity\",\"generation\":\"{}\",\"mode\":\"detect\",\"phase\":\"starting\"}}", fp(6).hex()),
        "",
    );
    let (path, thread) = serve(dir.path(), Some(one), Duration::ZERO);
    let status = control(&path).status().state().unwrap();
    thread.join().unwrap();
    fs::remove_file(&path).unwrap();
    assert!(status.engines.unwrap().of(Engine::ModSecurity).is_none());
    // A name that is not an engine, an engine twice, a short generation and an unknown word are not the proxy's.
    for bad in [
        engines_line().replace("\"modsecurity\"", "\"Coraza\""),
        engines_line().replace("\"modsecurity\"", "\"coraza\""),
        engines_line().replace(&fp(6).hex(), "abc"),
        engines_line().replace("\"starting\"", "\"loud\""),
        engines_line().replace("\"detect\"", "\"loud\""),
        engines_line().replace("\"phase\":\"starting\"", "\"phase\":\"starting\",\"x\":1"),
    ] {
        let (path, thread) = serve(dir.path(), Some(bad.clone()), Duration::ZERO);
        assert_eq!(control(&path).status(), Seen::Unreachable, "{bad:?}");
        thread.join().unwrap();
        fs::remove_file(&path).unwrap();
    }
}

/// The line of a proxy that sends the list of its reputation store, `reputation`, as well.
fn reputation_line(reputation: &str) -> String {
    status_line("block").replace(
        "\"ready\":true",
        &format!("\"ready\":true,\"reputation\":{reputation}"),
    )
}

#[test]
fn the_list_of_the_reputation_store_is_read_whole_and_a_line_with_a_wrong_one_is_not_the_proxys() {
    let digits = fp(7).hex();
    let read = |reputation: &str| status_of(reputation_line(reputation).as_bytes());
    let told = |reputation: &str| read(reputation).unwrap().reputation;
    // A proxy of an older version and one with no reputation store leave the key out.
    assert_eq!(
        status_of(status_line("block").as_bytes())
            .unwrap()
            .reputation,
        None
    );
    // A list in use whose age is known, and whether it is old: one that is not, and the greatest age that is.
    assert_eq!(
        told(&format!(
            "{{\"enabled\":true,\"applied\":\"{digits}\",\"age_ms\":59999,\"stale\":false}}"
        )),
        Some(ReputationStatus {
            enabled: true,
            applied: Some(fp(7).bytes()),
            age_ms: Some(59_999),
            stale: Some(false),
        })
    );
    assert_eq!(
        told(&format!(
            "{{\"enabled\":false,\"applied\":\"{digits}\",\"age_ms\":18446744073709551615,\"stale\":true}}"
        ))
        .map(|status| (status.enabled, status.age_ms, status.stale)),
        Some((false, Some(u64::MAX), Some(true)))
    );
    // No list in use; and a list in use whose age is not known, for the clock is before the time of its record.
    assert_eq!(
        told("{\"enabled\":true,\"applied\":null,\"age_ms\":null,\"stale\":null}"),
        Some(ReputationStatus {
            enabled: true,
            applied: None,
            age_ms: None,
            stale: None,
        })
    );
    assert_eq!(
        told(&format!(
            "{{\"enabled\":true,\"applied\":\"{digits}\",\"age_ms\":null,\"stale\":null}}"
        ))
        .map(|status| (status.applied, status.age_ms, status.stale)),
        Some((Some(fp(7).bytes()), None, None))
    );
    // It is not part of `GET /api/status`.
    let status = read(&format!(
        "{{\"enabled\":true,\"applied\":\"{digits}\",\"age_ms\":1,\"stale\":false}}"
    ))
    .unwrap();
    assert!(status.json().get("reputation").is_none());

    let ok = |applied: &str, age: &str, stale: &str| {
        format!("{{\"enabled\":true,\"applied\":{applied},\"age_ms\":{age},\"stale\":{stale}}}")
    };
    let applied = format!("\"{digits}\"");
    for bad in [
        // The digest: short, and upper case.
        ok("\"abc\"", "1", "false"),
        ok(&format!("\"{}\"", digits.to_uppercase()), "1", "false"),
        // A key that is left out is not the same as `null`.
        "{\"enabled\":true,\"age_ms\":1,\"stale\":false}".to_owned(),
        format!("{{\"enabled\":true,\"applied\":{applied},\"age_ms\":1}}"),
        // A key that is not what it should be.
        ok(&applied, "-1", "false"),
        ok(&applied, "\"1\"", "false"),
        ok(&applied, "1", "1"),
        format!("{{\"enabled\":\"true\",\"applied\":{applied},\"age_ms\":1,\"stale\":false}}"),
        // The age and the oldness are both there or both `null`, and there only for a list in use.
        ok(&applied, "1", "null"),
        ok(&applied, "null", "false"),
        ok("null", "1", "false"),
        // A key that the proxy does not send, and a list that is not an object.
        format!("{{\"enabled\":true,\"applied\":{applied},\"age_ms\":1,\"stale\":false,\"x\":1}}"),
        "1".to_owned(),
        // An explicit `null`, and an array of the values in the order of the keys, are no object.
        "null".to_owned(),
        format!("[true,\"{digits}\",1000,false]"),
    ] {
        assert_eq!(read(&bad), None, "{bad}");
    }
}

#[test]
fn a_status_line_of_4096_bytes_with_its_line_feed_is_read_and_one_byte_more_is_not_the_proxys() {
    let dir = scratch();
    let line = reputation_line(&format!(
        "{{\"enabled\":true,\"applied\":\"{}\",\"age_ms\":1,\"stale\":false}}",
        fp(7).hex()
    ));
    // The spaces before the line feed are the padding.
    let padded = |bytes: usize| {
        let line = line.trim_end();
        format!("{line}{}\n", " ".repeat(bytes - line.len() - 1))
    };
    for (bytes, read) in [(LINE_MAX, true), (LINE_MAX + 1, false)] {
        let (path, thread) = serve(dir.path(), Some(padded(bytes)), Duration::ZERO);
        let seen = control(&path).status();
        thread.join().unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(matches!(seen, Seen::State(_)), read, "{bytes} bytes");
        assert_eq!(seen == Seen::Unreachable, !read, "{bytes} bytes");
    }
}

#[test]
fn the_answer_to_a_switch_has_a_generation_or_null_for_an_engine_that_does_not_run() {
    let dir = scratch();
    for (generation, taken) in [
        (format!(",\"generation\":\"{}\"", fp(2).hex()), true),
        (",\"generation\":null".to_owned(), true),
        (",\"generation\":\"abc\"".to_owned(), false),
        (",\"generation\":5".to_owned(), false),
        // The key is there in every answer, `null` for an engine that does not run.
        (String::new(), false),
    ] {
        let line = format!("{{\"result\":\"refused\"{generation}}}\n");
        let (path, thread) = serve(dir.path(), Some(line), Duration::ZERO);
        let reply = control(&path).switch(Engine::ModSecurity, fp(2));
        thread.join().unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(reply, taken.then_some(Reply::Refused), "{generation}");
    }
}

#[test]
fn no_socket_no_answer_and_an_answer_that_is_not_the_proxys_are_all_unreachable() {
    let dir = scratch();
    assert_eq!(
        control(&dir.path().join("none.sock")).status(),
        Seen::Unreachable
    );
    let good = format!(
        "{{\"result\":\"switched\",\"generation\":\"{}\"}}\n",
        fp(1).hex()
    );
    let cases = [
        // Not JSON, two lines, no line feed, an unknown word, a short generation, and an error answer.
        "not json\n".to_owned(),
        format!("{}{}", status_line("block"), status_line("block")),
        status_line("block").trim_end().to_owned(),
        status_line("loud"),
        status_line("block").replace(&fp(1).hex(), "abc"),
        "{\"result\":\"error\",\"reason\":\"no answer\"}\n".to_owned(),
        // A figure that is there and is not what it should be: a negative count, a short or an upper case digest, and
        // a reading count that is not a number.
        figures_line().replace("\"requests\":50", "\"requests\":-1"),
        figures_line().replace(&fp(3).hex(), "abc"),
        figures_line().replace(&fp(3).hex(), &fp(3).hex().to_uppercase()),
        figures_line().replace("\"replaced\":5", "\"replaced\":\"5\""),
        figures_line().replace("\"reloading\":true", "\"reloading\":1"),
        figures_line().replace("\"resolve_timeout_ms\":30000", "\"resolve_timeout_ms\":-1"),
        // A time of the lookup outside the range of the configuration: none, and one more than 3600 s.
        figures_line().replace("\"resolve_timeout_ms\":30000", "\"resolve_timeout_ms\":0"),
        figures_line().replace(
            "\"resolve_timeout_ms\":30000",
            "\"resolve_timeout_ms\":3600001",
        ),
    ];
    for reply in cases {
        let (path, thread) = serve(dir.path(), Some(reply.clone()), Duration::ZERO);
        assert_eq!(control(&path).status(), Seen::Unreachable, "{reply:?}");
        thread.join().unwrap();
        fs::remove_file(&path).unwrap();
    }
    // 3600 s, the longest, is taken.
    let longest = figures_line().replace(
        "\"resolve_timeout_ms\":30000",
        "\"resolve_timeout_ms\":3600000",
    );
    let (path, thread) = serve(dir.path(), Some(longest), Duration::ZERO);
    let status = control(&path)
        .status()
        .state()
        .map(|status| status.resolve_timeout_ms);
    assert_eq!(status, Some(Some(3_600_000)));
    thread.join().unwrap();
    fs::remove_file(&path).unwrap();
    let (path, thread) = serve(
        dir.path(),
        Some(good.replace("switched", "done")),
        Duration::ZERO,
    );
    assert_eq!(control(&path).switch(Engine::Coraza, fp(1)), None);
    thread.join().unwrap();
    fs::remove_file(&path).unwrap();
    // A proxy that takes the question and says nothing is given up after the time of the question.
    let (path, thread) = serve(dir.path(), None, Duration::from_millis(600));
    let impatient = Control {
        path: path.clone(),
        ask_wait: Duration::from_millis(100),
        switch_wait: Duration::from_millis(100),
    };
    let began = Instant::now();
    assert_eq!(impatient.status(), Seen::Unreachable);
    assert!(began.elapsed() < Duration::from_millis(500));
    thread.join().unwrap();
}

/// A socket in `dir` that takes `closed` connections and closes each at once, and then, if `then` is there, serves one
/// connection with that line.
pub(super) fn closing(
    dir: &Path,
    closed: usize,
    then: Option<String>,
) -> (PathBuf, JoinHandle<()>) {
    let path = dir.join("c.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let thread = thread::spawn(move || {
        for _ in 0..closed {
            drop(listener.accept().unwrap());
        }
        if let Some(text) = then {
            let (mut sock, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(sock.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            sock.write_all(text.as_bytes()).unwrap();
        }
    });
    (path, thread)
}

#[test]
fn a_proxy_that_takes_the_connection_and_closes_it_has_no_place_and_is_not_unreachable() {
    let dir = scratch();
    // Closed once, then it answers: the question is asked again after a pause, and the state is read.
    let (path, thread) = closing(dir.path(), 1, Some(status_line("block")));
    let began = Instant::now();
    assert!(matches!(control(&path).status(), Seen::State(_)));
    assert!(began.elapsed() >= ASK_AGAIN);
    thread.join().unwrap();
    fs::remove_file(&path).unwrap();
    // Closed both times: busy, which is reachable and has no state.
    let (path, thread) = closing(dir.path(), 2, None);
    let seen = control(&path).status();
    assert_eq!(
        (seen.clone(), seen.reachable(), seen.state()),
        (Seen::Busy, true, None)
    );
    thread.join().unwrap();
    fs::remove_file(&path).unwrap();
    // An order that is closed on was not taken, which is what the proxy says of an order it cannot take now.
    let (path, thread) = closing(dir.path(), 1, None);
    assert_eq!(
        control(&path).switch(Engine::Coraza, fp(2)),
        Some(Reply::Busy)
    );
    thread.join().unwrap();
}

#[test]
fn a_socket_whose_queue_is_full_is_given_up_within_the_time_of_a_question() {
    let dir = scratch();
    let path = dir.path().join("c.sock");
    // A listener that never accepts, and connections waiting at it until its queue is full. A connection that is
    // dropped at once still waits in the queue, so no descriptors are held.
    let _listener = UnixListener::bind(&path).unwrap();
    let runtime = Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    let full = runtime.block_on(async {
        for waiting in 0..10_000 {
            match timeout(ASK_WAIT, tokio::net::UnixStream::connect(&path)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Some((waiting, e.kind())),
                Err(_) => return None,
            }
        }
        None
    });
    assert!(
        matches!(full, Some((waiting, io::ErrorKind::WouldBlock)) if waiting > 0),
        "{full:?}"
    );
    let began = Instant::now();
    assert_eq!(control(&path).status(), Seen::Unreachable);
    assert_eq!(control(&path).switch(Engine::Coraza, fp(1)), None);
    assert!(began.elapsed() < 2 * ASK_WAIT);
}

/// The answer of a proxy to a reload order, as `serve` sends it: one line.
fn reload_answer(dir: &Path, line: &str) -> Option<Reloaded> {
    let (path, thread) = serve(dir, Some(line.to_owned()), Duration::ZERO);
    let answered = control(&path).reload(fp(5).bytes(), Duration::from_secs(1));
    assert_eq!(
        thread.join().unwrap(),
        format!("{{\"op\":\"reload\",\"managed\":\"{}\"}}\n", fp(5).hex())
    );
    fs::remove_file(&path).unwrap();
    answered
}

#[test]
fn an_answer_to_a_reload_is_taken_only_with_the_words_and_the_fields_of_its_result() {
    let dir = scratch();
    let (config, managed) = (fp(3).hex(), fp(4).hex());
    let detail = |text: &str| {
        format!(
            "{{\"result\":\"refused\",\"reason\":\"tls\",\"detail\":\"{text}\",\"managed\":\"{managed}\"}}\n"
        )
    };
    let taken = [
        (
            format!("{{\"result\":\"replaced\",\"config\":\"{config}\",\"managed\":\"{managed}\"}}\n"),
            Reloaded::Replaced {
                config: fp(3).bytes(),
                managed: Some(fp(4).bytes()),
            },
        ),
        (
            detail("a certificate and a private key are not a pair (site a)"),
            Reloaded::Refused {
                reason: "tls",
                detail: "a certificate and a private key are not a pair (site a)".to_owned(),
                managed: Some(fp(4).bytes()),
            },
        ),
        // A sentence of 512 bytes is the longest.
        (
            detail(&"x".repeat(DETAIL_MAX)),
            Reloaded::Refused {
                reason: "tls",
                detail: "x".repeat(DETAIL_MAX),
                managed: Some(fp(4).bytes()),
            },
        ),
        (
            "{\"result\":\"refused\",\"reason\":\"unmanaged\",\"detail\":\"the configuration in force has no managed object\",\"managed\":null}\n".to_owned(),
            Reloaded::Refused {
                reason: "unmanaged",
                detail: "the configuration in force has no managed object".to_owned(),
                managed: None,
            },
        ),
        (
            format!("{{\"result\":\"busy\",\"reason\":\"reload under way\",\"managed\":\"{managed}\"}}\n"),
            Reloaded::Busy {
                reason: "reload under way",
                managed: Some(fp(4).bytes()),
            },
        ),
        // A proxy that does not know the order.
        (
            "{\"result\":\"error\",\"reason\":\"unknown op\"}\n".to_owned(),
            Reloaded::Error("unknown op"),
        ),
    ];
    for (line, reloaded) in taken {
        assert_eq!(reload_answer(dir.path(), &line), Some(reloaded), "{line:?}");
    }
    let refused = [
        // An unknown result, and a reason of another result or of none.
        format!("{{\"result\":\"done\",\"managed\":\"{managed}\"}}\n"),
        format!("{{\"result\":\"busy\",\"reason\":\"tls\",\"managed\":\"{managed}\"}}\n"),
        format!(
            "{{\"result\":\"replaced\",\"reason\":\"tls\",\"config\":\"{config}\",\"managed\":\"{managed}\"}}\n"
        ),
        "{\"result\":\"error\",\"reason\":\"no such thing\"}\n".to_owned(),
        // Digits that are short or upper case, a `replaced` without `config`, `config` beside another result.
        format!("{{\"result\":\"replaced\",\"config\":\"abc\",\"managed\":\"{managed}\"}}\n"),
        format!(
            "{{\"result\":\"replaced\",\"config\":\"{config}\",\"managed\":\"{}\"}}\n",
            managed.to_uppercase()
        ),
        format!("{{\"result\":\"replaced\",\"managed\":\"{managed}\"}}\n"),
        format!(
            "{{\"result\":\"busy\",\"reason\":\"starting\",\"config\":\"{config}\",\"managed\":\"{managed}\"}}\n"
        ),
        // A sentence that is missing, empty, one byte too long, or has a byte outside 0x20 to 0x7e.
        format!("{{\"result\":\"refused\",\"reason\":\"tls\",\"managed\":\"{managed}\"}}\n"),
        detail(""),
        detail(&"x".repeat(DETAIL_MAX + 1)),
        detail("a\\u001fb"),
        detail("caf\u{e9}"),
        // A sentence beside another result, and a version beside an error.
        format!(
            "{{\"result\":\"busy\",\"reason\":\"starting\",\"detail\":\"x\",\"managed\":\"{managed}\"}}\n"
        ),
        format!("{{\"result\":\"error\",\"reason\":\"unknown op\",\"managed\":\"{managed}\"}}\n"),
    ];
    for line in refused {
        assert_eq!(reload_answer(dir.path(), &line), None, "{line:?}");
    }
    // A proxy that closes the connection without a line gives no answer either.
    let (path, thread) = closing(dir.path(), 1, None);
    assert_eq!(
        control(&path).reload(fp(5).bytes(), Duration::from_secs(1)),
        None
    );
    thread.join().unwrap();
}
