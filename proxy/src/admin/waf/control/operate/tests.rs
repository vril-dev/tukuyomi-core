use std::fs;
use std::time::{Duration, Instant};

use super::*;
use crate::admin::file_store::tests::scratch;
use crate::admin::waf::control::tests::{closing, control, serve};

fn target() -> Target {
    Target {
        index: 3,
        address: "[::1]:9001".parse().unwrap(),
        replaced: 5,
    }
}

/// What `control` makes of `reply` as the answer to a drain of the group `main`, and the line that it sent.
fn drained(reply: &str) -> (Ordered, String) {
    let dir = scratch();
    let (path, thread) = serve(dir.path(), Some(reply.to_owned()), Duration::ZERO);
    let ordered = control(&path).drain("main", target(), true);
    (ordered, thread.join().unwrap())
}

#[test]
fn the_three_orders_are_lines_with_all_their_keys_and_the_weight_is_null_when_it_is_taken_away() {
    let dir = scratch();
    let done = "{\"result\":\"done\",\"replaced\":5}\n";
    let lines = [
        (
            "{\"address\":\"[::1]:9001\",\"drain\":true,\"group\":\"main\",\"index\":3,\"op\":\"drain\",\"replaced\":5}\n",
            Box::new(|c: &Control| c.drain("main", target(), true))
                as Box<dyn Fn(&Control) -> Ordered>,
        ),
        (
            "{\"address\":\"[::1]:9001\",\"group\":\"main\",\"index\":3,\"op\":\"weight\",\"replaced\":5,\"weight\":7}\n",
            Box::new(|c: &Control| c.weight("main", target(), Some(7))),
        ),
        (
            "{\"address\":\"[::1]:9001\",\"group\":\"main\",\"index\":3,\"op\":\"weight\",\"replaced\":5,\"weight\":null}\n",
            Box::new(|c: &Control| c.weight("main", target(), None)),
        ),
        (
            "{\"address\":\"[::1]:9001\",\"group\":\"main\",\"index\":3,\"op\":\"clear\",\"replaced\":5}\n",
            Box::new(|c: &Control| c.clear("main", target())),
        ),
    ];
    for (line, order) in lines {
        let (path, thread) = serve(dir.path(), Some(done.to_owned()), Duration::ZERO);
        assert_eq!(order(&control(&path)), Ordered::Done { replaced: 5 });
        assert_eq!(thread.join().unwrap(), line);
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn the_answers_of_the_proxy_are_what_became_of_the_order_and_any_other_line_is_not_known() {
    let refused = |reason: &str| format!("{{\"result\":\"refused\",\"reason\":\"{reason}\"}}\n");
    let error = |reason: &str| format!("{{\"result\":\"error\",\"reason\":\"{reason}\"}}\n");
    let busy = |reason: &str| format!("{{\"result\":\"busy\",\"reason\":\"{reason}\"}}\n");
    for (reply, expected) in [
        (
            refused("configuration changed"),
            Ordered::Refused(Refusal::Configuration),
        ),
        (refused("server changed"), Ordered::Refused(Refusal::Server)),
        (refused("unknown group"), Ordered::Refused(Refusal::Group)),
        // A proxy of an older version does not read the keys of the order and says `malformed request`; one that has
        // read them and does not know the op says `unknown op`.
        (error("malformed request"), Ordered::Older),
        (error("unknown op"), Ordered::Older),
        // The order may have been done just as the proxy gave up waiting: not known. So is the rest.
        (busy("no answer"), Ordered::Unknown),
        (busy("starting"), Ordered::Unknown),
        (refused("no such word"), Ordered::Unknown),
        (error("bad index"), Ordered::Unknown),
        ("{\"result\":\"done\"}\n".to_owned(), Ordered::Unknown),
        (
            "{\"result\":\"done\",\"replaced\":-1}\n".to_owned(),
            Ordered::Unknown,
        ),
        ("not json\n".to_owned(), Ordered::Unknown),
    ] {
        assert_eq!(drained(&reply).0, expected, "{reply}");
    }
    assert_eq!(Refusal::Configuration.words(), "configuration changed");
}

#[test]
fn an_order_that_found_no_place_is_sent_again_once_and_one_that_may_have_been_taken_is_not() {
    let dir = scratch();
    // Closed once, then it answers: the order was not read the first time, so it is sent again after a pause.
    let done = "{\"result\":\"done\",\"replaced\":5}\n";
    let (path, thread) = closing(dir.path(), 1, Some(done.to_owned()));
    let began = Instant::now();
    assert_eq!(
        control(&path).clear("main", target()),
        Ordered::Done { replaced: 5 }
    );
    assert!(began.elapsed() >= ASK_AGAIN);
    thread.join().unwrap();
    fs::remove_file(&path).unwrap();
    // Closed both times: nothing was done.
    let (path, thread) = closing(dir.path(), 2, None);
    assert_eq!(control(&path).clear("main", target()), Ordered::NoPlace);
    thread.join().unwrap();
    fs::remove_file(&path).unwrap();
    // The proxy read the line and said nothing in time: it may have done the order, so the order is not sent again
    // (the socket takes one connection, and a second one would be refused: the thread would not join).
    let (path, thread) = serve(dir.path(), None, Duration::from_millis(300));
    let impatient = Control {
        path: path.clone(),
        ask_wait: Duration::from_millis(100),
        switch_wait: Duration::from_millis(100),
    };
    assert_eq!(impatient.drain("main", target(), false), Ordered::Unknown);
    thread.join().unwrap();
    fs::remove_file(&path).unwrap();
    // No socket is no proxy.
    assert_eq!(
        control(&dir.path().join("none.sock")).drain("main", target(), true),
        Ordered::Unknown
    );
}
