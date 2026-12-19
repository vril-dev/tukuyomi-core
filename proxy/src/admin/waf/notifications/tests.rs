use super::*;

const T: u64 = 1_800_000_000_000;

fn stored(phase: Phase) -> Stored {
    Stored {
        updated_at_ms: T,
        phase,
        status: Some("normal"),
        inspector: Some("up"),
        refusals: Some("active"),
        last: Some((T - 5_000, "success")),
        waiting: 2,
        failed: 3,
        dropped: 4,
    }
}

#[test]
fn a_fresh_state_is_shown_with_the_words_and_the_numbers_that_it_has() {
    let body = shown(&stored(Phase::Running), Some(T + 29_999));
    assert_eq!(
        body,
        json!({
            "configured": true, "phase": "running", "updated_at_ms": T, "status": "normal", "inspector": "up",
            "refusals": "active", "last_at_ms": T - 5_000, "last_result": "success", "waiting": 2, "failed": 3,
            "dropped": 4,
        })
    );
    // What is not known is left out, and a state that says `stopping` is shown as it is while it is fresh.
    let least = Stored {
        status: None,
        inspector: None,
        refusals: None,
        last: None,
        ..stored(Phase::Stopping)
    };
    assert_eq!(
        shown(&least, Some(T)),
        json!({"configured": true, "phase": "stopping", "updated_at_ms": T, "waiting": 2, "failed": 3, "dropped": 4})
    );
}

#[test]
fn a_state_that_has_not_been_written_for_30_seconds_is_stale_and_shows_no_state_of_the_things_it_watched()
 {
    for phase in [Phase::Running, Phase::Stopping] {
        assert_eq!(
            shown(&stored(phase), Some(T + 29_999))["phase"],
            phase.word()
        );
        assert_eq!(
            shown(&stored(phase), Some(T + 30_000)),
            json!({"configured": true, "phase": "stale", "updated_at_ms": T})
        );
        assert_eq!(
            shown(&stored(phase), Some(T + 86_400_000))["phase"],
            "stale"
        );
    }
    // A process that has stopped says so for as long as it is read.
    let stopped = shown(&stored(Phase::Stopped), Some(T + 86_400_000));
    assert_eq!(stopped["phase"], "stopped");
    assert_eq!(stopped["failed"], 3);
}

#[test]
fn a_time_that_is_in_the_future_or_a_clock_that_is_not_known_is_not_confirmed() {
    let unconfirmed = json!({"configured": true, "phase": "unconfirmed"});
    for phase in [Phase::Running, Phase::Stopping, Phase::Stopped] {
        assert_eq!(shown(&stored(phase), Some(T - 1)), unconfirmed);
        assert_eq!(shown(&stored(phase), None), unconfirmed);
        // The same second is not the future.
        assert_ne!(shown(&stored(phase), Some(T)), unconfirmed);
    }
}
