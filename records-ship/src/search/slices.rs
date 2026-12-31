//! The loop of a search: it reads the range in slices, from its new end back, and stops where the answer is full or
//! the time is up.
//!
//! A slice is `SLICE` long (6 hours), read by one statement of the database; the first one ends at the end of the range
//! (`to`) or at the time of the position that an earlier answer gave. Each statement asks for one more record than
//! the answer still has room for, so that it is known whether the slice has more. The loop ends when
//!
//! - the answer holds `ROWS` records (500) or `ANSWER_BYTES` of them (2 MiB), and the slice has more: the answer's
//!   `next` is the place of the last record that it holds, so that the next request goes on with the records after it
//!   with no record twice and none left out, also for records of the same time (the number tells them apart);
//! - the slice was read to its end and the range ended with it: `next` is none;
//! - a slice was read to its end, the range goes on, and the answer is full or `BUDGET` has passed since the search
//!   began: `next` is the start of that slice with the number 0, which the records after it start from. A search
//!   that has found nothing in its time is answered so as well, and the next request goes on from there. The first
//!   slice is always read, so every request goes some way back.
//!
//! No slice is read when the time is up: the one statement that is under way is not cut (it has its own limit in the
//! database, `STATEMENT`), and only a slice that does not end in that time fails the search. A line that cannot be
//! sent (it is empty, longer than `LINE_MAX`, or has a line feed in it, which the shipper never stores) is left out
//! and not counted, as the search of the record files leaves out a line that is not a record. Such a line does count
//! for the limit of the statement, so a statement that came back with as many rows as its limit had more behind it
//! although the answer has room: the slice is read on after the last row that was found, and not after the last
//! that was taken (`read_slice`).
//!
//! A search by the number of a request alone has no range: it is one slice with no bounds.

use std::time::{Duration, Instant};

use tukuyomi_proxy::log::search::{
    ANSWER_BYTES, Filter, LINE_MAX, Micros, Page, Position, ROWS, Request, SLICE,
};

use super::sql::Slice;
use super::{Backend, Found};
use crate::store::Error;

/// What taking the records of one read left.
struct Taken {
    /// The place of the last record that was taken.
    last: Option<Position>,
    /// The read has records that were not taken: the answer is full, or the one record that follows does not fit.
    more: bool,
}

/// The lines that an answer holds so far.
struct Lines {
    lines: Vec<String>,
    bytes: usize,
}

impl Lines {
    /// Takes the records of `found`, newest first, as long as the answer has room for them.
    fn take(&mut self, found: Vec<Found>) -> Taken {
        let mut last = None;
        for record in found {
            let sendable = !record.raw.is_empty()
                && record.raw.len() <= LINE_MAX
                && !record.raw.contains('\n');
            if !sendable {
                continue;
            }
            if self.lines.len() == ROWS || self.bytes + record.raw.len() > ANSWER_BYTES {
                return Taken { last, more: true };
            }
            self.bytes += record.raw.len();
            last = Some(Position {
                ts: record.ts,
                id: record.id,
            });
            self.lines.push(record.raw);
        }
        Taken { last, more: false }
    }

    fn room(&self) -> usize {
        ROWS - self.lines.len()
    }
}

/// How the reading of a slice ended.
enum Done {
    /// Every row of the slice was read; the answer may still have room.
    Whole,
    /// The answer takes no more rows, or the time is up: the next request goes on from this place.
    Stopped(Position),
}

/// Reads one slice, which is the rows between `lower` and `upper` after `after` (all the rows, for none of the three).
/// A statement asks for one row more than the answer has room for, so a read that came back with that many rows had
/// more behind it. That can be so also when the answer still has room, for the rows that cannot be sent count for the
/// limit: then the slice is read on, after the last row that was found (not the last that was taken), until it ends,
/// the answer is full, or the time is up. `resume` is the place the slice began at, for the answer that cannot take
/// even the first row of it.
async fn read_slice<B: Backend>(
    backend: &mut B,
    filter: &Filter,
    (lower, mut upper): (Option<Micros>, Option<Micros>),
    mut after: Option<Position>,
    held: &mut Lines,
    (began, budget): (Instant, Duration),
    resume: Position,
) -> Result<Done, Error> {
    loop {
        let limit = held.room() + 1;
        let found = backend
            .read(&Slice {
                filter,
                lower,
                upper,
                after,
                limit,
            })
            .await?;
        let cut = found.len() >= limit;
        let last_found = found.last().map(|row| Position {
            ts: row.ts,
            id: row.id,
        });
        let taken = held.take(found);
        if taken.more {
            return Ok(Done::Stopped(taken.last.or(after).unwrap_or(resume)));
        }
        let Some(at) = last_found.filter(|_| cut) else {
            return Ok(Done::Whole);
        };
        if held.lines.len() == ROWS || began.elapsed() >= budget {
            return Ok(Done::Stopped(at));
        }
        after = Some(at);
        upper = Some(upper.map_or(at.ts, |upper| upper.min(at.ts)));
    }
}

/// Reads the records that `request` asks for. `began` is when the search began; `budget` is the time after which no
/// further slice is read.
pub async fn search<B: Backend>(
    backend: &mut B,
    request: &Request,
    began: Instant,
    budget: Duration,
) -> Result<Page, Error> {
    let latest = backend.latest().await?;
    let filter = &request.filter;
    let mut held = Lines {
        lines: Vec::new(),
        bytes: 0,
    };
    let page = |held: Lines, next: Option<Position>| Page {
        lines: held.lines,
        next,
        latest,
    };
    let clock = (began, budget);
    let Some((from, to)) = request.range else {
        // By the number of a request: no range, no slices.
        let resume = request.after.unwrap_or(Position {
            ts: Micros::LAST,
            id: i64::MAX,
        });
        let done = read_slice(
            backend,
            filter,
            (None, None),
            request.after,
            &mut held,
            clock,
            resume,
        )
        .await?;
        return Ok(match done {
            Done::Stopped(next) => page(held, Some(next)),
            Done::Whole => page(held, None),
        });
    };
    // Where the records that are still to be read end, and the place that the records after are those of.
    let mut upper = request.after.map_or(to, |after| after.ts.min(to));
    let mut after = request.after;
    let mut resume = request.after.unwrap_or(Position {
        ts: to,
        id: i64::MAX,
    });
    loop {
        let lower = upper.plus(1 - SLICE).map_or(from, |lower| lower.max(from));
        let done = read_slice(
            backend,
            filter,
            (Some(lower), Some(upper)),
            after,
            &mut held,
            clock,
            resume,
        )
        .await?;
        if let Done::Stopped(next) = done {
            return Ok(page(held, Some(next)));
        }
        if lower <= from {
            return Ok(page(held, None));
        }
        // The next slice ends one microsecond before this one began; before the first microsecond there is none.
        let Some(before) = lower.plus(-1) else {
            return Ok(page(held, None));
        };
        let boundary = Position { ts: lower, id: 0 };
        if held.lines.len() == ROWS || began.elapsed() >= budget {
            return Ok(page(held, Some(boundary)));
        }
        (after, resume, upper) = (None, boundary, before);
    }
}

#[cfg(test)]
mod tests;
