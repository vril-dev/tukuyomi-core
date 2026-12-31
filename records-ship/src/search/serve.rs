//! One connection of the search process: the request line, the check, the search, and the answer.
//!
//! The client sends one line (at most `REQUEST_MAX` bytes with its line feed, in 2 s) and waits. Nothing may follow the
//! line, and the client must not close its end before it has the answer: the end of the stream, an error or any byte
//! from the client while the search is under way ends the search, which is dropped (the connection to the database
//! with it), and no answer is written. A request that is not a line of the form that `tukuyomi_proxy::log::search`
//! says, or that it refuses, is answered `bad request`. The search itself, the connection to the database included, has
//! `Waits::total` (22 s; a statement has 10 s in the database, and a search that reads more slices stops by itself after
//! `BUDGET`; this is the wall behind both); a search that is not over then is answered `timeout`. The answer is written
//! within 5 s.
//!
//! What the database said is not passed on: the client gets a word (`Failure`), and the note for the log of the process
//! is the fixed sentence with the SQLSTATE, as the shipper writes it. Each search that is answered also has a line in the
//! log: the names of its conditions (`Request::names`, never their values) and how many records it gave or the word of
//! its failure, so that what was searched is known apart from the admin process.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tukuyomi_proxy::log::search::answer::encode;
use tukuyomi_proxy::log::search::{BUDGET, Failure, REQUEST_MAX, Reply, Request};

use super::{Source, failure, slices};
use crate::store::Error;

/// The times of a connection: what the client has for its line, what a search has (the connection to the database
/// included), and what the answer has to be written in.
#[derive(Clone, Copy, Debug)]
pub struct Waits {
    pub line: Duration,
    pub total: Duration,
    pub write: Duration,
}

impl Waits {
    pub const STANDARD: Waits = Waits {
        line: Duration::from_secs(2),
        total: Duration::from_secs(22),
        write: Duration::from_secs(5),
    };
}

/// How the client's line came.
enum Heard {
    Line(Vec<u8>),
    /// It was longer than a request can be, or something followed it.
    Bad,
    /// The client went away or sent nothing in time.
    Gone,
}

async fn hear<S: AsyncRead + Unpin>(stream: &mut S) -> Heard {
    let mut buf = [0u8; REQUEST_MAX];
    let mut len = 0;
    loop {
        match stream.read(&mut buf[len..]).await {
            Ok(n) if n > 0 => len += n,
            _ => return Heard::Gone,
        }
        if let Some(end) = buf[..len].iter().position(|&b| b == b'\n') {
            return if end + 1 == len {
                Heard::Line(buf[..end].to_vec())
            } else {
                Heard::Bad
            };
        }
        if len == buf.len() {
            return Heard::Bad;
        }
    }
}

/// The first of two futures to be ready, and what it gave; the other one is dropped.
pub enum Race<A, B> {
    First(A),
    Second(B),
}

pub async fn race<A: Future, B: Future>(first: A, second: B) -> Race<A::Output, B::Output> {
    let (mut first, mut second) = (pin!(first), pin!(second));
    poll_fn(|cx| {
        if let Poll::Ready(output) = first.as_mut().poll(cx) {
            return Poll::Ready(Race::First(output));
        }
        if let Poll::Ready(output) = second.as_mut().poll(cx) {
            return Poll::Ready(Race::Second(output));
        }
        Poll::Pending
    })
    .await
}

/// Waits until the client has closed its end, failed, or sent something: nothing is to come from it after its line.
async fn gone<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut one = [0u8; 1];
    let _ = stream.read(&mut one).await;
}

/// The answer to `request`: connects, reads the slices, and says what came of it. `note` is the line for the log of
/// the process of a failure of the database.
async fn run<S: Source>(
    source: &S,
    request: &Request,
    began: Instant,
    note: &impl Fn(&str),
) -> Reply {
    let failed = |error: Error| {
        note(&format!("records-search: {error}"));
        Reply::Failed(failure(&error))
    };
    let mut backend = match source.open().await {
        Ok(backend) => backend,
        Err(error) => return failed(error),
    };
    match slices::search(&mut backend, request, began, BUDGET).await {
        Ok(page) => Reply::Page(page),
        Err(error) => failed(error),
    }
}

async fn write<S: AsyncWrite + Unpin>(stream: &mut S, reply: &Reply, wait: Duration) {
    let bytes = encode(reply);
    let _ = timeout(wait, async {
        stream.write_all(&bytes).await?;
        stream.shutdown().await
    })
    .await;
}

/// Serves the one search on `stream` against `source`, in the standard times.
pub async fn answer<T, S>(stream: &mut T, source: &S, note: &impl Fn(&str))
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: Source,
{
    answer_within(stream, source, note, Waits::STANDARD).await;
}

/// Serves the one search on `stream` against `source`, in the times `waits`.
pub async fn answer_within<T, S>(stream: &mut T, source: &S, note: &impl Fn(&str), waits: Waits)
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: Source,
{
    let request = match timeout(waits.line, hear(stream)).await {
        Ok(Heard::Line(line)) => match Request::from_line(&line) {
            Ok(request) => request,
            Err(_) => return write(stream, &Reply::Failed(Failure::BadRequest), waits.write).await,
        },
        Ok(Heard::Bad) => {
            return write(stream, &Reply::Failed(Failure::BadRequest), waits.write).await;
        }
        Ok(Heard::Gone) | Err(_) => return,
    };
    let began = Instant::now();
    let search = timeout(waits.total, run(source, &request, began, note));
    let reply = match race(search, gone(stream)).await {
        Race::First(Ok(reply)) => reply,
        Race::First(Err(_)) => {
            note("records-search: a search did not end in time");
            Reply::Failed(Failure::Timeout)
        }
        Race::Second(()) => {
            note("records-search: the client went away, the search is dropped");
            return;
        }
    };
    // What was searched, by the names of the conditions and not their values, and what came of it: the one record of the
    // searches that does not depend on the admin process.
    let came = match &reply {
        Reply::Page(page) => format!("{} records", page.lines.len()),
        Reply::Failed(failure) => failure.word().to_owned(),
    };
    note(&format!(
        "records-search: search by {}: {came}",
        request.names()
    ));
    write(stream, &reply, waits.write).await;
}

#[cfg(test)]
mod tests;
