//! The side of the command (see the module above): the request is read from the standard input, and the end of the
//! work is told on the standard output.

use std::io::{self, Read, Write};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use super::{LINE_MAX, Request};

/// The time that a request line has to come.
const LINE_WAIT: Duration = Duration::from_secs(5);
/// The time that the body of a request has to come, after its line.
const BODY_WAIT: Duration = Duration::from_secs(30);

/// Which requests a command takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allowed {
    /// `issue`, of `acme serve`.
    Acme,
    /// `fetch` and `import`, of `reputation serve`.
    Reputation,
}

impl Allowed {
    fn takes(self, request: &Request) -> bool {
        matches!(
            (self, request),
            (Allowed::Acme, Request::Issue(_))
                | (Allowed::Reputation, Request::Fetch | Request::Import { .. })
        )
    }
}

/// Why no request was taken, with the fixed sentence that the command says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// No whole request came in time.
    Late,
    /// The line is not one that this command takes, or is too long.
    Unknown,
    /// The input ended before the request did.
    Cut,
    /// The reading could not be started.
    Local,
}

impl Refused {
    pub fn sentence(self) -> &'static str {
        match self {
            Refused::Late => "no whole request came in time",
            Refused::Unknown => "the request is not one that this command takes",
            Refused::Cut => "the request was cut short",
            Refused::Local => "the request cannot be read",
        }
    }
}

/// One request: its line, and the bytes that follow it (a list; empty for the others).
pub struct Taken {
    pub request: Request,
    pub body: Vec<u8>,
}

/// What the thread of the reading gives, in this order: the request, then the body of an import.
enum Step {
    Request(Request),
    Body(Vec<u8>),
}

/// Reads the request that the command `allowed` takes from `input`, which is the connection: the line within 5
/// seconds, and the body of an import within 30 seconds after it. The reading is done on a thread of its own, so that
/// the times are kept whatever the input is (a connection, a pipe, a terminal); when one runs out the thread is left,
/// and the command ends soon after, which ends it.
pub fn receive<R: Read + Send + 'static>(mut input: R, allowed: Allowed) -> Result<Taken, Refused> {
    let (to, from) = mpsc::channel();
    thread::Builder::new()
        .name("remote-request".into())
        .spawn(move || read(&mut input, allowed, &to))
        .map_err(|_| Refused::Local)?;
    let Step::Request(request) = from.recv_timeout(LINE_WAIT).map_err(|_| Refused::Late)?? else {
        return Err(Refused::Local);
    };
    if !matches!(request, Request::Import { .. }) {
        return Ok(Taken {
            request,
            body: Vec::new(),
        });
    }
    match from.recv_timeout(BODY_WAIT).map_err(|_| Refused::Late)?? {
        Step::Body(body) => Ok(Taken { request, body }),
        Step::Request(_) => Err(Refused::Local),
    }
}

/// The thread of the reading: the steps go to `to`, and the first fault ends it.
fn read(input: &mut dyn Read, allowed: Allowed, to: &mpsc::Sender<Result<Step, Refused>>) {
    let step = |to: &mpsc::Sender<_>, step| {
        let _ = to.send(step);
    };
    let request = match line(input, allowed) {
        Ok(request) => request,
        Err(refused) => return step(to, Err(refused)),
    };
    step(to, Ok(Step::Request(request)));
    let Request::Import { length, .. } = request else {
        return;
    };
    step(to, body(input, length).map(Step::Body));
}

/// The line, which has to be one of the requests that `allowed` names.
fn line(input: &mut dyn Read, allowed: Allowed) -> Result<Request, Refused> {
    let mut line = Vec::with_capacity(LINE_MAX);
    let mut byte = [0u8; 1];
    loop {
        match input.read(&mut byte) {
            Ok(1) => {}
            Ok(_) => return Err(Refused::Cut),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Refused::Cut),
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
        // The line feed is part of the limit.
        if line.len() >= LINE_MAX {
            return Err(Refused::Unknown);
        }
    }
    Request::parse(&line)
        .filter(|request| allowed.takes(request))
        .ok_or(Refused::Unknown)
}

/// Exactly `length` bytes.
fn body(input: &mut dyn Read, length: usize) -> Result<Vec<u8>, Refused> {
    let wanted = u64::try_from(length).map_err(|_| Refused::Unknown)?;
    let mut body = Vec::new();
    input
        .take(wanted)
        .read_to_end(&mut body)
        .map_err(|_| Refused::Cut)?;
    if body.len() == length {
        Ok(body)
    } else {
        Err(Refused::Cut)
    }
}

/// What a command writes in `serve`: every line goes to the connection (the standard output) and to the standard error, which
/// the unit sends to the journal, so that a failure can be read there later. A write to the standard error that fails
/// changes nothing.
pub struct Both<A: Write, B: Write>(pub(super) A, pub(super) B);

/// The standard output and the standard error as one writer.
pub fn both() -> Both<io::Stdout, io::Stderr> {
    Both(io::stdout(), io::stderr())
}

impl<A: Write, B: Write> Write for Both<A, B> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.0.write(buf)?;
        let _ = self.1.write_all(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = self.1.flush();
        self.0.flush()
    }
}

/// Writes the last line of the answer: `exit` and the code of the command (0, 1 or 2).
pub fn end(out: &mut dyn Write, code: u8) {
    let _: io::Result<()> = writeln!(out, "exit {code}").and_then(|()| out.flush());
}
