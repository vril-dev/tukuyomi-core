//! The notification process: what it watches, what it sends to the webhook, and its short command `notify test`.
//!
//! ```text
//! tukuyomi-proxy notify <config>
//! tukuyomi-proxy notify test <config>
//! ```
//!
//! `notify <config>` is the process that runs all the time (`serve`): it looks at the status listener of the proxy
//! every 10 seconds (`sample`), judges what it finds (`state`), keeps the notices that the changes make in a queue of
//! limited size (`queue`) and sends them to the webhook (`webhook`), and writes its state in its directory
//! (`snapshot`), where the admin process reads it. It sends the log lines of the service (JSON) that start with
//! `notifications:`; it says to the service manager that it is ready after the first state is written, and that it
//! stops; a stop (SIGTERM, SIGINT or SIGHUP) ends it, and nothing that was not sent is kept. It does not run as root,
//! holds the lock of its directory, and does not read a file again after it started: it is started again for new
//! files and a new configuration. It sends nothing at its start. A notice that is not delivered is not delivered:
//! the process says so in its state and does no more.
//!
//! `notify test` is the short command:
//!
//! The configuration is the main file as an absolute clean path, read as the other readers of the main file read it
//! (`config::load_main`): the version of the managed store, the rules and the country database are not opened. The
//! command does not run as root: when any user id of the process is 0, it writes a `host check refused` line and ends
//! before it reads the configuration. The file of the URL, the file of the key (for the form `signed_json`) and the
//! file of authorities are those that `notifications.webhook` names, and the command reads them as the process that
//! runs all the time does.
//!
//! `notify test` sends the test notice to the webhook once, for at most 10 seconds, and does not try again. It does
//! not connect to the status listener, and it keeps no state, takes no lock and has no queue, so it runs next to the
//! process that runs all the time. It sends nothing to the service manager. It is a real send: what the webhook does
//! with it (a message in a channel, a call to a person) happens. The standard output gets the one line `sent`, and
//! the standard error gets one fixed sentence for what went wrong, and for a send that failed its kind
//! (`Fault::word`, and the status of an answer that was not a 2xx).
//!
//! The exit code is 0 if the notice was sent, 1 if the command cannot run (as root, a secret file that cannot be
//! used, no clock, no random number, no runtime) or the send failed, and 2 for a wrong argument, a refused
//! configuration, or a configuration without `notifications`.

use std::ffi::OsString;
use std::future::poll_fn;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use tokio::runtime::Builder;
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use super::Fault;
use super::endpoint::{Endpoint, Lookup, MAX_URL, refused};
use super::files::{KEY_DIGITS, read_secret};
use super::https::{DNS_TIME, Destination, Post, connector, post, within};
use crate::config::{self, Format, MainFile, Notifications, addresses};
use crate::log::Log;
use crate::run::host;
use crate::run::notify::Notify as ServiceNotify;

mod queue;
mod sample;
mod serve;
pub(crate) mod snapshot;
mod state;
mod webhook;

use queue::ATTEMPT_TIME;
#[cfg(test)]
pub(in crate::run) use sample::read_page;
use serve::{Plan, STOP_GRACE, first, serve};
use snapshot::{Dir, write};
use state::{Judge, STEP_MS};
use webhook::{Form, Notice, event_id, now};

const USAGE: [&str; 2] = [
    "usage: tukuyomi-proxy notify <config>",
    "       tukuyomi-proxy notify test <config>",
];
const NAME: &str = "notify test";
/// The head of the log lines of the process that runs all the time.
const DAEMON: &str = "notifications";
/// The time between two observations.
const OBSERVE_EVERY: Duration = Duration::from_millis(STEP_MS);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::run) enum Exit {
    Done,
    Failed,
    Usage,
}

struct Terminal<'a> {
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
}

impl Terminal<'_> {
    fn result(&mut self, line: &str) {
        let _ = writeln!(self.out, "{line}");
    }

    fn note(&mut self, line: &str) {
        let _ = writeln!(self.err, "{line}");
    }
}

/// What `args` name.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    /// The process that runs all the time.
    Run(PathBuf),
    Test(PathBuf),
}

/// The command that `args` (what follows `notify`) name, and the configuration file that it takes.
pub(in crate::run) fn run(
    args: &[OsString],
    out: &mut dyn Write,
    err: &mut dyn Write,
    log: &Log,
) -> Exit {
    let mut term = Terminal { out, err };
    match parse(args) {
        Ok(Command::Test(config)) => test(&config, &mut term),
        Ok(Command::Run(config)) => daemon(&config, log),
        // The words of a wrong argument are those of the command that was meant: a line of the log for the process that
        // runs all the time, and a text for a person for the short command.
        Err(Refused { test: true, why }) => {
            term.note(&format!("{NAME}: {why}"));
            for line in USAGE {
                term.note(line);
            }
            Exit::Usage
        }
        Err(Refused { test: false, why }) => {
            log.line(&format!("{DAEMON}: {why}"));
            for line in USAGE {
                log.line(line);
            }
            Exit::Usage
        }
    }
}

/// Why `args` name no command, and whether the command that was meant is `notify test`.
#[derive(Debug, PartialEq, Eq)]
struct Refused {
    test: bool,
    why: &'static str,
}

fn path_of(arg: &OsString, test: bool) -> Result<PathBuf, Refused> {
    if config::clean_abs(Path::new(arg)) {
        Ok(PathBuf::from(arg))
    } else {
        Err(Refused {
            test,
            why: "the configuration file is not an absolute clean path",
        })
    }
}

fn parse(args: &[OsString]) -> Result<Command, Refused> {
    let refused = |test, why| Err(Refused { test, why });
    match args {
        [] => refused(false, "the configuration file is missing"),
        [first, rest @ ..] if first == "test" => match rest {
            [] => refused(true, "the configuration file is missing"),
            [config] => path_of(config, true).map(Command::Test),
            _ => refused(
                true,
                "notify test takes one argument, the configuration file",
            ),
        },
        [config] => path_of(config, false).map(Command::Run),
        _ => refused(false, "notify takes one argument, the configuration file"),
    }
}

/// The way to the webhook, made from the configuration and the files it names: everything an attempt needs, checked
/// before the first one.
struct Hook {
    endpoint: Endpoint,
    form: Form,
    connector: TlsConnector,
    /// The addresses that the proxy, its status listener and the admin process listen on.
    own: Vec<SocketAddr>,
}

impl Hook {
    /// Reads the files and checks what they hold. A refusal is a fixed sentence that says which part cannot be
    /// used, and nothing that is in it.
    fn open(n: &Notifications, main: &MainFile) -> Result<Hook, &'static str> {
        let uid = host::fs_uid().map_err(|_| "the webhook url_file cannot be used")?;
        let url = read_secret(&n.webhook.url_file, uid, MAX_URL)
            .map_err(|_| "the webhook url_file cannot be used")?;
        let own = own_addresses(main);
        let endpoint = Endpoint::parse(&url).map_err(|_| "the webhook URL is invalid")?;
        if endpoint.literal().is_some_and(|ip| refused(ip, &own)) {
            return Err("the webhook URL is invalid");
        }
        let form = match &n.webhook.format {
            Format::SignedJson { secret_file } => {
                let key = read_secret(secret_file, uid, KEY_DIGITS)
                    .map_err(|_| "the webhook secret_file cannot be used")?;
                Form::of(&n.webhook.format, Some(&key[..]))
            }
            Format::Slack => Form::of(&n.webhook.format, None),
        }
        .map_err(|_| "the webhook secret_file cannot be used")?;
        let connector =
            connector(&n.webhook.ca_file).map_err(|_| "the webhook ca_file cannot be used")?;
        Ok(Hook {
            endpoint,
            form,
            connector,
            own,
        })
    }

    /// The body of `notice`, made once for the event (a body that is sent again is sent as it is).
    fn prepare(&self, notice: &Notice) -> Result<Bytes, Fault> {
        let id = event_id().ok_or(Fault::Local)?;
        let at = now().ok_or(Fault::Local)?;
        self.form.body(notice, &id, at).ok_or(Fault::Local)
    }

    /// One attempt to send `body`, over before `deadline`: the address, checked, and the exchange. The second of the
    /// signature is that of the attempt.
    async fn send(&self, lookup: &Lookup, body: Bytes, deadline: Instant) -> Result<u16, Fault> {
        let address = self
            .endpoint
            .address(lookup, &self.own, within(deadline, DNS_TIME))
            .await?;
        let at = now().ok_or(Fault::Local)?;
        let fields = self.form.fields(&body, at);
        let fields: Vec<(&'static str, &str)> = fields
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        post(
            &self.connector,
            &Destination {
                address,
                name: self.endpoint.name(),
                authority: self.endpoint.authority(),
                target: self.endpoint.target(),
            },
            &Post {
                content_type: "application/json",
                fields: &fields,
                body,
            },
            deadline,
        )
        .await
    }
}

/// The addresses that the proxy listens on, those of the status listener and of the admin process.
fn own_addresses(main: &MainFile) -> Vec<SocketAddr> {
    let mut own = addresses(&main.proxy.listeners);
    own.extend(main.status.map(|status| status.listen));
    own.extend(main.admin.as_ref().map(|admin| admin.listen));
    own
}

/// The process that runs all the time, over the configuration `config`. Every refusal is a line of the log.
fn daemon(config: &Path, log: &Log) -> Exit {
    let line = |text: &str| log.line(&format!("{DAEMON}: {text}"));
    if let Err(text) = host::not_root() {
        line(&format!("host check refused: {text}"));
        return Exit::Failed;
    }
    let main = match config::load_main(config) {
        Ok(main) => main,
        Err(e) => {
            line(&format!("configuration refused: {}", e.0));
            return Exit::Usage;
        }
    };
    let (Some(notifications), Some(status)) = (&main.notifications, main.status) else {
        line("there is no notifications object");
        return Exit::Usage;
    };
    let Ok(steps) = usize::try_from(notifications.window.as_millis() / u128::from(STEP_MS)) else {
        line("the notifications window is too long");
        return Exit::Usage;
    };
    let Ok(uid) = host::fs_uid() else {
        line("the notifications directory cannot be used");
        return Exit::Failed;
    };
    let dir = match Dir::open(&notifications.dir, uid) {
        Ok(dir) => Arc::new(dir),
        Err(text) => {
            line(text);
            return Exit::Failed;
        }
    };
    let hook = match Hook::open(notifications, &main) {
        Ok(hook) => hook,
        Err(text) => {
            line(text);
            return Exit::Failed;
        }
    };
    let Ok(runtime) = Builder::new_current_thread().enable_all().build() else {
        line("cannot build the runtime");
        return Exit::Failed;
    };
    let notify = ServiceNotify::from_env(log);
    let plan = Plan {
        listen: status.listen,
        judge: Judge {
            steps,
            active: notifications.active,
            escalated: notifications.escalated,
            cooldown: notifications.cooldown,
        },
        every: OBSERVE_EVERY,
        dir,
        write,
        grace: STOP_GRACE,
    };
    let exit = runtime.block_on(async {
        let (Ok(mut hangup), Ok(mut interrupt), Ok(mut terminate)) = (
            signal(SignalKind::hangup()),
            signal(SignalKind::interrupt()),
            signal(SignalKind::terminate()),
        ) else {
            line("cannot install the signal handlers");
            return Exit::Failed;
        };
        // The first state is there before the service is said to be ready: a first write that fails ends the start.
        let wrote = first().encode().map(|bytes| write(plan.dir.path(), &bytes));
        if !matches!(wrote, Some(Ok(()))) {
            line("the notification state cannot be written");
            return Exit::Failed;
        }
        notify.ready(log);
        line("ready");
        let mut stop = pin!(poll_fn(|cx| {
            let one = hangup.poll_recv(cx).is_ready();
            let two = interrupt.poll_recv(cx).is_ready();
            let three = terminate.poll_recv(cx).is_ready();
            if one || two || three {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }));
        serve(&hook, &Lookup::system(), &plan, &notify, log, stop.as_mut()).await;
        line("stopped");
        Exit::Done
    });
    // The lookup of a name runs in a thread of the blocking pool, which a stop cannot cut short.
    runtime.shutdown_background();
    exit
}

fn test(config: &Path, term: &mut Terminal<'_>) -> Exit {
    if let Err(text) = host::not_root() {
        term.note(&format!("{NAME}: host check refused: {text}"));
        return Exit::Failed;
    }
    let main = match config::load_main(config) {
        Ok(main) => main,
        Err(e) => {
            term.note(&format!("{NAME}: configuration refused: {}", e.0));
            return Exit::Usage;
        }
    };
    let Some(notifications) = &main.notifications else {
        term.note(&format!("{NAME}: there is no notifications object"));
        return Exit::Usage;
    };
    let hook = match Hook::open(notifications, &main) {
        Ok(hook) => hook,
        Err(text) => {
            term.note(&format!("{NAME}: {text}"));
            return Exit::Failed;
        }
    };
    let body = match hook.prepare(&Notice::test()) {
        Ok(body) => body,
        Err(_) => {
            term.note(&format!(
                "{NAME}: the test notification failed: {}",
                Fault::Local.word()
            ));
            return Exit::Failed;
        }
    };
    let Ok(runtime) = Builder::new_current_thread().enable_all().build() else {
        term.note(&format!("{NAME}: cannot build the runtime"));
        return Exit::Failed;
    };
    let lookup = Lookup::system();
    let sent = runtime.block_on(hook.send(&lookup, body, Instant::now() + ATTEMPT_TIME));
    // The lookup of a name runs in a thread of the blocking pool, which the time of the command cannot stop (see
    // `Lookup`): the end of the command does not wait for it.
    runtime.shutdown_background();
    match sent {
        Ok(_) => {
            term.result("sent");
            Exit::Done
        }
        Err(Fault::Http(status)) => {
            term.note(&format!(
                "{NAME}: the test notification failed: http {status}"
            ));
            Exit::Failed
        }
        Err(fault) => {
            term.note(&format!(
                "{NAME}: the test notification failed: {}",
                fault.word()
            ));
            Exit::Failed
        }
    }
}

#[cfg(test)]
mod tests;
