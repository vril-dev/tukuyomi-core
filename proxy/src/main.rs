#![forbid(unsafe_code)]
//! The proxy process: start-up, the wait for the kernel, the listeners and the stop. When the first argument is
//! `rules` the process is a short command on the rules store instead (`rules::command`), when it is `acme` it is
//! the short command that issues and renews the certificates that have `acme` (`acme::command`; `acme serve` is the
//! same command as a socket unit starts it for the admin process, see `run::remote`), when it is
//! `config` it is the short command `config check <config>`, when it is `managed` it is a short command on the
//! managed store (`managed::command`), and when it is `reputation` it is the short command that puts a list of
//! addresses to turn away into the reputation store, from a file (`import`) or from its address (`fetch`;
//! `policy::reputation::command`; `reputation serve` is the same for a socket unit); nothing of the proxy starts in any of them. When it is `admin` the process is
//! the admin process (`admin <config>`, see `admin`) or one of the short commands `admin bootstrap <config> <name>`
//! and `admin reset <config> <name>`, and when it is `notify` it is the notification process (`notify <config>`, which
//! runs all the time) or the short command `notify test <config>`, which sends one test notice
//! (`run::delivery::notifications`).
//!
//! This file starts the logger and the panic hook, runs `run::start` (see `run` for the rest), and flushes the log
//! before the process ends with the exit code that `start` gave, or the failure code if it panicked. The logger
//! writes JSON, except in the short commands and in `admin bootstrap`, `admin reset` and `notify test`, which write
//! texts for a person to read.

use std::io::{self, Write};
use std::panic::{self, AssertUnwindSafe};
use std::process::ExitCode;

use tukuyomi_proxy::log::{self, FLUSH_WAIT, Format};
use tukuyomi_proxy::run::{EXIT_FAILED, start};

fn main() -> ExitCode {
    // The short commands write texts for a person; the proxy and the admin process write JSON, also when their
    // argument is wrong.
    let mut args = std::env::args_os().skip(1);
    let format = match (args.next(), args.next()) {
        (Some(first), _)
            if first == "rules"
                || first == "acme"
                || first == "config"
                || first == "managed"
                || first == "reputation" =>
        {
            Format::Text
        }
        (Some(first), Some(second))
            if first == "admin" && (second == "bootstrap" || second == "reset") =>
        {
            Format::Text
        }
        (Some(first), Some(second)) if first == "notify" && second == "test" => Format::Text,
        _ => Format::Json,
    };
    let log = match log::start_logger(format) {
        Ok(log) => log,
        Err(text) => {
            let _ = writeln!(io::stderr(), "{text}");
            return ExitCode::from(EXIT_FAILED);
        }
    };
    log::install_panic_hook(log.clone());
    // A panic on this thread is reported through the log and ends the process with the failure code.
    let code = panic::catch_unwind(AssertUnwindSafe(|| start(&log))).unwrap_or(EXIT_FAILED);
    log.flush(FLUSH_WAIT);
    ExitCode::from(code)
}
