// The run of a socket unit as the admin API tells it (`admin/remote.rs`): the issue of the certificates of a version of the
// managed configuration, and the fetch and the import of a reputation list. The admin process does not do this work
// itself: it asks a unit that the operator has installed, and reads what the command there says. A run is `{ kind,
// actor, target, started, ended, state, result, reason, lines }`; `state` is `running` or `ended`, and `result` is
// `done`, `failed`, `refused` or `unreachable` (then `reason` says why: `missing`, `denied`, `busy`, `timeout`, `cut`;
// a run that ended in a failure of this process has the reason `panic`). `lines` are what the command wrote, which are
// fixed sentences and result lines: they are shown as text and are never taken for markup. An answer that is not in
// this form is no run. Nothing runs when the module is loaded.

import { badge, el } from './dom.js';
import { w } from './i18n.js';
import { timeView } from './parts.js';

/** The times that a read of a run is repeated, and the longest that a run is followed. */
export const POLL_MS = 2000;
export const FOLLOW_LIMIT_MS = 15 * 60 * 1000;

/** The results of a run that has ended: the tone of the badge. */
export const RESULTS = { done: 'ok', failed: 'bad', refused: 'bad', unreachable: 'bad' };
/** The reasons of a run that was not answered. */
export const REASONS = ['missing', 'denied', 'busy', 'timeout', 'cut', 'panic'];
/** What a run is about, by its kind. */
export const KINDS = ['issue', 'fetch', 'import'];

const plain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const second = (value) => Number.isSafeInteger(value) && value >= 0;

/** Whether `value` is a run in the form that the API gives. */
export function isRun(value) {
  if (!plain(value) || !KINDS.includes(value.kind) || typeof value.actor !== 'string' || !second(value.started)) return false;
  if (value.target !== null && typeof value.target !== 'string') return false;
  if (value.state === 'running') return value.ended === null && value.result === null && value.reason === null && value.lines === null;
  if (value.state !== 'ended' || !second(value.ended) || !Object.hasOwn(RESULTS, value.result)) return false;
  if (value.reason !== null && !REASONS.includes(value.reason)) return false;
  return Array.isArray(value.lines) && value.lines.every((line) => typeof line === 'string');
}

/**
 * What an answer of `GET /api/managed/issue` (`{ configured, run }`) or of `GET /api/reputation/run` (`{ fetch, import,
 * run }`) says of the run: the last run, `null` for none, or `undefined` for an answer that is not one.
 */
export function runOf(answer) {
  if (!plain(answer) || !Object.hasOwn(answer, 'run')) return undefined;
  return answer.run === null || isRun(answer.run) ? answer.run : undefined;
}

// The words of a result and of a reason, by their words in the API.
const RESULT_WORDS = {
  done: () => w('remote.result.done'),
  failed: () => w('remote.result.failed'),
  refused: () => w('remote.result.refused'),
  unreachable: () => w('remote.result.unreachable'),
};
const REASON_WORDS = {
  missing: () => w('remote.reason.missing'),
  denied: () => w('remote.reason.denied'),
  busy: () => w('remote.reason.busy'),
  timeout: () => w('remote.reason.timeout'),
  cut: () => w('remote.reason.cut'),
  panic: () => w('remote.reason.panic'),
};

const KIND_WORDS = {
  issue: () => w('remote.kind.issue'),
  fetch: () => w('remote.kind.fetch'),
  import: () => w('remote.kind.import'),
};

/** The words of what a run was, by its kind. */
export const runKindWords = (kind) => KIND_WORDS[kind]();

/** The words of the reason that a run was not answered. */
export const reasonWords = (reason) => REASON_WORDS[reason]();

/** The words of what a run is, with its result: the line above its output. */
function headline(run) {
  if (run.state === 'running') return [badge('info', w('remote.state.running'))];
  return [badge(RESULTS[run.result], RESULT_WORDS[run.result]()), run.reason === null ? null : el('span', { class: 'tc-muted tc-small' }, reasonWords(run.reason))];
}

/**
 * The run in the page: its result, who asked and when, and the lines that the command wrote, in a box that scrolls.
 * `what` are the words of what the run was (the title of the box). Every line is a text node of a `pre`.
 */
export function runView(run, what) {
  return el(
    'div',
    { class: 'tc-stack', 'aria-live': 'polite' },
    el('p', {}, el('strong', {}, what), ' ', ...headline(run)),
    el('p', { class: 'tc-muted tc-small' }, w('remote.by', { actor: run.actor }), ' ', timeView(run.started, 's')),
    run.lines === null || run.lines.length === 0 ? null : el('pre', { class: 'tc-raw tc-mono' }, run.lines.join('\n')),
  );
}

/**
 * Reads a run every `POLL_MS` until it has ended: `read()` gives the run (or null, or undefined for what is none; a read
 * that throws is told as `fail`), `show(run)` is called with each run that was read, and `done(run)` once when it has
 * ended. The first read is made at once. It stops when `stop()` is called, and when `FOLLOW_LIMIT_MS` has passed
 * (`gone()`), for the run may be one that nobody tells the end of (the process that held it ended). Gives `{ stop }`.
 */
export function followRun({ read, show, done, gone, fail }, setTimer = setTimeout, clear = clearTimeout, now = Date.now) {
  const started = now();
  let timer = null;
  let stopped = false;
  const step = async () => {
    timer = null;
    let run;
    try {
      run = await read();
    } catch (error) {
      if (!stopped) fail(error);
      return;
    }
    if (stopped) return;
    if (run === null || run === undefined) {
      gone();
      return;
    }
    show(run);
    if (run.state === 'ended') {
      done(run);
      return;
    }
    if (now() - started >= FOLLOW_LIMIT_MS) {
      gone();
      return;
    }
    timer = setTimer(step, POLL_MS);
  };
  timer = setTimer(step, 0);
  return {
    stop() {
      stopped = true;
      if (timer !== null) clear(timer);
    },
  };
}
