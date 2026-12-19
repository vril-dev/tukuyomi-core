// The card of the notifications on the overview: whether they are configured, how far the process that sends them is
// (`running`, `stopping`, `stopped`; `unconfirmed` when it has written no state or its time cannot be confirmed;
// `stale` when its state is 30 seconds old or more), what it observes of the proxy, and what became of the last
// delivery. It is read from `GET /api/notifications` when the overview is opened and when the user reads it again, and
// at no other time. What is shown is made of the words and the numbers that this file knows: a value that it does not
// know is a dash, and an answer that it does not understand is told as one that could not be read. There is no button
// to send, to try or to send again here: the way to try is said in a sentence. Nothing runs when the module is loaded.

import { badge, el, mount, notice } from '../dom.js';
import { formatNumber, lazy, w } from '../i18n.js';
import { kv, panel, row, timeView } from '../parts.js';

/** The tone and the words of each state of the card. */
const PHASES = {
  running: ['ok', () => w('notify.phase.running')],
  stopping: ['warn', () => w('notify.phase.stopping')],
  stopped: ['muted', () => w('notify.phase.stopped')],
  unconfirmed: ['warn', () => w('notify.phase.unconfirmed')],
  stale: ['bad', () => w('notify.phase.stale')],
  unreadable: ['bad', () => w('notify.phase.unreadable')],
};

// What the process observes: of the proxy, of its inspector, and of the refusals; and how a delivery ended.
const OBSERVATIONS = {
  normal: () => w('notify.observation.normal'),
  starting: () => w('notify.observation.starting'),
  stopping: () => w('notify.observation.stopping'),
  unreadable: () => w('notify.observation.unreadable'),
};
const INSPECTORS = {
  up: () => w('notify.inspector.up'),
  down: () => w('notify.inspector.down'),
};
const REFUSALS = {
  quiet: () => w('notify.refusals.quiet'),
  active: () => w('notify.refusals.active'),
  escalated: () => w('notify.refusals.escalated'),
};
const RESULTS = {
  success: () => w('notify.result.success'),
  dns: () => w('notify.result.dns'),
  address: () => w('notify.result.address'),
  connect: () => w('notify.result.connect'),
  tls: () => w('notify.result.tls'),
  timeout: () => w('notify.result.timeout'),
  http: () => w('notify.result.http'),
  invalid_response: () => w('notify.result.invalid_response'),
  local: () => w('notify.result.local'),
};

/** The most notifications that wait. */
const WAITING_MOST = 32;

/** The states that carry the values of the file. */
const WRITTEN = ['running', 'stopping', 'stopped'];

const plain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

/** The word `value` when `table` has it, else null. */
const wordOf = (table, value) => (typeof value === 'string' && Object.hasOwn(table, value) ? value : null);

/** The number `value` when it is a whole number of at most `most`, else null. */
const countOf = (value, most = Number.MAX_SAFE_INTEGER) => (Number.isSafeInteger(value) && value >= 0 && value <= most ? value : null);

/** The time `value` (milliseconds since 1970) when it is one that a date can hold, else null. */
const timeOf = (value) => (Number.isSafeInteger(value) && value > 0 && Number.isFinite(new Date(value).getTime()) ? value : null);

/**
 * What an answer of `GET /api/notifications` comes to: `{ kind }` with `kind` one of `none` (not configured),
 * `unconfirmed`, `stale` (with `at`, the time of the last update) or one of `running`, `stopping` and `stopped`, which
 * have the values of the state (`at`, `observation`, `inspector`, `refusals`, `last` as `{ at, result }`, `waiting`,
 * `failed` and `dropped`); a value that is missing or is not one that is known is null, and so are the inspector and the
 * refusals when the observation is not `normal`. Null for an answer that is none
 * of these.
 */
export function stateOf(answer) {
  if (!plain(answer) || typeof answer.configured !== 'boolean') return null;
  if (!answer.configured) return { kind: 'none' };
  const phase = answer.phase;
  if (phase === 'unconfirmed') return { kind: 'unconfirmed' };
  if (phase === 'stale') return { kind: 'stale', at: timeOf(answer.updated_at_ms) };
  if (!WRITTEN.includes(phase)) return null;
  // The time and the result of the last delivery come together or not at all.
  const lastAt = timeOf(answer.last_at_ms);
  const result = wordOf(RESULTS, answer.last_result);
  // The inspector and the refusals are what the process found while it could observe the proxy, so they are told only with an observation that says it could.
  const observation = wordOf(OBSERVATIONS, answer.status);
  const observed = observation === 'normal';
  return {
    kind: phase,
    at: timeOf(answer.updated_at_ms),
    observation,
    inspector: observed ? wordOf(INSPECTORS, answer.inspector) : null,
    refusals: observed ? wordOf(REFUSALS, answer.refusals) : null,
    last: lastAt !== null && result !== null ? { at: lastAt, result } : null,
    waiting: countOf(answer.waiting, WAITING_MOST),
    failed: countOf(answer.failed),
    dropped: countOf(answer.dropped),
  };
}

const DASH = '—';

/** The words of `word` in `table`, or a dash. */
const wordsOf = (table, word) => (word === null ? DASH : table[word]());

/** A number as the page writes numbers, or a dash. */
const numberOf = (value) => (value === null ? DASH : lazy(() => formatNumber(value)));

/** The time `at`, or a dash. */
const timeCell = (at) => (at === null ? DASH : timeView(at));

/** The rows of the values of a state that the file wrote. */
function valueRows(state) {
  return [
    kv(
      row(w('notify.updated'), timeCell(state.at)),
      row(w('notify.observation'), wordsOf(OBSERVATIONS, state.observation)),
      row(w('notify.inspector'), wordsOf(INSPECTORS, state.inspector)),
      row(w('notify.refusals'), wordsOf(REFUSALS, state.refusals)),
      row(w('notify.last'), state.last === null ? DASH : el('span', {}, timeView(state.last.at), ' ', RESULTS[state.last.result]())),
      row(w('notify.waiting'), numberOf(state.waiting)),
      row(w('notify.failed'), numberOf(state.failed)),
      row(w('notify.dropped'), numberOf(state.dropped)),
    ),
    el('p', { class: 'tc-muted tc-small' }, w('notify.refusals_note')),
    el('p', { class: 'tc-muted tc-small' }, w('notify.counts_note')),
  ];
}

/** The body of the card for `state`, which is `unreadable` for what could not be read or understood. */
function bodyOf(state) {
  if (state.kind === 'unreadable') return notice('bad', w('notify.note.unreadable'));
  if (state.kind === 'unconfirmed') return notice('warn', w('notify.note.unconfirmed'));
  if (state.kind === 'stale') return [notice('warn', w('notify.note.stale')), kv(row(w('notify.updated'), timeCell(state.at)))];
  if (state.kind === 'stopped') return [notice('info', w('notify.note.stopped')), valueRows(state)];
  return valueRows(state);
}

/**
 * The card of the overview: `node` is the box that holds it, which the overview keeps when it draws itself again,
 * `read()` asks the admin process (the overview does that when it is opened and when it is read again), and `stop()` lets
 * go of an answer that is still on its way. The box is hidden until the first answer. A configuration without
 * `notifications` is one line of words and no panel, so that the overview of one who does not use them stays quiet.
 */
export function notificationsCard(ctx) {
  const node = el('div');
  node.hidden = true;
  let reads = 0;
  let alive = true;
  const draw = (state) => {
    if (state.kind === 'none') {
      mount(node, el('p', { class: 'tc-muted tc-small' }, w('notify.none')));
    } else {
      const [tone, words] = PHASES[state.kind];
      // How to try is said for a configuration that has notifications; when the answer could not be read, that is not known.
      mount(node, panel(w('notify.title'), [badge(tone, words())], bodyOf(state), state.kind === 'unreadable' ? null : el('p', { class: 'tc-muted tc-small' }, w('notify.test_hint'))));
    }
    node.hidden = false;
  };
  return {
    node,
    stop: () => {
      alive = false;
    },
    async read() {
      const asked = (reads += 1);
      let state;
      try {
        state = stateOf(await ctx.api.call('GET', '/api/notifications')) ?? { kind: 'unreadable' };
      } catch {
        state = { kind: 'unreadable' };
      }
      // An answer to an older read, or to a screen that was left, is not shown, and what an older read showed goes with the new one.
      if (!alive || asked !== reads) return;
      draw(state);
    },
  };
}
