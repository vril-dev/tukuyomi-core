// The card of the IP reputation on the overview: whether the store of the reputation lists is configured, which list the
// store has selected (its SHA-256, how many ranges and allow lines it has, and when the selection was last confirmed),
// which list the proxy has loaded, and whether the proxy refuses requests by the list at all. The list that is selected
// and the list that is loaded are told apart, because a list that was imported or fetched is used only after the proxy
// has loaded it. It is read from `GET /api/reputation` when the overview is opened and when the user reads it again, and
// at no other time. An answer that is not what the API gives (a SHA-256 that is none, a flag that is not true or false,
// an age without its flag) is told as one that could not be read, because the card would say something that is not so;
// a count or a time that is not one is a dash. Nothing of where the list is fetched from is shown.
//
// An operator also has the buttons that fetch the list and import one, when the configuration names the socket of the
// unit that does it (`admin.reputation_socket`; see `admin/reputation.rs`): the admin process fetches nothing itself, it
// asks that unit, and the last run of the unit is shown with what its command wrote. The read of `GET
// /api/reputation/run` comes with the read of the state, and a run that goes on is read every 2 seconds until it has
// ended. A list that the command refuses because it is far from the list in use can be imported all the same with a
// second, knowing press (`force`), from the text that is still in the box. A configuration without the socket shows the
// commands to run on the host instead. Nothing runs when the module is loaded.

import { ApiError } from '../../api.js';
import { badge, button, el, mount, notice } from '../../dom.js';
import { formatNumber, lazy, t, w } from '../../i18n.js';
import { canChange, confirmChange, fingerprintView, isFingerprint, kv, panel, perform, row, setBusy, timeView } from '../../parts.js';
import { followRun, runKindWords, runOf, runView } from '../../remote.js';

/** The most ranges, and the most allow lines, that a list holds. */
const MOST = 100000;
/** The most bytes of a list that can be sent, and the time after a list is put in before a fetch replaces it. */
export const LIST_MAX = 8 << 20;
export const FETCH_GAP_MS = 10 * 60 * 1000;
/** What the command says of a list that is far from the list in use (see `reputation::command`). */
export const DIFFERS = 'reputation import: the reputation list differs too much from the current list';

const plain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

/** The time `value` (milliseconds since 1970) when it is one that a date can hold, else null. */
const timeOf = (value) => (Number.isSafeInteger(value) && value > 0 && Number.isFinite(new Date(value).getTime()) ? value : null);

/** The number `value` when it is a whole number of at most `MOST`, else null. */
const countOf = (value) => (Number.isSafeInteger(value) && value >= 0 && value <= MOST ? value : null);

/** `{ age, stale }` when `age` and `stale` come together (a whole number of milliseconds and a flag, or both null), else null. */
function standingOf(age, stale) {
  if (age === null && stale === null) return { age: null, stale: null };
  return Number.isSafeInteger(age) && age >= 0 && typeof stale === 'boolean' ? { age, stale } : null;
}

/** The ranges of a list: both counts, or both null when one is not a count or they do not come to a number that a list holds. */
function rangesOf(v4, v6) {
  const [a, b] = [countOf(v4), countOf(v6)];
  return a !== null && b !== null && a + b >= 1 && a + b <= MOST ? [a, b] : [null, null];
}

/** The selected list of an answer (`null` for none), as `{ sha256, at, age, stale, ipv4, ipv6, allowed }`, or undefined for what is not one. */
function selectedOf(value) {
  if (value === null) return null;
  if (!plain(value) || !isFingerprint(value.sha256)) return undefined;
  const standing = standingOf(value.age_ms, value.stale);
  if (standing === null) return undefined;
  const [ipv4, ipv6] = rangesOf(value.ipv4_ranges, value.ipv6_ranges);
  return { sha256: value.sha256, at: timeOf(value.checked_at_ms), ...standing, ipv4, ipv6, allowed: countOf(value.allowed) };
}

/** What the proxy says (`null` for what it could not say), as `{ enabled, applied, age, stale }`, or undefined for what is not one. */
function proxyOf(value) {
  if (value === null) return null;
  if (!plain(value) || typeof value.enabled !== 'boolean' || (value.applied !== null && !isFingerprint(value.applied))) return undefined;
  const standing = standingOf(value.age_ms, value.stale);
  // A proxy that has loaded no list has no age.
  if (standing === null || (value.applied === null && standing.age !== null)) return undefined;
  return { enabled: value.enabled, applied: value.applied, ...standing };
}

/**
 * What an answer of `GET /api/reputation` comes to: `{ kind: 'none' }` (the store is not configured), or `{ kind: 'ready',
 * selected, proxy }` with the selected list (null: none is selected; see `selectedOf`) and what the proxy says (null:
 * not known; see `proxyOf`). Null for an answer that is none of these.
 */
export function stateOf(answer) {
  if (!plain(answer) || typeof answer.configured !== 'boolean') return null;
  if (!answer.configured) return { kind: 'none' };
  const [selected, proxy] = [selectedOf(answer.current), proxyOf(answer.proxy)];
  return selected === undefined || proxy === undefined ? null : { kind: 'ready', selected, proxy };
}

/**
 * The notices of a state that is ready, as `[tone, words]`: the list that the proxy has loaded against the list that is
 * selected, whether the loaded list is old, and whether the check is on. A state that is all right has none.
 */
function notesOf({ selected, proxy }) {
  if (proxy === null) return [['warn', w('reputation.note.proxy')]];
  const notes = [];
  if (proxy.applied === null) {
    // What it comes to, then why: a check that is on refuses nothing while no list is loaded, whether or not one is selected.
    if (proxy.enabled) notes.push(['warn', w('reputation.note.empty')]);
    if (selected !== null) notes.push(['warn', w('reputation.note.unloaded')]);
  } else if (selected === null) {
    notes.push(['warn', w('reputation.note.removed')]);
  } else if (selected.sha256 !== proxy.applied) {
    notes.push(['warn', w('reputation.note.differ')]);
  }
  if (proxy.stale === true) notes.push(['warn', w('reputation.note.stale')]);
  if (!proxy.enabled) notes.push(['info', w('reputation.note.disabled')]);
  return notes;
}

/**
 * What `GET /api/reputation/run` says: `{ fetch, import, run }` (what can be asked for, and the last run), or null for an
 * answer that is not one.
 */
export function remoteOf(answer) {
  const run = runOf(answer);
  return run !== undefined && typeof answer.fetch === 'boolean' && typeof answer.import === 'boolean' ? { fetch: answer.fetch, import: answer.import, run } : null;
}

/** Whether a run is an import that the command refused for being far from the list in use, which `force` puts in. */
export function mayForce(run) {
  return run !== null && run.kind === 'import' && run.state === 'ended' && run.result === 'failed' && run.lines.includes(DIFFERS);
}

/**
 * Whether the list was put in less than the gap ago, which the command would not replace with a fetch: the age that the
 * admin process gave when the state was read (`readAt`, the time of the page, in ms), and the time that has passed on the
 * clock of the page since. The clock of the host and the one of the page are not compared. How long it still is: see
 * `soonLeft`.
 */
export function fetchedSoon(selected, readAt, now) {
  return soonLeft(selected, readAt, now) > 0;
}

/** The milliseconds until a fetch is allowed again, 0 when it is (or when the age is not known). */
export function soonLeft(selected, readAt, now) {
  if (selected === null || selected.age === null) return 0;
  return Math.max(0, FETCH_GAP_MS - (selected.age + Math.max(0, now - readAt)));
}

/** The number of bytes that `text` is as it is sent (UTF-8). */
export const bytesOf = (text) => new TextEncoder().encode(text).length;

const DASH = '—';

const muted = (words) => el('span', { class: 'tc-muted' }, words);

/** A number as the page writes numbers, or a dash. */
const numberOf = (value) => (value === null ? DASH : lazy(() => formatNumber(value)));

/** How long ago, in the two largest units (`ageText`), with a mark when the list is old; a list whose age is not known is not called new or old. */
const ageView = (age, stale, ageText) =>
  age === null ? muted(w('reputation.age_unknown')) : [muted(lazy(() => t('reputation.ago', { time: ageText(age) }))), stale === true ? badge('warn', w('reputation.old')) : null];

/** The row of the list that the proxy has loaded: its SHA-256 and whether it is the selected one, or why there is none. */
function loadedRow({ selected, proxy }) {
  if (proxy === null) return row(w('reputation.loaded'), muted([DASH, ' ', w('status.unknown')]));
  if (proxy.applied === null) return row(w('reputation.loaded'), muted(w('reputation.loaded_none')));
  const same = selected !== null && selected.sha256 === proxy.applied;
  return row(w('reputation.loaded'), el('span', { class: 'tc-actions' }, fingerprintView(proxy.applied), same ? badge('ok', w('reputation.same')) : null));
}

/**
 * The rows of a state that is ready. The last confirmation of the loaded list is told whenever there is a loaded list:
 * the proxy and the store tell it at two moments, so it can differ from that of the selected list even when both are the
 * same list.
 */
function rowsOf(state, ageText) {
  const { selected, proxy } = state;
  const loaded = proxy !== null && proxy.applied !== null;
  return kv(
    row(w('reputation.chosen'), selected === null ? muted(w('reputation.chosen_none')) : fingerprintView(selected.sha256)),
    loadedRow(state),
    selected === null ? null : [
      row(w('reputation.ipv4'), numberOf(selected.ipv4)),
      row(w('reputation.ipv6'), numberOf(selected.ipv6)),
      row(w('reputation.allowed'), numberOf(selected.allowed)),
      row(w('reputation.confirmed'), selected.at === null && selected.age === null ? DASH : el('span', { class: 'tc-actions' }, selected.at === null ? null : timeView(selected.at), ageView(selected.age, selected.stale, ageText))),
    ],
    loaded ? row(w('reputation.loaded_confirmed'), el('span', { class: 'tc-actions' }, ageView(proxy.age, proxy.stale, ageText))) : null,
  );
}

/** The badge in the head of the card: whether the check is on, and in the tone of the worst notice. */
function stateBadge(state, notes) {
  if (state.proxy === null) return badge('warn', w('reputation.badge.unknown'));
  if (!state.proxy.enabled) return badge('muted', w('reputation.badge.off'));
  return badge(notes.some(([tone]) => tone === 'warn') ? 'warn' : 'ok', w('reputation.badge.on'));
}

/**
 * The card of the overview: `node` is the box that holds it, which the overview keeps when it draws itself again,
 * `read()` asks the admin process (the overview does that when it is opened and when it is read again), and `stop()` lets
 * go of an answer that is still on its way. `ageText` writes a number of milliseconds in the two largest units. The box
 * is hidden until the first answer. A configuration without `reputation_store` is one line of words and no panel, so that
 * the overview of one who does not use the lists stays quiet.
 */
export function reputationCard(ctx, ageText) {
  const node = el('div');
  node.hidden = true;
  const layer = el('div');
  let reads = 0;
  let alive = true;
  let following = null;
  /** The last state that was drawn, the answer of `GET /api/reputation/run` (or null), the list that was sent last, the time of the read and the timer that ends the wait of a fetch. */
  let drawn = null;
  let remote = null;
  let sent = '';
  let readAt = 0;
  let soonTimer = null;
  // The parts that do not change while a run is followed are made once, so that what is typed in the box and where the focus is stay.
  const box = el('div', { class: 'tc-stack' });
  const text = el('textarea', { rows: 8, class: 'tc-input tc-mono', spellcheck: 'false', 'aria-label': lazy(() => t('reputation.import.list')) });
  const file = el('input', { type: 'file', accept: 'text/plain,.txt,.list', 'aria-label': lazy(() => t('reputation.import.file')) });
  const importBox = el('details', { class: 'tc-details' }, el('summary', {}, w('reputation.import.title')), el('p', { class: 'tc-muted tc-small' }, w('reputation.import.what')), file, text);
  // The note of an import is outside the box, which is closed until the user opens it.
  const importNote = el('div', { 'aria-live': 'polite' });
  const soonNote = el('p', { class: 'tc-muted tc-small' }, w('reputation.fetch.soon'));
  const buttonsBox = el('div', { class: 'tc-actions' });
  const runBox = el('div', { class: 'tc-stack', 'aria-live': 'polite' });

  const asked = (name, call) => perform(name, call);
  const failed = (error) => mount(importNote, notice(error instanceof ApiError && error.kind === 'conflict' ? 'warn' : 'bad', ctx.describe(error, { change: true })));

  /** Draws what an operator can do: the parts that stay (see above), and the run. */
  const drawActions = () => {
    if (drawn === null || drawn.kind !== 'ready' || remote === undefined) {
      mount(box);
      return;
    }
    if (remote === null) {
      mount(box, notice('warn', w('reputation.run.failed')));
      return;
    }
    if (!remote.fetch && !remote.import) {
      mount(box, el('h3', {}, w('reputation.run.title')), notice('info', el('p', {}, w('reputation.run.none')), el('pre', { class: 'tc-raw tc-mono' }, 'tukuyomi-proxy reputation fetch <config>\ntukuyomi-proxy reputation import <config> <file>')));
      return;
    }
    mount(
      box,
      el('h3', {}, w('reputation.run.title')),
      el('p', { class: 'tc-muted tc-small' }, w('reputation.run.what')),
      remote.fetch ? soonNote : null,
      remote.fetch ? null : el('p', { class: 'tc-muted tc-small' }, w('reputation.fetch.no_feed')),
      remote.import ? importBox : null,
      importNote,
      buttonsBox,
      runBox,
    );
    drawRun();
  };

  /** Draws the buttons and the last run, which change while a run is followed. A fetch that is held back is enabled again by a timer when its wait is over. */
  const drawRun = () => {
    if (remote === null || remote === undefined || drawn === null || drawn.kind !== 'ready') return;
    if (soonTimer !== null) clearTimeout(soonTimer);
    soonTimer = null;
    const run = remote.run;
    const running = run !== null && run.state === 'running';
    const left = soonLeft(drawn.selected, readAt, Date.now());
    if (left > 0) {
      soonTimer = setTimeout(() => {
        soonTimer = null;
        if (alive) drawRun();
      }, left + 1000);
    }
    soonNote.hidden = left === 0;
    mount(
      buttonsBox,
      remote.fetch ? button('', w('reputation.fetch.button'), () => fetchNow(), { disabled: running || left > 0 }) : null,
      remote.import ? button('', w('reputation.import.button'), () => importNow(false), { disabled: running }) : null,
      remote.import && mayForce(run) && sent !== '' ? button('danger', w('reputation.import.force'), () => importNow(true), { disabled: running }) : null,
    );
    mount(runBox, run === null ? null : runView(run, runKindWords(run.kind)), mayForce(run) ? notice('warn', w('reputation.import.differs')) : null);
    setBusy(file, running);
  };

  /** Follows a run that goes on, and reads the state of the lists again when it has ended. */
  const follow = () => {
    following?.stop();
    following = followRun({
      read: async () => (alive ? remoteOf(await ctx.api.call('GET', '/api/reputation/run'))?.run : null),
      show: (run) => {
        if (remote !== null && remote !== undefined) remote = { ...remote, run };
        drawRun();
      },
      // A follow that ended is gone: another run, of this page or of another session, is followed from the next read.
      done: () => {
        following = null;
        card.read();
      },
      gone: () => {
        following = null;
        mount(importNote, notice('warn', w('remote.gone')));
      },
      fail: () => {
        following = null;
        mount(importNote, notice('warn', w('remote.gone')));
      },
    });
  };

  const started = (outcome) => {
    if (outcome.skipped || !alive) return;
    if (outcome.error !== null) {
      failed(outcome.error);
      return;
    }
    mount(importNote);
    const run = runOf(outcome.body);
    if (run === undefined || run === null || remote === null || remote === undefined) return;
    remote = { ...remote, run };
    drawRun();
    if (run.state === 'running') follow();
  };

  const fetchNow = async () => {
    const yes = await confirmChange(layer, { title: w('reputation.fetch.confirm_title'), lines: [el('p', {}, w('reputation.fetch.confirm_what')), notice('warn', w('reputation.fetch.confirm_gap'))], confirm: w('reputation.fetch.button') });
    if (!yes || !alive) return;
    started(await asked('reputation-fetch', () => ctx.api.call('POST', '/api/reputation/fetch')));
  };

  const importNow = async (force) => {
    const list = force ? sent : text.value;
    if (list === '') {
      mount(importNote, notice('warn', w('reputation.import.empty')));
      return;
    }
    if (bytesOf(list) > LIST_MAX) {
      mount(importNote, notice('warn', w('reputation.import.large')));
      return;
    }
    const yes = await confirmChange(layer, {
      title: force ? w('reputation.import.force_title') : w('reputation.import.confirm_title'),
      lines: [el('p', {}, w('reputation.import.confirm_what')), notice('warn', force ? w('reputation.import.force_warn') : w('reputation.import.confirm_warn'))],
      confirm: force ? w('reputation.import.force') : w('reputation.import.button'),
      tone: force ? 'danger' : 'primary',
    });
    if (!yes || !alive) return;
    sent = list;
    started(await asked('reputation-import', () => ctx.api.call('POST', '/api/reputation/import', { list, force })));
  };

  file.addEventListener('change', async () => {
    const chosen = file.files?.[0];
    if (chosen === undefined) return;
    if (chosen.size > LIST_MAX) {
      mount(importNote, notice('warn', w('reputation.import.large')));
      return;
    }
    text.value = await chosen.text();
    mount(importNote);
  });

  const draw = (state) => {
    drawn = state;
    if (state.kind === 'none') {
      mount(node, el('p', { class: 'tc-muted tc-small' }, w('reputation.none')));
    } else if (state.kind === 'unreadable') {
      mount(node, panel(w('reputation.title'), [badge('bad', w('reputation.badge.unreadable'))], notice('bad', w('reputation.note.unreadable'))));
    } else {
      const notes = notesOf(state);
      mount(
        node,
        panel(
          w('reputation.title'),
          [stateBadge(state, notes)],
          notes.map(([tone, words]) => notice(tone, words)),
          rowsOf(state, ageText),
          state.proxy === null ? null : el('p', { class: 'tc-muted tc-small' }, w('reputation.enabled_note')),
          state.selected === null ? null : el('p', { class: 'tc-muted tc-small' }, w('reputation.list_note')),
          canChange(ctx.user?.role) ? box : null,
        ),
        layer,
      );
      drawActions();
    }
    node.hidden = false;
  };
  const card = {
    node,
    stop: () => {
      alive = false;
      following?.stop();
      if (soonTimer !== null) clearTimeout(soonTimer);
    },
    async read() {
      const asked = (reads += 1);
      let state;
      try {
        state = stateOf(await ctx.api.call('GET', '/api/reputation')) ?? { kind: 'unreadable' };
      } catch {
        state = { kind: 'unreadable' };
      }
      // What an operator can ask for is read with the state; a read that fails is told as such, and is no reason to hide the state.
      let found = remote;
      if (state.kind === 'ready' && canChange(ctx.user?.role)) {
        try {
          found = remoteOf(await ctx.api.call('GET', '/api/reputation/run'));
        } catch {
          found = null;
        }
      }
      // An answer to an older read, or to a screen that was left, is not shown, and what an older read showed goes with the new one.
      if (!alive || asked !== reads) return;
      remote = found;
      readAt = Date.now();
      draw(state);
      if (remote?.run?.state === 'running' && following === null) follow();
    },
  };
  return card;
}
