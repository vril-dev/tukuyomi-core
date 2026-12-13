// The card of the IP reputation on the overview: whether the store of the reputation lists is configured, which list the
// store has selected (its SHA-256, how many ranges and allow lines it has, and when the selection was last confirmed),
// which list the proxy has loaded, and whether the proxy refuses requests by the list at all. The list that is selected
// and the list that is loaded are told apart, because a list that was imported or fetched is used only after the proxy
// has loaded it. It is read from `GET /api/reputation` when the overview is opened and when the user reads it again, and
// at no other time. An answer that is not what the API gives (a SHA-256 that is none, a flag that is not true or false,
// an age without its flag) is told as one that could not be read, because the card would say something that is not so;
// a count or a time that is not one is a dash. There is no button to fetch or to import here, and nothing of where the
// list is fetched from or whether it was fetched. Nothing runs when the module is loaded.

import { badge, el, mount, notice } from '../../dom.js';
import { formatNumber, lazy, t, w } from '../../i18n.js';
import { fingerprintView, isFingerprint, kv, panel, row, timeView } from '../../parts.js';

/** The most ranges, and the most allow lines, that a list holds. */
const MOST = 100000;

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
  let reads = 0;
  let alive = true;
  const draw = (state) => {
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
        ),
      );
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
        state = stateOf(await ctx.api.call('GET', '/api/reputation')) ?? { kind: 'unreadable' };
      } catch {
        state = { kind: 'unreadable' };
      }
      // An answer to an older read, or to a screen that was left, is not shown, and what an older read showed goes with the new one.
      if (!alive || asked !== reads) return;
      draw(state);
    },
  };
}
