// Saving the draft of a rule generation, and upgrading the CRS of one: what changes, the confirmation that says so, the
// request (`POST /api/generations` with `base`, the same route and the same trial as an import), and how it ended. A
// request waits for no screen: it is sent through `perform`, so that one change runs at a time, and its end waits in
// `saved` for the screen that is shown, which may not be the one that sent it (the user went on to another screen).
// The draft is given up where the answer comes in, whatever screen sent the request: a saving that was made is not
// to be made again, and one that failed or has no answer keeps the draft. Nothing runs when the module is loaded.

import { ApiError } from '../../api.js';
import { append, badge, button, buttonClass, el, mount, notice, result } from '../../dom.js';
import { lazy, t, w } from '../../i18n.js';
import { bytesText, checkbox, choice, confirmChange, engineName, engineStates, fingerprintView, hashOf, isFingerprint, kv, perform, row, shortOf, working } from '../../parts.js';
import { failureWords } from '../files.js';
import { Ended, RESULTS, findNewest, trialBlocked, trialView } from '../import.js';
import { diffLines } from './diff.js';
import { forgetRuleDraft, frameOf, heldRuleDraft } from './draft.js';

/** The largest request that the admin process reads (an import takes the same). */
export const BODY_MAX = 12 << 20;

/** The lines that a confirmation shows of what a change does; the rest are counted. */
export const CHANGES_SHOWN = 20;

/** How the last saving or upgrade that this page sent ended, until a screen has told it: `{ body, error, request, kind }`. */
export const saved = new Ended();

/** Gives up the end that nobody has told: the sign-in has ended. */
export function forgetSaved() {
  saved.clear();
}

/** What a request body comes to against the limits, with `maxBody` the limit of the body of the proxy in front (null when it is not known). */
export function bodySize(body, maxBody) {
  const bytes = new TextEncoder().encode(JSON.stringify(body)).length;
  return { bytes, tooLarge: bytes > BODY_MAX, overProxy: typeof maxBody === 'number' && bytes > maxBody };
}

// ---- what changes ----

const ACTIONS = {
  add: () => w('edit.change.add'),
  remove: () => w('edit.change.remove'),
  change: () => w('edit.change.change'),
};

/** The words for a place that a rule file is loaded at, in the draft's own words (a draft with no CRS loaded has one place). */
function placeWords(draft, placement) {
  if (placement === 'off') return w('redit.place.off');
  if (placement === 'after') return w('redit.place.after');
  return draft.split ? w('redit.place.before') : w('redit.place.on');
}

/** The changes of a body (`build` of the draft) with the lines that each file adds and drops, where both texts are known. */
export function countLines(draft, changes) {
  return changes.map((change) => {
    if (change.area !== 'file') return { change, lines: null };
    const { before, after } = draft.versions(change.path);
    if (before === null || after === null) return { change, lines: null };
    const { added, removed } = diffLines(before, after, { shown: 0 });
    return { change, lines: { added, removed } };
  });
}

/** One line of the list of changes. */
function changeLine(draft, { change, lines }) {
  if (change.area === 'file') {
    const sizes = change.before === null ? bytesText(change.after) : change.after === null ? bytesText(change.before) : `${bytesText(change.before)} → ${bytesText(change.after)}`;
    return el('li', {}, badge('plain', ACTIONS[change.action]()), ' ', el('span', { class: 'tc-mono' }, change.path), ' ', lines === null ? null : [w('redit.changes.lines', lines), ' '], el('span', { class: 'tc-muted tc-small' }, sizes));
  }
  const words = {
    place: () => lazy(() => t('redit.change.place', { path: change.path, from: placeWords(draft, change.from).text(), to: placeWords(draft, change.to).text() })),
    order: () => w('redit.change.order'),
    crs: () => (change.enabled ? w('redit.change.crs_on', { path: change.path }) : w('redit.change.crs_off', { path: change.path })),
    routes: () => w('redit.change.routes', { before: change.before, after: change.after }),
    mode: () => (change.to === 'detect' ? w('redit.change.mode_detect') : w('redit.change.mode_block')),
  };
  return el('li', {}, words[change.area]());
}

/** The list of what a body does (`countLines`): the first lines, and how many more there are. */
export function changeList(draft, counted) {
  const shown = counted.slice(0, CHANGES_SHOWN);
  const more = counted.length - shown.length;
  return el('ul', { class: 'tc-list' }, shown.map((one) => changeLine(draft, one)), more > 0 ? el('li', { class: 'tc-muted' }, w('edit.change.more', { n: more })) : null);
}

/** What the user is told before a saving, as notices: the generation is not the one chosen, fewer routes, a mode that blocks, no file of the CRS, a body that the proxy may refuse. */
function warnings(draft, changes, { status, size }) {
  const out = [];
  const mine = status === null ? undefined : engineStates(status).find((one) => one.engine === draft.engine);
  if (mine !== undefined && mine.state !== 'unknown' && mine.current !== draft.base) out.push(w('redit.not_chosen', { engine: engineName(draft.engine) }));
  const routes = changes.find((change) => change.area === 'routes');
  if (routes !== undefined && routes.after < routes.before) out.push(w('redit.routes_fewer', { n: routes.before - routes.after }));
  if (changes.some((change) => change.area === 'mode' && change.to === 'block')) out.push(w('redit.mode_block'));
  if (draft.confs.length > 0 && draft.confs.every((conf) => !conf.enabled)) out.push(w('redit.crs_all_off'));
  if (size.overProxy) out.push(w('edit.body.over_proxy'));
  return out.map((words) => notice('warn', words));
}

/** Asks the user to confirm the saving that `built` (`build` of the draft) makes. `status` is the answer of `GET /api/status` (null: not known). */
export function askSave(layer, draft, built, { status, size }) {
  return confirmChange(layer, {
    title: w('redit.confirm.title'),
    lines: [
      el('p', {}, w('redit.confirm.what')),
      el('p', { class: 'tc-muted tc-small' }, w('redit.base'), ' ', fingerprintView(draft.base, { copy: false })),
      changeList(draft, countLines(draft, built.changes)),
      ...warnings(draft, built.changes, { status, size }),
    ],
    confirm: w('redit.save'),
  });
}

// ---- sending and telling the end ----

/** Whether `draft` is the draft of the page and nothing was changed in it since `revision`. */
function asSent(draft, revision) {
  return draft !== null && heldRuleDraft() === draft && draft.revision === revision;
}

/**
 * Sends `request` (the body of a saving, or of an upgrade, `kind` being `edit` or `upgrade`) and gives its end to
 * `saved`. A saving is of `draft` as it was at `revision`: the draft is given up when the generation is made, and only
 * if it is still the draft of the page and nothing was changed in it since the request was sent (what was typed while
 * the request went is not in the generation, and is not to be lost); else it is kept, and the end says so. False when
 * another change runs, and nothing was sent, and when the session ended: what the request held, which may be rules that
 * are not to be seen, is not kept for the next sign-in.
 */
export async function sendSaving(ctx, request, kind, { draft = null, revision = null } = {}) {
  const done = await perform('import', () => ctx.api.call('POST', '/api/generations', request));
  if (done.skipped || done.error?.kind === 'session') return false;
  let kept = false;
  if (done.error === null) {
    if (kind === 'edit') {
      if (asSent(draft, revision)) forgetRuleDraft();
      else kept = heldRuleDraft() !== null;
    }
    ctx.refreshStatus();
  }
  saved.put({ body: done.body, error: done.error, request, kind, draft, revision, kept });
  return true;
}

/** The reasons that a 400 gives the draft: the path or the `routes` that its `subject` names, for the screen to put at the item. */
function subjectOf(error) {
  return error instanceof ApiError && error.status === 400 && typeof error.body?.subject === 'string' ? error.body.subject : null;
}

/**
 * Tells the end of the saving or upgrade that waits in `saved`, in the boxes of a screen: `results` for the end, `offer`
 * for the button that sends the request again with the block of the trial accepted (it is offered, and it sends, only
 * while the draft is as it was sent: the block was found for that draft), and `layer` for the confirmation of that.
 * `alive` says whether the screen is still there, and `after` is called when the end was told (a screen draws
 * again what the end changed). `bind(subject, words)` is asked when a request is refused for something that its
 * answer names (the path of a file or `routes`): it gives true when the screen put the words at that item.
 */
export class Teller {
  constructor(ctx, { results, offer, layer, alive, after = () => {}, bind = () => false }) {
    this.ctx = ctx;
    this.results = results;
    this.offer = offer;
    this.layer = layer;
    this.alive = alive;
    this.after = after;
    this.bind = bind;
    /** The end of a request that the trial refused for a block, which may be sent again with the block accepted. */
    this.pending = null;
    this.unwatch = saved.watch(() => this.tell());
  }

  stop() {
    this.unwatch();
  }

  /** Takes the offer of a saving with the block accepted away: the draft is not the one that was refused any more. */
  withdraw() {
    this.pending = null;
    mount(this.offer);
  }

  /** Tells the end that waits, if one does. */
  async tell() {
    if (!this.alive()) return;
    const end = saved.take();
    if (end === null) return;
    this.pending = null;
    mount(this.offer);
    if (end.error === null) this.done(end);
    else await this.refused(end);
    this.after(end);
  }

  done({ body: answer, request, kind, kept }) {
    const id = answer.fingerprint;
    const made = Object.hasOwn(RESULTS, answer.result) ? RESULTS[answer.result]() : String(answer.result);
    const box = result('ok', w('redit.done_title'), el('span', {}, badge('ok', made), ' ', kind === 'upgrade' ? w('redit.done_upgrade', { id: shortOf(id) }) : w('redit.done', { id: shortOf(id) })), w('import.notchosen'));
    // What the saving made is told inside the box of its result. The generation it was made from is not kept anywhere else.
    append(box, [
      kv(row(w('redit.base'), fingerprintView(request.base)), row(w('col.fingerprint'), fingerprintView(id))),
      answer.crs_setup_differs === true ? notice('warn', w('redit.setup_differs')) : null,
      kept ? notice('warn', w('redit.kept')) : null,
      typeof answer.trial === 'object' && answer.trial !== null ? trialView(answer.trial) : null,
      isFingerprint(id) ? el('div', { class: 'tc-actions' }, el('a', { class: buttonClass(''), href: hashOf('generations', { id }) }, w('import.open'))) : null,
    ]);
    mount(this.results, box);
  }

  async refused(end) {
    const { error } = end;
    const { ctx } = this;
    if (!(error instanceof ApiError)) {
      mount(this.results, notice('bad', ctx.describe(error)));
      return;
    }
    const answer = error.body;
    if (error.kind === 'unknown') {
      mount(this.results, notice('warn', ctx.describe(error, { change: true })));
      await findNewest(ctx.api, this.results, this.alive);
      return;
    }
    if (typeof answer?.trial === 'object' && answer.trial !== null) {
      mount(this.results, append(result('bad', w('import.refused_title'), ctx.describe(error), null), [trialView(answer.trial)]));
      if (trialBlocked(answer)) this.offerAccept(answer.trial, end);
      return;
    }
    if (error.status === 404) {
      // An upgrade has nothing to do with the draft, so its words do not say that the draft is kept.
      mount(this.results, notice('bad', end.request.crs === true ? w('redit.base_gone_upgrade') : w('redit.base_gone')));
      return;
    }
    const subject = subjectOf(error);
    const words = failureWords(error, ctx.describe, { change: true });
    // A refusal that names a file or the routes of the draft is also told at that item, and then its name is not told again here.
    const bound = subject !== null && end.kind === 'edit' && this.bind(subject, words);
    mount(this.results, notice(error.kind === 'conflict' ? 'warn' : 'bad', words, subject === null || bound ? null : [' ', el('code', {}, subject)]));
  }

  /** Whether the draft is as the saving of `end` sent it (an upgrade has no draft). If it is not, the offer is taken away, and the user is told. */
  unchanged(end) {
    if (end.kind !== 'edit' || asSent(end.draft, end.revision)) return true;
    this.pending = null;
    mount(this.offer, notice('warn', w('redit.accept.stale')));
    return false;
  }

  /** The trial reported a block: the generation may be made all the same, after a second confirmation. */
  offerAccept(trial, end) {
    if (!this.unchanged(end)) return;
    this.pending = end;
    mount(
      this.offer,
      notice('warn', el('span', {}, w('redit.blocked_hint')), el('div', { class: 'tc-actions' }, button('danger', w('redit.accept'), () => this.accept(trial), { disabled: working.name !== null }))),
    );
  }

  async accept(trial) {
    if (this.pending === null) return;
    const end = this.pending;
    const yes = await confirmChange(this.layer, {
      title: w('redit.accept.title'),
      lines: [el('p', {}, w('redit.accept.what')), el('p', {}, el('code', {}, String(trial.failure))), el('p', { class: 'tc-muted tc-small' }, w('redit.accept.after'))],
      confirm: w('redit.accept'),
      tone: 'danger',
    });
    if (!yes || !this.alive() || this.pending === null) return;
    if (!this.unchanged(end)) return;
    mount(this.offer);
    mount(this.results);
    await sendSaving(this.ctx, { ...end.request, accept_block: true }, end.kind, { draft: end.draft, revision: end.revision });
  }
}

// ---- upgrading the CRS ----

/** The names of the `.conf` files of the CRS that a generation has (`files` of its detail), and the ones it does not load. */
function confsOf(detail) {
  const names = detail.files.map((file) => file.path).filter((path) => path.startsWith('crs/rules/') && path.endsWith('.conf')).map((path) => path.slice('crs/rules/'.length));
  const loaded = new Set(detail.load);
  return { names, off: names.filter((name) => !loaded.has(`crs/rules/${name}`)) };
}

/** Why a generation cannot have its CRS upgraded, as words, or null: `status` is the answer of `GET /api/status` (null: not known). */
export function upgradeProblem(detail, status) {
  if (status === null) return w('import.crs_unknown');
  if (status.crs?.available !== true) return w('import.crs_none');
  // The files of the CRS that the generation loads, and its setup file, are what an upgrade replaces and keeps.
  const frame = frameOf(detail.load);
  if (frame === null || frame.confs.length === 0 || !detail.files.some((file) => file.path === 'crs/crs-setup.conf')) return w('redit.upgrade.none');
  return null;
}

/**
 * Asks, then upgrades the CRS of the generation `detail` to the one of the host. The files of the host that are not
 * loaded are chosen in the confirmation: the ones that the generation did not load, which the host has too, are
 * chosen at first, for the API takes the names that are turned off again. Gives false when the user did not confirm
 * or another change runs.
 */
export async function upgradeCrs(ctx, layer, detail, status) {
  const hosted = (Array.isArray(status.crs.files) ? status.crs.files : []).filter((name) => typeof name === 'string');
  const mine = confsOf(detail);
  const turnOff = new Set(mine.off.filter((name) => hosted.includes(name)));
  const added = hosted.filter((name) => !mine.names.includes(name));
  const gone = mine.off.filter((name) => !hosted.includes(name));
  const boxes = el(
    'div',
    { class: 'tc-checks' },
    hosted.map((name) => {
      const box = checkbox((checked) => {
        if (checked) turnOff.add(name);
        else turnOff.delete(name);
      });
      box.checked = turnOff.has(name);
      return choice(name, box);
    }),
  );
  const yes = await confirmChange(layer, {
    title: w('redit.upgrade.title'),
    lines: [
      el('p', {}, w('redit.upgrade.what')),
      el('p', { class: 'tc-muted tc-small' }, w('redit.base'), ' ', fingerprintView(detail.fingerprint, { copy: false })),
      added.length === 0 ? null : notice('info', w('redit.upgrade.new', { n: added.length })),
      gone.length === 0 ? null : notice('warn', w('redit.upgrade.gone', { n: gone.length })),
      hosted.length === 0 ? null : el('fieldset', { class: 'tc-stack' }, el('legend', { class: 'tc-label' }, w('redit.upgrade.off')), boxes),
    ],
    confirm: w('redit.upgrade'),
  });
  if (!yes) return false;
  const request = { base: detail.fingerprint, crs: true };
  if (turnOff.size > 0) request.crs_off = hosted.filter((name) => turnOff.has(name));
  return sendSaving(ctx, request, 'upgrade');
}
