// The exclusion of a rule for one kind of request: when one can be made from a candidate (`tuneProblem`), which number it
// gets (`nextNumber`), the text of the rule file (`exclusionText`), and the panel that shows it before it is added to the
// draft of an edit (`TunePanel`). A request is described by its host, its path and its method, which the one who sent it
// chose, so only the characters that are named below go into the text, and they are checked in `exclusionText` itself,
// whoever calls it: it is the one place that makes the text. What it makes is a file `rules/fp-<number>.conf` for the
// rules that are loaded before the CRS, of four rules in a chain. The `ctl` that removes the rule is in the last of
// them, so that it runs only when every condition has matched: Coraza runs a `ctl` as soon as the rule that holds it
// matches, without waiting for the rules of the chain after it, so a `ctl` in an earlier rule would work for any request
// that matched that rule alone. Nothing runs when the module is loaded.

import { button, el, mount, notice } from '../../dom.js';
import { w } from '../../i18n.js';
import { ENGINE_IDS, Field, canChange, confirmChange, engineBadge, engineStates, fingerprintView, hashOf, isFingerprint, kv, modeBadge, panelWith, row, runningNotice, setBusy, textInput, working } from '../../parts.js';
import { CHECKS } from '../records.js';
import { RuleDraft, heldRuleDraft, holdRuleDraft, startProblem } from './draft.js';
import { ruleProblem } from './candidates.js';

/** The first and the last number that a rule of an exclusion gets, which is also the number in the name of its file. */
export const NUMBER_FIRST = 4001001;
export const NUMBER_LAST = 4001999;

const isText = (value) => typeof value === 'string';

/** The name of the file of an exclusion, and the number in it. */
const FILE = /^rules\/fp-([1-9][0-9]{6})\.conf$/;

/**
 * Whether `host` is a `Host` that an exclusion names: letters, digits, `-` and `.`, no empty label and no `.` at the end,
 * and a port, if there is one, of 1 to 65535 without a leading zero; 1 to 253 bytes in all. The case is kept as it was
 * written, for the exclusion holds for that text only.
 */
export function hostOk(host) {
  if (!isText(host) || host.length < 1 || host.length > 253 || !/^[A-Za-z0-9.:-]+$/.test(host)) return false;
  const colon = host.indexOf(':');
  const name = colon < 0 ? host : host.slice(0, colon);
  if (colon >= 0) {
    const port = host.slice(colon + 1);
    if (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) return false;
  }
  return name.split('.').every((label) => /^[A-Za-z0-9-]+$/.test(label));
}

/**
 * Whether `path` is a path that an exclusion names: it starts with `/`, is 1 to 255 bytes, and holds only letters, digits and
 * `/ - _ . ~`, so no `%`, `;`, `\`, quote or space, and no `//` and no segment that is `.` or `..`. It is as narrow as what
 * the proxy takes for a path of a route, or narrower. The case is kept. A `/` at the end is part of it.
 */
export function pathOk(path) {
  return isText(path) && path.length <= 255 && /^\/[A-Za-z0-9_.~/-]*$/.test(path) && !path.includes('//') && !path.split('/').some((part) => part === '.' || part === '..');
}

/** Whether `method` is a method that an exclusion names: 1 to 32 capital letters, and not `CONNECT`. */
export function methodOk(method) {
  return isText(method) && /^[A-Z]{1,32}$/.test(method) && method !== 'CONNECT';
}

/**
 * Whether `name` is the name of an argument that an exclusion names: letters, digits, `_` and `-`, starting with a letter or
 * `_`, and `.` between names (`json.order.name` is a member of a JSON body); 1 to 128 characters, with no `.` at the start or
 * the end and none after another. The case is kept as it was written. This is the one place that says what a name is.
 */
export function argOk(name) {
  return isText(name) && name.length >= 1 && name.length <= 128 && /^[A-Za-z_][A-Za-z0-9_-]*([.][A-Za-z0-9_-]+)*$/.test(name);
}

/**
 * Why no exclusion can be made from `candidate` (a row of `candidatesOf`) by a user of `role`, or null when one can. The
 * rest of the codes: `role` (only an operator makes one), `engine` (the record names no engine that there is), `upgrade`
 * (the request had an `Upgrade` header, and an exclusion is only for requests without one: see `exclusionText`), `unknown`
 * (the generation that the rules store has chosen for the engine is not known: `current` is its fingerprint), `generation`
 * (the record is of another generation than the chosen one), `rule` (see `ruleProblem`), `cut` (the record holds the host,
 * the path or the method in part), `request` (no request number to name the record by), `host`, `path` and `method` (not
 * of the forms above, or the request had no host).
 */
export function tuneProblem({ role, candidate, current }) {
  if (!canChange(role)) return 'role';
  if (!ENGINE_IDS.includes(candidate?.engine)) return 'engine';
  if (candidate.upgrade) return 'upgrade';
  if (!isFingerprint(current)) return 'unknown';
  if (candidate.generation !== current.slice(0, 16)) return 'generation';
  if (ruleProblem(candidate.rule) !== null) return 'rule';
  if (!Array.isArray(candidate.cut) || candidate.cut.length > 0) return 'cut';
  if (!isText(candidate.latestId) || !CHECKS.id(candidate.latestId)) return 'request';
  if (!hostOk(candidate.host)) return 'host';
  if (!pathOk(candidate.path)) return 'path';
  if (!methodOk(candidate.method)) return 'method';
  return null;
}

/** The name of the file of the exclusion that has the number `number`. */
export const fileName = (number) => `fp-${number}.conf`;

/**
 * The smallest number from `NUMBER_FIRST` to `NUMBER_LAST` that no file `rules/fp-<number>.conf` of `paths` (the paths of
 * the rule files of a generation or of a draft, the ones that are taken out too) has, or null when all are taken. A file
 * of another name does not take a number: if a rule has the number all the same, the trial of the files says so.
 */
export function nextNumber(paths) {
  const taken = new Set();
  for (const path of Array.isArray(paths) ? paths : []) {
    const found = isText(path) ? FILE.exec(path) : null;
    if (found !== null) taken.add(Number(found[1]));
  }
  for (let number = NUMBER_FIRST; number <= NUMBER_LAST; number += 1) if (!taken.has(number)) return number;
  return null;
}

const DAY = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$/;

/** The day of `date` in UTC as `YYYY-MM-DD`. */
export const dayOf = (date) => date.toISOString().slice(0, 10);

/**
 * The file of an exclusion: `{ ok: true, name, text }`, or `{ ok: false, code }` with the first thing that is wrong:
 * `number` (not from `NUMBER_FIRST` to `NUMBER_LAST`), `rule` (see `ruleProblem`), `request` (not the form of a request
 * number), `day` (not `YYYY-MM-DD`), `host`, `path`, `method` or `arg` (not of the forms above). `arg` is null for the
 * rule as a whole; an `arg` that is not the name of an argument is refused, and it is not taken for the whole rule.
 *
 * The rule `number` matches only a request with this `host` (as the `Host` was written), this `method`, no `Upgrade`, and
 * the target that is this `path` and then the end or a `?`; it takes `rule` away for that request, or, with `arg`, only
 * what that rule looks for in the argument `arg`. The text is ASCII, with LF, and the last line has one.
 */
export function exclusionText({ number, rule, request, day, host, path, method, arg = null }) {
  if (!Number.isSafeInteger(number) || number < NUMBER_FIRST || number > NUMBER_LAST) return { ok: false, code: 'number' };
  if (ruleProblem(rule) !== null) return { ok: false, code: 'rule' };
  if (!isText(request) || !CHECKS.id(request)) return { ok: false, code: 'request' };
  if (!isText(day) || !DAY.test(day)) return { ok: false, code: 'day' };
  if (!hostOk(host)) return { ok: false, code: 'host' };
  if (!pathOk(path)) return { ok: false, code: 'path' };
  if (!methodOk(method)) return { ok: false, code: 'method' };
  if (arg !== null && !argOk(arg)) return { ok: false, code: 'arg' };
  const remove = arg === null ? `ctl:ruleRemoveById=${rule}` : `ctl:ruleRemoveTargetById=${rule};ARGS:${arg}`;
  const target = `^${path.replaceAll('.', '[.]')}([?]|$)`;
  const lines = [
    `# tukuyomi-core exclusion: rule ${rule}, request ${request}, ${day}`,
    `SecRule REQUEST_HEADERS:Host "@streq ${host}" "id:${number},phase:1,pass,nolog,t:none,chain"`,
    `SecRule REQUEST_METHOD "@streq ${method}" "t:none,chain"`,
    'SecRule &REQUEST_HEADERS:Upgrade "@eq 0" "t:none,chain"',
    `SecRule REQUEST_URI_RAW "@rx ${target}" "t:none,${remove}"`,
  ];
  return { ok: true, name: fileName(number), text: `${lines.join('\n')}\n` };
}

// ---- the panel ----

/**
 * Why an exclusion is not made, by the code of `tuneProblem`, or of `startProblem` for the generation it would be made from:
 * a sentence, or a list of sentences when what can be used is told in a sentence of its own (a table cell takes each one in a
 * line of its own, so that a long reason does not widen its column).
 */
export const PROBLEMS = {
  engine: () => w('fp.no.engine'),
  upgrade: () => w('fp.no.upgrade'),
  unknown: () => w('fp.no.unknown'),
  generation: () => w('fp.no.generation'),
  rule: () => w('fp.no.rule'),
  cut: () => w('fp.no.cut'),
  request: () => w('fp.no.request'),
  host: () => [w('fp.no.host'), w('fp.no.host_form')],
  path: () => [w('fp.no.path'), w('fp.no.path_form')],
  method: () => w('fp.no.method'),
  frame: () => w('redit.start.frame'),
  unreadable: () => w('redit.start.unreadable'),
};

/** The sentences of the reason with the code `code` (see `PROBLEMS`), always as a list. */
export const reasonsOf = (code) => [].concat(PROBLEMS[code]());

/** The sentences of the reason with the code `code` as the children of one notice: one after the other, with a space between. */
const reasonText = (code) => reasonsOf(code).flatMap((part, at) => (at === 0 ? [part] : [' ', part]));

/** The text of a request as the record has it, for a screen: the method, then the host and the path. */
export const requestText = (candidate) => `${candidate.method} ${candidate.host}${candidate.path}`.trim();

/** The address that shows the record of a request in the access log: only the record of the request, and not the one of a tunnel that has the same number. */
export const recordHash = (id) => hashOf('records', { query: { type: 'request', id } });

/**
 * What the preview says while there is no file to show, by the code of `exclusionText`: the name of an argument is wanted (what
 * a name is, is said at the field when the button is pressed), or no number is free, or the file cannot be made.
 */
function unmade(code) {
  if (code === 'arg') return w('fp.tune.wait');
  return code === 'number' ? w('fp.full') : w('fp.add_failed');
}

/** The revision of a draft that is held, or null. */
const revisionOf = (draft) => (draft === null ? null : draft.revision);

/**
 * The panel of one candidate: what the exclusion is for, what it covers, its text before it is added, and the button that
 * adds it to the draft of an edit. It reads the generation that the rules store has chosen for the engine, and reads
 * it again when the button is pressed, so that a draft of a generation that is not the chosen one is not made of what was
 * read a while ago. What is added is the file that was shown when the button was pressed: while it is added the choices of
 * the scope are off, and a file that comes out different is not added. `ctx` is the context of the screen, `layer` is where a
 * confirmation goes, and `onMoved()` is told when the chosen generation is no longer the one of the record. `node` is the
 * panel; `stop()` lets go of what is on its way.
 */
export class TunePanel {
  constructor(ctx, { candidate, layer, onClose, onMoved }) {
    this.ctx = ctx;
    this.candidate = candidate;
    this.layer = layer;
    this.onMoved = onMoved;
    this.alive = true;
    this.busy = false;
    /** What was read: `{ current, detail }`, or null. */
    this.ready = null;
    this.scope = el('select', { class: 'tc-select', name: 'scope' }, [el('option', { value: 'rule' }, w('fp.scope.rule')), el('option', { value: 'arg' }, w('fp.scope.arg'))]);
    this.scope.value = 'rule';
    this.argField = new Field(w('fp.tune.arg'), textInput({ name: 'arg', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' }), { hint: w('fp.tune.arg_hint') });
    this.scopeField = new Field(w('fp.tune.scope'), this.scope);
    this.scope.addEventListener('change', () => this.draw());
    this.argField.control.addEventListener('input', () => {
      this.argField.valid();
      this.draw();
    });
    this.running = el('div', { class: 'tc-stack', 'aria-live': 'polite' });
    this.notes = el('div', { class: 'tc-stack', 'aria-live': 'polite' });
    /** What the scope removes: the sentences of the scope that is chosen are shown, and for an argument the sentences that go with it, the one about the case of its name being that of the engine of the record. */
    this.ofRule = el('li', {}, w('fp.reach.rule'));
    /** A rule that the user added has a number outside the ones of the CRS; one that runs in phase 1 and is loaded before the file of the exclusion does not meet it. */
    this.ofOwn = el('li', {}, w('fp.reach.own'));
    this.ofOwn.hidden = candidate.rule >= 900000 && candidate.rule <= 999999;
    const caseOf = { coraza: w('fp.reach.case.coraza'), modsecurity: w('fp.reach.case.modsecurity') };
    this.ofArg = [el('li', {}, w('fp.reach.arg')), el('li', {}, w('fp.reach.arg_forms')), el('li', {}, w('fp.reach.arg_json')), el('li', {}, caseOf[candidate.engine]), el('li', {}, w('fp.reach.arg_none'))];
    this.preview = el('div', { class: 'tc-stack' });
    this.add = button('primary', w('fp.tune.add'), () => this.addToDraft());
    this.body = el('div', { class: 'tc-stack' });
    const { node, heading } = panelWith(w('fp.tune.title'), [button('small quiet', w('fp.tune.close'), onClose)], this.body);
    this.node = node;
    this.heading = heading;
    this.unwatch = working.watch(() => this.onWorking());
    mount(this.body, notice('info', w('fp.tune.loading')));
    this.load();
  }

  stop() {
    this.alive = false;
    this.unwatch();
  }

  /** A change of the rules starts or ends elsewhere: it is told, and nothing is added to the draft while it runs. */
  onWorking() {
    if (!this.alive) return;
    mount(this.running, runningNotice());
    this.syncBusy();
  }

  /** The button is off while a change of the rules runs and while an exclusion is added; the scope and the name of the argument are off while one is added. */
  syncBusy() {
    setBusy(this.add, this.busy || working.name !== null);
    setBusy(this.scope, this.busy);
    setBusy(this.argField.control, this.busy);
  }

  /**
   * The chosen generation of the engine of the candidate and its detail, from the API: `{ current, detail }`, or
   * `{ problem }` with the code that says why an exclusion cannot be made of it (`PROBLEMS`).
   */
  async read() {
    const { candidate, ctx } = this;
    const status = await ctx.api.call('GET', '/api/status');
    const current = engineStates(status).find((state) => state.engine === candidate.engine)?.current ?? null;
    const problem = tuneProblem({ role: ctx.user.role, candidate, current });
    if (problem !== null) return { problem };
    const detail = await ctx.api.call('GET', `/api/generations/${current}`);
    const start = startProblem(detail);
    if (start !== null) return { problem: start };
    if (detail.fingerprint !== current) return { problem: 'unreadable' };
    // The chosen generation can change between the two reads: a detail that says it is not the chosen one is of a generation that is no longer the one of the record.
    if (detail.current !== true) return { problem: 'generation' };
    return { current, detail };
  }

  async load() {
    let found = null;
    let error = null;
    try {
      found = await this.read();
    } catch (failure) {
      error = failure;
    }
    if (!this.alive) return;
    if (error !== null) {
      mount(this.body, notice('bad', w('fp.tune.read_failed'), ' ', this.ctx.describe(error)));
      return;
    }
    if (found.problem !== undefined) {
      mount(this.body, notice('warn', ...reasonText(found.problem)));
      return;
    }
    this.ready = found;
    this.drawAll();
  }

  /**
   * What `exclusionText` makes of the candidate, for the number that the draft of this generation, or else the generation,
   * has free: `{ ok: true, name, text }`, or `{ ok: false, code }` while the argument that is chosen has no name that fits.
   */
  made() {
    const held = heldRuleDraft();
    const rules = held !== null && held.base === this.ready.current ? held.rules.map((file) => file.path) : this.ready.detail.files.map((file) => file.path);
    return this.text(nextNumber(rules));
  }

  /** `exclusionText` of the candidate with `number`, for the scope that is chosen; only `rule` and `arg` are scopes. */
  text(number) {
    const { candidate } = this;
    const scope = this.scope.value;
    if (scope !== 'rule' && scope !== 'arg') return { ok: false, code: 'scope' };
    const arg = scope === 'arg' ? this.argField.control.value : null;
    return exclusionText({ number, rule: candidate.rule, request: candidate.latestId, day: dayOf(new Date()), host: candidate.host, path: candidate.path, method: candidate.method, arg });
  }

  /**
   * The name of the file of `draft` that has the exclusion that is shown, or null. Only a file whose text was read is looked
   * at, and not one that is taken out or one that is not loaded (it does not work). The first line, which names the request
   * and the day, is left out of the comparison.
   */
  duplicateIn(draft) {
    const body = (text) => text.slice(text.indexOf('\n') + 1);
    for (const file of draft.rules) {
      const found = file.removed || file.placement === 'off' || file.state !== 'text' ? null : FILE.exec(file.path);
      if (found === null) continue;
      const made = this.text(Number(found[1]));
      if (made.ok && body(made.text) === body(file.text)) return made.name;
    }
    return null;
  }

  drawAll() {
    const { candidate } = this;
    const section = (title, ...items) => el('div', { class: 'tc-stack' }, el('h3', {}, title), ...items);
    mount(
      this.body,
      this.running,
      kv(
        row(w('fp.tune.request'), el('span', { class: 'tc-mono' }, requestText(candidate))),
        row(w('fp.tune.where'), el('span', { class: 'tc-actions' }, engineBadge(candidate.engine), modeBadge(candidate.mode), fingerprintView(this.ready.current, { copy: false }))),
        row(w('fp.tune.source'), el('a', { class: 'tc-link tc-mono', href: recordHash(candidate.latestId) }, candidate.latestId)),
        row(w('fp.tune.decided'), el('span', { class: 'tc-mono' }, candidate.decided.join(', '))),
        row(w('fp.tune.cause'), el('span', { class: 'tc-mono' }, String(candidate.rule))),
      ),
      this.scopeField.node,
      this.argField.node,
      this.preview,
      section(w('fp.reach.title'), el('ul', { class: 'tc-list' }, el('li', {}, w('fp.reach.same')), el('li', {}, w('fp.reach.upgrade')), el('li', {}, w('fp.reach.listeners')))),
      section(w('fp.skip.title'), el('ul', { class: 'tc-list' }, this.ofRule, this.ofArg, this.ofOwn)),
      notice('warn', w('fp.reach.attack')),
      el('div', { class: 'tc-stack' }, this.notes, el('div', { class: 'tc-actions' }, this.add)),
      section(w('fp.next.title'), el('p', {}, w('fp.tune.next')), el('ol', { class: 'tc-list' }, el('li', {}, w('fp.next.save')), el('li', {}, w('fp.next.switch')), el('li', {}, w('fp.next.verify'))), el('p', { class: 'tc-muted tc-small' }, w('fp.next.undo'))),
    );
    this.draw();
    this.onWorking();
  }

  /** What depends on the choice of the scope: the field of the argument, the text, and the sentences that say what the scope removes. */
  draw() {
    const arg = this.scope.value === 'arg';
    this.argField.node.hidden = !arg;
    this.ofRule.hidden = arg;
    for (const item of this.ofArg) item.hidden = !arg;
    const made = this.made();
    if (!made.ok) {
      mount(this.preview, el('p', { class: 'tc-muted tc-small' }, unmade(made.code)));
      return;
    }
    mount(this.preview, el('p', { class: 'tc-muted tc-small' }, w('fp.tune.file', { name: made.name })), el('pre', { class: 'tc-raw' }, made.text));
  }

  /** Adds the file that is shown to the draft of an edit of the chosen generation, and opens the edit. */
  async addToDraft() {
    if (this.busy || this.ready === null || working.name !== null) return;
    if (this.scope.value === 'arg' && !argOk(this.argField.control.value)) {
      this.argField.invalid(w('fp.p.arg'));
      this.argField.control.focus();
      return;
    }
    mount(this.notes);
    const shown = this.made();
    if (!shown.ok) {
      mount(this.notes, notice('warn', unmade(shown.code)));
      return;
    }
    this.busy = true;
    this.syncBusy();
    try {
      await this.addNow(shown);
    } finally {
      this.busy = false;
      if (this.alive) this.syncBusy();
    }
  }

  /** Reads again, and adds `shown` (what `made` gave when the button was pressed) if what is read now agrees with it; the file is made once more, and is not added if it is not the one that was shown. */
  async addNow(shown) {
    const { ready } = this;
    // The draft that is held when the button is pressed. It is looked at again after the last wait, and nothing is added to another: a question or a read that was slow does not decide for a draft that changed under it.
    const held = heldRuleDraft();
    const seen = revisionOf(held);
    if (held !== null && held.base !== ready.current && held.changed) {
      // A draft of another generation that holds what is not saved is not given up without the question that starting an edit asks.
      const yes = await confirmChange(this.layer, { title: w('redit.replace_ask'), lines: [el('p', {}, w('redit.replace_what'))], confirm: w('redit.replace'), tone: 'danger' });
      if (!yes || !this.alive) return;
    }
    let fresh = null;
    try {
      fresh = await this.read();
    } catch (failure) {
      if (this.alive) mount(this.notes, notice('bad', w('fp.tune.read_failed'), ' ', this.ctx.describe(failure)));
      return;
    }
    if (!this.alive) return;
    // The generation is the one that the panel was opened for, all of its 64 digits and not the first 16 that the record has.
    if (fresh.problem === undefined && fresh.current !== ready.current) fresh = { problem: 'generation' };
    if (fresh.problem !== undefined) {
      // The generation that was chosen when the panel was opened is not the one of the record any more: nothing is added to a draft of the old one.
      mount(this.notes, notice('warn', ...(fresh.problem === 'generation' ? [w('fp.moved')] : reasonText(fresh.problem))));
      if (fresh.problem === 'generation') this.onMoved();
      return;
    }
    if (heldRuleDraft() !== held || revisionOf(held) !== seen) {
      this.changed();
      return;
    }
    const draft = held !== null && held.base === fresh.current ? held : new RuleDraft({ detail: fresh.detail, session: () => this.ctx.api.call('GET', '/api/session') });
    const number = nextNumber(draft.rules.map((file) => file.path));
    if (number === null) {
      mount(this.notes, notice('warn', w('fp.full')));
      return;
    }
    const made = this.text(number);
    if (!made.ok) {
      mount(this.notes, notice('bad', w('fp.add_failed')));
      return;
    }
    if (made.name !== shown.name || made.text !== shown.text) {
      this.changed();
      return;
    }
    const same = this.duplicateIn(draft);
    if (same !== null) {
      mount(this.notes, notice('warn', w('fp.duplicate', { name: same })));
      return;
    }
    // The draft that is held is replaced only when the file is in the new one: a file that cannot be added leaves the draft as it was.
    if (!draft.add({ name: made.name, placement: 'before', text: made.text }).ok) {
      mount(this.notes, notice('bad', w('fp.add_failed')));
      return;
    }
    if (heldRuleDraft() !== draft) holdRuleDraft(draft);
    this.ctx.navigate(hashOf('edit', { id: fresh.current }));
  }

  /** What was shown is not what would be added now: the display is made again from what is there, and the user presses the button again. */
  changed() {
    mount(this.notes, notice('warn', w('fp.changed')));
    this.draw();
  }
}
