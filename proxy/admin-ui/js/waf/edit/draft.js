// The draft of an edit of a rule generation: the files of the base generation that the user changes, adds, takes out,
// turns on and off, and the places they are loaded at, the routes that are not inspected, and the mode, and what has not
// been saved. There is one, kept here and only in the memory of this page: nothing of it goes to the storage of the
// browser, the address or the history (`forgetRuleDraft` gives it up with the sign-in). The draft holds the text that
// was typed, and `build` is the one place that makes the body of the request of it: what the user did not touch is not
// in the body, so that a file that was not changed keeps its content, its line ends and its place in the load order. The
// files that the user can load in a place are the rule files of the operator, `rules/<name>`; the files of the CRS are
// turned on and off, and the setup file of the CRS is edited. The order that the files are loaded in is the form that the
// API takes (`frameOf`): the setup file, the rule files before the CRS, the `.conf` files of the CRS in the order of
// their names, the rule files after the CRS. Nothing runs when the module is loaded.

import { ENGINE_IDS, isFingerprint } from '../../parts.js';
import { LIMITS, NAME, toBase64 } from '../import.js';
import { eolOf, toLf, withEol } from '../files.js';
import { routesOfRows } from '../route-rows.js';

export const CRS_SETUP = 'crs/crs-setup.conf';
const RULES = 'rules/';
const CRS_RULES = 'crs/rules/';

/**
 * The largest file that is edited in a text area, in bytes. A larger one is read and not changed. In Chrome a file of 2 MiB took
 * about 1 s to open in a text area and about 230 ms to show a character that was typed in it, a file of 1 MiB about 0.5 s and
 * 90 ms (the median of three runs).
 */
export const EDIT_MAX = 1024 * 1024;

// An edit of a draft that comes this long after the last request keeps the session alive: an edit is use.
const TOUCH_MS = 30_000;

// ---- the form of the load order ----

/** Whether `path` is a rule file of the operator: `rules/<name>`, one name. */
function isRule(path) {
  return path.startsWith(RULES) && path.length > RULES.length && !path.includes('/', RULES.length);
}

/** Whether `path` is a `.conf` file of the CRS: `crs/rules/<name>.conf`, one name. */
function isConf(path) {
  return path.startsWith(CRS_RULES) && path.endsWith('.conf') && !path.includes('/', CRS_RULES.length);
}

/**
 * The places of the files of `load` (an array of paths) when it has the form that the API takes: `crs/crs-setup.conf`
 * first if it is loaded, then the rule files before the CRS, then the `.conf` files of the CRS in the order of their
 * names, then the rule files after the CRS: `{ setup, before, confs, after }`. Null for any other form. Without a
 * `.conf` file of the CRS, all rule files are `before`.
 */
export function frameOf(load) {
  if (!Array.isArray(load) || !load.every((path) => typeof path === 'string')) return null;
  const frame = { setup: false, before: [], confs: [], after: [] };
  for (const [at, path] of load.entries()) {
    if (path === CRS_SETUP) {
      if (at !== 0) return null;
      frame.setup = true;
    } else if (isConf(path)) {
      if (frame.after.length > 0 || (frame.confs.length > 0 && frame.confs.at(-1) > path)) return null;
      frame.confs.push(path);
    } else if (isRule(path)) {
      (frame.confs.length === 0 ? frame.before : frame.after).push(path);
    } else {
      return null;
    }
  }
  return frame;
}

const plain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const count = (value) => Number.isSafeInteger(value) && value >= 0;

/**
 * Why a draft cannot be made of `detail`, the answer of `GET /api/generations/<fingerprint>`: `unreadable` (it is not
 * in the form that the API gives), `frame` (the load order of the generation does not have the form that an edit
 * keeps, as one made by hand may not), or null.
 */
export function startProblem(detail) {
  if (!plain(detail) || !isFingerprint(detail.fingerprint) || !['block', 'detect'].includes(detail.mode) || !ENGINE_IDS.includes(detail.engine)) return 'unreadable';
  const { files, load, routes } = detail;
  if (!Array.isArray(files) || !files.every((file) => plain(file) && typeof file.path === 'string' && count(file.size) && typeof file.sha256 === 'string')) return 'unreadable';
  if (!Array.isArray(load) || !load.every((path) => typeof path === 'string')) return 'unreadable';
  if (!Array.isArray(routes) || !routes.every((route) => plain(route) && typeof route.path === 'string' && (!Object.hasOwn(route, 'host') || typeof route.host === 'string'))) return 'unreadable';
  const paths = new Set(files.map((file) => file.path));
  if (paths.size !== files.length || !load.every((path) => paths.has(path))) return 'unreadable';
  return frameOf(load) === null ? 'frame' : null;
}

// ---- the files ----

/** The file of the base at the place `index` of its list. `placement` is `before`, `after` or `off` for a rule file. */
function baseFile(entry, index, placement) {
  return {
    path: entry.path,
    origin: 'base',
    index,
    size: entry.size,
    sha256: entry.sha256,
    placement,
    /** Where the base loads it (`placement` is where the draft does). */
    was: placement,
    removed: false,
    /** `unread` (the content is not here yet), `text` (UTF-8: `original` as the file has it, `plain` with LF only, `text` as it is now) or `bytes`. */
    state: 'unread',
    /** Why it cannot be edited: `large`, `nul` or `cr` (a CR that no LF follows). */
    lock: entry.size > EDIT_MAX ? 'large' : null,
    original: null,
    plain: null,
    text: null,
    eol: 'none',
    edited: false,
    bytes: null,
  };
}

/** The file that the user adds: typed (`original` is null) or taken from a file of the user's (`original` is its text, or `bytes` when it is not UTF-8). */
function newFile(path, placement, { text = '', original = null, bytes = null }) {
  const eol = original === null ? 'none' : eolOf(original);
  let lock = null;
  if (eol === 'cr') lock = 'cr';
  else if (original?.includes('\0')) lock = 'nul';
  else if (original !== null && new TextEncoder().encode(original).length > EDIT_MAX) lock = 'large';
  return {
    path,
    origin: 'new',
    index: -1,
    size: null,
    sha256: null,
    placement,
    was: null,
    removed: false,
    state: bytes === null ? 'text' : 'bytes',
    lock,
    original,
    plain: original === null ? null : toLf(original),
    text: bytes === null ? (original === null ? text : toLf(original)) : null,
    eol,
    edited: false,
    bytes,
  };
}

/** The bytes that the file is written with, or null when its content is not here (a file of the base that was not read). */
function bytesOf(file) {
  if (file.bytes !== null) return file.bytes;
  if (file.state !== 'text') return null;
  const text = file.edited || file.original === null ? withEol(file.text, file.eol) : file.original;
  return new TextEncoder().encode(text);
}

/** The rows `{ host, path }` that the routes of the generation make. */
function rowsOf(routes) {
  return routes.map((route) => ({ host: route.host ?? '', path: route.path }));
}

// ---- the draft ----

export class RuleDraft {
  #session;
  #touched;

  /** `detail` is what `startProblem` accepted; `session` asks the admin process for something, which keeps the session alive. */
  constructor({ detail, session = null }) {
    if (startProblem(detail) !== null) throw new RangeError('not a generation that an edit starts from');
    this.#session = session;
    this.#touched = Date.now();
    this.base = detail.fingerprint;
    this.engine = detail.engine;
    this.load = detail.load.slice();
    this.frame = frameOf(this.load);
    /** Whether the CRS is loaded, so that a rule file is loaded before it or after it (else the rule files are in one order). */
    this.split = this.frame.confs.length > 0;
    this.detectOnly = detail.mode === 'detect';
    this.wasDetectOnly = this.detectOnly;
    this.rows = rowsOf(detail.routes);
    this.wasRoutes = JSON.stringify(routesOfRows(this.rows).routes);
    this.wasRouteCount = routesOfRows(this.rows).routes.length;
    /** The rule files of the operator, in the order they are loaded in, the ones that are not loaded after them (a file that the user added comes last). */
    this.rules = [];
    /** The setup file of the CRS, if the generation has it. */
    this.setup = null;
    /** The `.conf` files of the CRS, in the order of their names. */
    this.confs = [];
    /** The files that are only read: the data files of the CRS, and any other. */
    this.others = [];
    const placed = new Map([...this.frame.before.map((path) => [path, 'before']), ...this.frame.after.map((path) => [path, 'after'])]);
    const loaded = new Set(this.load);
    const byPath = new Map();
    detail.files.forEach((entry, index) => {
      if (isRule(entry.path)) byPath.set(entry.path, baseFile(entry, index, placed.get(entry.path) ?? 'off'));
      else if (entry.path === CRS_SETUP) this.setup = baseFile(entry, index, null);
      else if (isConf(entry.path)) this.confs.push({ path: entry.path, size: entry.size, sha256: entry.sha256, index, enabled: loaded.has(entry.path), was: loaded.has(entry.path) });
      else this.others.push({ path: entry.path, size: entry.size, sha256: entry.sha256, index });
    });
    // The files that are loaded come in the order they are loaded in, and the others after them.
    for (const path of [...this.frame.before, ...this.frame.after]) this.rules.push(byPath.get(path));
    for (const file of byPath.values()) if (file.placement === 'off') this.rules.push(file);
    this.confs.sort((a, b) => (a.path < b.path ? -1 : 1));
    /** Grows with every change of the draft. */
    this.revision = 0;
    /** The request of the access log that the draft was made for, `{ host, method, path, arg }`, or null: what the screen starts the try of the draft with. Nothing that was pasted is kept here. */
    this.hint = null;
    /** The list of the files of the base, as the API gives it (the place of a file in it is what a read names it by), and the sizes by path. */
    this.files = detail.files.map((entry) => ({ path: entry.path, size: entry.size, sha256: entry.sha256 }));
    this.sizes = new Map(detail.files.map((entry) => [entry.path, entry.size]));
  }

  // ---- reading the files ----

  /** The file of the draft at `path` that is loaded or not loaded, as the screen shows it (a file of the base that was taken out is not, unless nothing replaces it). */
  file(path) {
    if (path === CRS_SETUP) return this.setup;
    return this.rules.find((file) => file.path === path && !file.removed) ?? null;
  }

  /** Whether the content of `file` may be changed here, once it is read: UTF-8 text with no NUL or lone CR, of at most `EDIT_MAX`. */
  canEdit(file) {
    return file.lock === null && file.state !== 'bytes' && (file.path === CRS_SETUP || isRule(file.path));
  }

  /** The content of a file of the base that was read: `reply` is the answer of the API for it. The file is not changed by this. */
  fill(path, reply) {
    const file = this.file(path) ?? this.rules.find((one) => one.path === path);
    if (file === null || file === undefined || file.state !== 'unread' || file.origin !== 'base') return;
    if (reply.encoding !== 'utf8') {
      file.state = 'bytes';
      return;
    }
    file.state = 'text';
    file.original = reply.data;
    file.plain = toLf(reply.data);
    file.text = file.plain;
    file.eol = eolOf(reply.data);
    if (file.eol === 'cr') file.lock = 'cr';
    else if (reply.data.includes('\0')) file.lock = 'nul';
  }

  /**
   * The text of the file at `path` as the base has it and as the draft has it, both with LF, for the difference of the
   * two: `{ before, after }`, where `before` is '' for a file the base does not have, `after` is '' for a file that is
   * taken out, and either is null when it is not known (a file that was not read, or that is not UTF-8 text).
   */
  versions(path) {
    const now = this.file(path);
    const base = path === CRS_SETUP ? this.setup : this.rules.find((file) => file.path === path && file.origin === 'base');
    const textOf = (file) => (file.state === 'text' ? file.text : null);
    return { before: base === null || base === undefined ? '' : base.plain, after: now === null ? '' : textOf(now) };
  }

  // ---- changing the draft ----

  /** The user changed something in the draft. */
  #edited() {
    this.revision += 1;
    this.#touch();
    guard();
  }

  /** An edit is use of the session, so it keeps the session alive: at most one request in `TOUCH_MS`. The answer is not looked at. */
  #touch() {
    if (this.#session === null) return;
    const now = Date.now();
    if (now - this.#touched < TOUCH_MS) return;
    this.#touched = now;
    this.#session().catch(() => {});
  }

  /** The user typed `text` (the value of the text area, with LF) in the file at `path`; false when the file cannot be edited. */
  write(path, text) {
    const file = this.file(path);
    if (file === null || file.state !== 'text' || !this.canEdit(file)) return false;
    file.text = text;
    file.edited = file.plain === null ? true : text !== file.plain;
    this.#edited();
    return true;
  }

  /** Puts the file at `path` back to what the base has. */
  revert(path) {
    const file = this.file(path);
    if (file === null || file.origin !== 'base' || file.plain === null) return;
    file.text = file.plain;
    file.edited = false;
    this.#edited();
  }

  /**
   * Adds a rule file (`name` as the form of an import names it, loaded `placement`) with the content `text` that was typed;
   * `original` is the text of a file that the user took from the computer, and `bytes` the bytes of one that is not UTF-8.
   * Gives `{ ok: true }` or `{ ok: false, code }`, `code` being `name` (not a name that a bundle holds) or `twice`. The
   * file may have the name of a file of the base that was taken out: it replaces that file.
   */
  add({ name, placement, text = '', original = null, bytes = null }) {
    if (!NAME.test(name)) return { ok: false, code: 'name' };
    const path = `${RULES}${name}`;
    if (this.file(path) !== null) return { ok: false, code: 'twice' };
    if (!this.placements().includes(placement)) return { ok: false, code: 'place' };
    this.rules.push(newFile(path, placement, { text, original, bytes }));
    this.#edited();
    return { ok: true };
  }

  /** The places that a rule file can be loaded at: before the CRS or after it when the CRS is loaded, else in the one order; or not loaded. */
  placements() {
    return this.split ? ['before', 'after', 'off'] : ['before', 'off'];
  }

  /** Loads the rule file at `path` in `placement` (it comes last of the files of that place). */
  place(path, placement) {
    const file = this.file(path);
    if (file === null || file === this.setup || file.placement === placement || !this.placements().includes(placement)) return false;
    file.placement = placement;
    this.rules.splice(this.rules.indexOf(file), 1);
    this.rules.push(file);
    this.#edited();
    return true;
  }

  /** Moves the rule file at `path` by `by` places among the files of its place (-1 is earlier); false at the end. */
  move(path, by) {
    const file = this.file(path);
    if (file === null || file === this.setup || file.placement === 'off') return false;
    const peers = this.rules.filter((one) => !one.removed && one.placement === file.placement);
    const other = peers[peers.indexOf(file) + by];
    if (other === undefined) return false;
    const [a, b] = [this.rules.indexOf(file), this.rules.indexOf(other)];
    [this.rules[a], this.rules[b]] = [this.rules[b], this.rules[a]];
    this.#edited();
    return true;
  }

  /** Takes the rule file at `path` out: a file of the base is marked (`restore` gives it back), one the user added is dropped. */
  remove(path) {
    const file = this.file(path);
    if (file === null || file === this.setup) return false;
    if (file.origin === 'new') this.rules.splice(this.rules.indexOf(file), 1);
    else file.removed = true;
    this.#edited();
    return true;
  }

  /** Gives back a file of the base that was taken out, unless the user added another one with its name. */
  restore(path) {
    const file = this.rules.find((one) => one.path === path && one.origin === 'base' && one.removed);
    if (file === undefined || this.file(path) !== null) return false;
    file.removed = false;
    this.#edited();
    return true;
  }

  /** Turns the `.conf` file of the CRS at `path` on or off; only when the CRS is loaded, for else there is no place for it. */
  toggle(path, enabled) {
    const conf = this.confs.find((one) => one.path === path);
    if (conf === undefined || !this.split || conf.enabled === enabled) return false;
    conf.enabled = enabled;
    this.#edited();
    return true;
  }

  /** The user changed the lines of the table of routes: `rows` are `{ host, path }` as typed. */
  setRows(rows) {
    this.rows = rows.map((row) => ({ host: row.host, path: row.path }));
    this.#edited();
  }

  /** The user chose a generation that only detects (`true`) or one that blocks. */
  setDetectOnly(detect) {
    if (this.detectOnly === detect) return;
    this.detectOnly = detect;
    this.#edited();
  }

  // ---- what the draft comes to ----

  /** The order that the files are loaded in, from the files that are in the draft (`active`): the form `frameOf` takes. */
  #order(active) {
    const order = this.frame.setup ? [CRS_SETUP] : [];
    order.push(...active.filter((file) => file.placement === 'before').map((file) => file.path));
    order.push(...this.confs.filter((conf) => conf.enabled).map((conf) => conf.path));
    order.push(...active.filter((file) => file.placement === 'after').map((file) => file.path));
    return order;
  }

  /** What the draft changes, without the work of making the body: the files to put and to remove, the order, the routes and the mode. */
  #plan() {
    const active = this.rules.filter((file) => !file.removed);
    const added = new Set(active.filter((file) => file.origin === 'new').map((file) => file.path));
    const remove = this.rules.filter((file) => file.origin === 'base' && file.removed && !added.has(file.path));
    const put = [this.setup, ...active].filter((file) => file !== null && (file.origin === 'new' || file.edited));
    const removed = new Set(remove.map((file) => file.path));
    const reference = this.load.filter((path) => !removed.has(path));
    const order = this.#order(active);
    const loadChanged = order.length !== reference.length || order.some((path, at) => path !== reference[at]);
    const { routes, missing } = routesOfRows(this.rows);
    const routesChanged = missing.length > 0 || JSON.stringify(routes) !== this.wasRoutes;
    return { active, put, remove, reference, order, loadChanged, routes, missing, routesChanged, modeChanged: this.detectOnly !== this.wasDetectOnly };
  }

  /** Whether a saving would change something: the draft is not what the base is. */
  get changed() {
    const plan = this.#plan();
    return plan.put.length > 0 || plan.remove.length > 0 || plan.loadChanged || plan.routesChanged || plan.modeChanged;
  }

  /**
   * The body of the request that makes the generation of the draft, or what is wrong: `{ faults }` (each `{ code, path?,
   * at? }`: `size`, `count`, `total`, `many`, `route`, `routes_many`, `ms_cr`, `ms_eol`, `unread`) or `{ body,
   * changes }`. What the user did not change is not in the body: a file that was not edited is not put, the order is
   * given when it is not the base's (without the files that are taken out), the routes and the mode when they are not
   * the base's. `changes` say what the body does, for a confirmation: `{ area: 'file', action: 'add' | 'remove' |
   * 'change', path, before, after }` (the sizes, null when there is none), `{ area: 'place', path, from, to }`,
   * `{ area: 'order' }`, `{ area: 'crs', path, enabled }`, `{ area: 'routes', before, after }`, `{ area: 'mode', to }`.
   */
  build() {
    const plan = this.#plan();
    const faults = [];
    const put = [];
    const sizes = new Map();
    for (const file of plan.put) {
      const bytes = bytesOf(file);
      // A file is put only when the user changed it or made it, so its content is here.
      if (bytes === null) throw new Error(`the file ${file.path} is put without its content`);
      if (bytes.length > LIMITS.file) faults.push({ code: 'size', path: file.path });
      sizes.set(file.path, bytes.length);
      put.push({ file, bytes });
    }
    // The files that the generation has when it is saved, with their sizes: those of the base that are not taken out,
    // and the files that are put (which may be in place of one of the base).
    const final = new Map(this.sizes);
    for (const file of plan.remove) final.delete(file.path);
    for (const [path, size] of sizes) final.set(path, size);
    const files = final.size;
    const total = [...final.values()].reduce((sum, size) => sum + size, 0);
    if (files > LIMITS.files) faults.push({ code: 'count' });
    if (total > LIMITS.total) faults.push({ code: 'total' });
    const sendLoad = plan.loadChanged;
    if (put.length > LIMITS.files || plan.remove.length > LIMITS.files || (sendLoad && plan.order.length > LIMITS.files)) faults.push({ code: 'many' });
    if (plan.routes.length > LIMITS.routes) faults.push({ code: 'routes_many' });
    for (const at of plan.missing) faults.push({ code: 'route', at });
    if (this.engine === 'modsecurity') faults.push(...this.#modsecurity(plan, put));
    if (faults.length > 0) return { faults };
    const body = { base: this.base };
    if (put.length > 0) body.put = put.map(({ file, bytes }) => ({ path: file.path, data: toBase64(bytes) }));
    if (plan.remove.length > 0) body.remove = plan.remove.map((file) => file.path);
    if (sendLoad) body.load = plan.order;
    if (plan.routesChanged) body.routes = plan.routes;
    if (plan.modeChanged) body.detect_only = this.detectOnly;
    return { body, changes: this.#changes(plan, put, sizes) };
  }

  /** The faults of the files that ModSecurity does not take: a rule file that has a CR, or does not end with a line end. They are the files that are put and loaded, and the files that are loaded now and were not (a file that has to be read first is a fault `unread`). */
  #modsecurity(plan, put) {
    const faults = [];
    const loaded = new Set(plan.order);
    const before = new Set(this.load);
    const bytesFor = new Map(put.map(({ file, bytes }) => [file.path, bytes]));
    for (const file of [...(this.setup !== null && this.frame.setup ? [this.setup] : []), ...plan.active]) {
      if (!loaded.has(file.path) || (before.has(file.path) && !bytesFor.has(file.path))) continue;
      const bytes = bytesFor.get(file.path) ?? bytesOf(file);
      // A file that is not UTF-8 text has no content here, and the API says what it thinks of it.
      if (bytes === null) {
        if (file.state === 'unread') faults.push({ code: 'unread', path: file.path });
      } else if (bytes.includes(13)) faults.push({ code: 'ms_cr', path: file.path });
      else if (bytes.length > 0 && bytes.at(-1) !== 10) faults.push({ code: 'ms_eol', path: file.path });
    }
    return faults;
  }

  /** What the body does, line by line, for a confirmation. */
  #changes(plan, put, sizes) {
    const changes = [];
    const was = new Map(this.rules.concat(this.setup ?? []).filter((file) => file.origin === 'base').map((file) => [file.path, file]));
    for (const { file } of put) {
      const base = was.get(file.path);
      changes.push({ area: 'file', action: base === undefined ? 'add' : 'change', path: file.path, before: base?.size ?? null, after: sizes.get(file.path) });
    }
    for (const file of plan.remove) changes.push({ area: 'file', action: 'remove', path: file.path, before: file.size, after: null });
    for (const file of plan.active) if (file.origin === 'base' && file.placement !== file.was) changes.push({ area: 'place', path: file.path, from: file.was, to: file.placement });
    for (const conf of this.confs) if (conf.enabled !== conf.was) changes.push({ area: 'crs', path: conf.path, enabled: conf.enabled });
    // The files that stay where they were loaded can still change places among themselves.
    const stable = new Set(plan.active.filter((file) => file.origin === 'base' && file.placement === file.was && file.was !== 'off').map((file) => file.path));
    const inOrder = (paths) => paths.filter((path) => stable.has(path));
    const [now, then] = [inOrder(plan.order), inOrder(plan.reference)];
    if (now.some((path, at) => path !== then[at])) changes.push({ area: 'order' });
    if (plan.routesChanged) changes.push({ area: 'routes', before: this.wasRouteCount, after: plan.routes.length });
    if (plan.modeChanged) changes.push({ area: 'mode', to: this.detectOnly ? 'detect' : 'block' });
    return changes;
  }
}

// ---- the one draft of the page ----

let held = null;

function onLeave(event) {
  event.preventDefault();
  event.returnValue = '';
}

let guarding = false;

/** The browser asks before the page goes away, while the draft holds what is not saved. */
function guard() {
  const on = held !== null && held.changed;
  if (on === guarding) return;
  guarding = on;
  if (on) globalThis.addEventListener('beforeunload', onLeave);
  else globalThis.removeEventListener('beforeunload', onLeave);
}

/** The draft of the page, or null. */
export function heldRuleDraft() {
  return held;
}

export function holdRuleDraft(draft) {
  held = draft;
  guard();
}

/** Gives the draft up; true when it held what was not saved. */
export function forgetRuleDraft() {
  const unsaved = held !== null && held.changed;
  held = null;
  guard();
  return unsaved;
}
