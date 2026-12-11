// The content of the files of a rule generation on the screens: how it is read, how it is shown, and the line ends
// of a text. A file is read through `GET /api/generations/<fingerprint>/file?index=<n>` (an operator and above may), by
// its place in the list of files of the generation, one at a time, and the answer is checked against the line of that
// list before it is used. A text is shown as it is: its lines in one element and their numbers in another, both as one
// text node, so that nothing the file holds becomes markup; a file that is not UTF-8 text is not shown. The line ends
// of a text are told by `eolOf`, so that a file that the user did not change is not written again with other ones.
// Nothing runs when the module is loaded.

import { ApiError } from '../api.js';
import { button, el, mount } from '../dom.js';
import { lazy, t, w } from '../i18n.js';
import { bytesText, fingerprintView, isFingerprint, kv, row } from '../parts.js';

/** The longest text that is shown at first, in characters: a longer one is cut at the end of a line, and shown whole when the user asks. */
const SHOW_MAX = 512 * 1024;

// ---- line ends ----

/**
 * The line ends of `text`: `cr` (a CR that no LF follows), else `none` (no line end), `lf` (LF only), `crlf` (every LF
 * has a CR before it) or `mixed` (some have, some have not).
 */
export function eolOf(text) {
  if (/\r(?!\n)/.test(text)) return 'cr';
  const feeds = text.match(/\n/g)?.length ?? 0;
  if (feeds === 0) return 'none';
  const pairs = text.match(/\r\n/g)?.length ?? 0;
  if (pairs === 0) return 'lf';
  return pairs === feeds ? 'crlf' : 'mixed';
}

/** `text` with LF for every line end, which is what the value of a text area is. */
export function toLf(text) {
  return text.replaceAll('\r\n', '\n');
}

/** `text` (the value of a text area, with LF) written with the line ends `eol` of the file it came from: CRLF for a file that had CRLF only, else LF. */
export function withEol(text, eol) {
  const plain = toLf(text);
  return eol === 'crlf' ? plain.replaceAll('\n', '\r\n') : plain;
}

// ---- reading ----

/** What a read of a file ends in when the answer is not the file that the list of the generation names. */
class Mismatch extends Error {
  constructor() {
    super('the file is not the one of the list');
    this.name = 'Mismatch';
  }
}

/**
 * The reads of the files of one generation (`files` are the lines of its list: `{ path, size, sha256 }`). The files are
 * read one at a time, for the admin process has few seats, and a file is read once: the answer waits here for the
 * screen that asks again, until the reads are given up (`forget`), when the generation is closed or the sign-in ends,
 * for a file may hold what is not to stay.
 */
export class ContentReads {
  #api;
  #fingerprint;
  #files;
  #done = new Map();
  #queue = Promise.resolve();

  constructor(api, fingerprint, files) {
    if (!isFingerprint(fingerprint)) throw new RangeError('not a generation');
    this.#api = api;
    this.#fingerprint = fingerprint;
    this.#files = files;
  }

  /** The content of the `index`th file of the list, `{ path, size, sha256, encoding, data }`, or a rejection (an `ApiError`, or `Mismatch`). */
  read(index) {
    if (this.#done.has(index)) return this.#done.get(index);
    const run = this.#queue.then(() => this.#fetch(index));
    this.#queue = run.catch(() => {});
    this.#done.set(index, run);
    // A read that failed is made again when it is asked for again.
    run.catch(() => this.#done.delete(index));
    return run;
  }

  async #fetch(index) {
    const file = Number.isInteger(index) ? this.#files[index] : undefined;
    if (file === undefined) throw new Mismatch();
    const reply = await this.#api.call('GET', `/api/generations/${this.#fingerprint}/file?index=${index}`);
    const fits = reply.path === file.path && reply.size === file.size && reply.sha256 === file.sha256 && (reply.encoding === 'utf8' || reply.encoding === 'base64') && typeof reply.data === 'string';
    if (!fits) throw new Mismatch();
    return reply;
  }

  /** Gives up what was read. */
  forget() {
    this.#done.clear();
  }
}

// What the proxy in front of the admin process answers with nothing in it, by its status.
const NO_SENTENCE = {
  413: () => w('edit.proxy.too_large'),
  403: () => w('redit.proxy.refused'),
};

/**
 * The words for a failed request that reads or changes the rules: `Mismatch` says that the generation changed under the
 * read, an answer of the proxy in front with no sentence has the words of what it means for a request that changes the
 * rules (not for a read: the route that reads a file is inspected on purpose, so the reason of such an answer is not
 * known), and any other is told by `describe`. `change` is for a request that changes something (see `describe` in
 * `app.js`); `read` is for a read of a file.
 */
export function failureWords(error, describe, { change = false, read = false } = {}) {
  if (error instanceof Mismatch) return w('redit.file.mismatch');
  if (!read && error instanceof ApiError && error.sentence === '' && Object.hasOwn(NO_SENTENCE, error.status)) {
    const words = NO_SENTENCE[error.status]();
    return lazy(() => (error.request === '' ? words.text() : `${words} ${t('error.request', { id: error.request })}`));
  }
  return describe(error, { change });
}

// ---- showing ----

/** Where the first part of `text` ends: after the last line end within `max` characters, else at `max` (not between the two halves of a letter). */
function firstPart(text, max = SHOW_MAX) {
  if (text.length <= max) return text.length;
  const end = text.lastIndexOf('\n', max - 1);
  if (end > 0) return end + 1;
  const high = text.charCodeAt(max - 1);
  return high >= 0xd800 && high <= 0xdbff ? max - 1 : max;
}

/** The numbers of the lines of `text`, one on each line of a text node (a last line end does not start a line). */
function numbersOf(text) {
  const count = text === '' ? 0 : text.split('\n').length - (text.endsWith('\n') ? 1 : 0);
  return Array.from({ length: count }, (_, at) => String(at + 1)).join('\n');
}

/** The text and the numbers of its lines, as two elements that are drawn side by side and move together. */
function codeView(text, path) {
  return el(
    'div',
    { class: 'tc-code', tabindex: '0', role: 'region', 'aria-label': w('redit.file.content', { path }) },
    el('pre', { class: 'tc-code__no', 'aria-hidden': 'true' }, numbersOf(text)),
    el('pre', { class: 'tc-code__text' }, text),
  );
}

/**
 * The content of a file as the answer of the API gives it (`{ path, size, sha256, encoding, data }`). A text is shown
 * from its start, up to `SHOW_MAX` characters, and the rest comes with the button that says so; a file that is not
 * UTF-8 text is not shown, only its path, size and SHA-256.
 */
export function contentView(reply) {
  const head = el('p', { class: 'tc-mono' }, reply.path);
  if (reply.encoding !== 'utf8') {
    return el('div', { class: 'tc-stack' }, head, kv(row(w('col.size'), bytesText(reply.size)), row(w('col.sha256'), fingerprintView(reply.sha256, { copy: false }))), el('p', { class: 'tc-muted' }, w('redit.file.binary')));
  }
  const body = el('div', { class: 'tc-stack' });
  const draw = (all) => {
    const end = all ? reply.data.length : firstPart(reply.data);
    const part = reply.data.slice(0, end);
    const more = end < reply.data.length;
    const shown = more ? bytesText(new TextEncoder().encode(part).length) : '';
    const code = codeView(part, reply.path);
    mount(body, more ? el('p', { class: 'tc-muted tc-small' }, w('redit.file.cut', { shown, total: bytesText(reply.size) }), ' ', button('small', w('redit.file.all'), () => draw(true))) : null, code);
    // The button is gone with the rest of the text drawn, and the focus goes to the text.
    if (all) code.focus();
  };
  draw(false);
  return el('div', { class: 'tc-stack' }, head, body);
}
