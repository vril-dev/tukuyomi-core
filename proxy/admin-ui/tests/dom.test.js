import assert from 'node:assert/strict';
import { test } from 'node:test';

import { ApiError } from '../js/api.js';
import { bindAttribute, el, mount, retranslate, safeUrl, setText } from '../js/dom.js';
import { lazy, setLanguage, w } from '../js/i18n.js';
import { ENGINE_IDS, forgetWorking, outcomeView, perform, working } from '../js/parts.js';
import { draftFromVersion, forgetDraft, heldDraft } from '../js/managed/edit/draft.js';
import { screens as generationScreens } from '../js/waf/generations.js';
import { screens as candidateScreens } from '../js/waf/edit/candidate-screen.js';
import { screens as editScreens } from '../js/waf/edit/edit.js';
import { CRS_SETUP, RuleDraft, forgetRuleDraft, heldRuleDraft, holdRuleDraft } from '../js/waf/edit/draft.js';
import { stateOf as notificationStateOf } from '../js/waf/notifications.js';
import { stateOf as reputationStateOf } from '../js/waf/reputation/reputation.js';
import { screens as wafScreens } from '../js/waf/waf.js';
import { screens as importScreens } from '../js/waf/import.js';
import { jobResult } from '../js/managed/job.js';
import { detectNotice } from '../js/managed/edit/bar.js';
import { removalView, screens as managedScreens } from '../js/managed/managed.js';
import { countsOf, defaultGroupView, diffRows } from '../js/managed/screen.js';
import { screens as searchScreens } from '../js/search/search.js';
import { valueTree } from '../js/managed/history.js';
import { drainLeaves, failsOf, healthOf, parseWeight, readOf, screens as upstreamScreens, stateOf } from '../js/upstreams/state.js';
import { describe as describeError, parseRoute, start } from '../js/app.js';

// `el` builds elements with the DOM of the page. A small stand-in is enough for what these tests look at: it keeps the
// tree, the attributes and the listeners, finds elements by a few selectors, and has the focus. Each
// test file runs in a process of its own, so this does not reach the other files.
class Node {
  constructor() {
    this.parent = null;
    this.children = [];
  }

  get childNodes() {
    return this.children;
  }

  get firstChild() {
    return this.children[0] ?? null;
  }

  get isConnected() {
    let node = this;
    while (node.parent !== null) node = node.parent;
    return node === globalThis.document;
  }

  get textContent() {
    return this.children.map((child) => child.textContent).join('');
  }

  append(...nodes) {
    for (const node of nodes) {
      node.parent?.children.splice(node.parent.children.indexOf(node), 1);
      node.parent = this;
      this.children.push(node);
    }
  }

  replaceChildren(...nodes) {
    for (const child of this.children) child.parent = null;
    this.children = [];
    this.append(...nodes);
  }

  remove() {
    this.parent?.children.splice(this.parent.children.indexOf(this), 1);
    this.parent = null;
  }

  contains(other) {
    for (let node = other; node !== null && node !== undefined; node = node.parent) if (node === this) return true;
    return false;
  }
}

class Text extends Node {
  constructor(data) {
    super();
    this.data = data;
  }

  get textContent() {
    return this.data;
  }
}

class Element extends Node {
  constructor(tag) {
    super();
    this.tag = tag;
    this.attributes = {};
    this.listeners = {};
    this.#value = '';
  }

  #value;

  // A box of text holds its lines as a browser does: a carriage return with or without a line feed is a line feed.
  get value() {
    return this.#value;
  }

  set value(next) {
    this.#value = this.tag === 'textarea' ? String(next).replace(/\r\n?/g, '\n') : next;
  }

  // These two are properties that the page reads and sets, and attributes that a button or an element is made with.
  get disabled() {
    return this.attributes.disabled !== undefined;
  }

  set disabled(value) {
    if (value) this.attributes.disabled = '';
    else delete this.attributes.disabled;
  }

  get hidden() {
    return this.attributes.hidden !== undefined;
  }

  set hidden(value) {
    if (value) this.attributes.hidden = '';
    else delete this.attributes.hidden;
  }

  get className() {
    return this.attributes.class ?? '';
  }

  set className(value) {
    this.attributes.class = value;
  }

  get textContent() {
    return this.children.map((child) => child.textContent).join('');
  }

  set textContent(value) {
    this.replaceChildren(new Text(String(value)));
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  getAttribute(name) {
    return this.attributes[name] ?? null;
  }

  removeAttribute(name) {
    delete this.attributes[name];
  }

  addEventListener(type, handler) {
    (this.listeners[type] ??= []).push(handler);
  }

  dispatch(type, event = {}) {
    for (const handler of this.listeners[type] ?? []) handler({ type, target: this, preventDefault() {}, ...event });
  }

  focus() {
    globalThis.document.activeElement = this;
  }

  // A dialog opened by `confirmChange` or `openDialog`: it closes with the value of the button that closed it.
  showModal() {
    this.open = true;
  }

  close(value = '') {
    this.returnValue = value;
    this.open = false;
    this.dispatch('close');
  }

  matches(selector) {
    const attribute = /^\[([\w-]+)(?:="([^"]*)")?\]$/.exec(selector);
    if (attribute !== null) return this.getAttribute(attribute[1]) !== null && (attribute[2] === undefined || this.getAttribute(attribute[1]) === attribute[2]);
    return this.tag === selector;
  }

  querySelectorAll(selector) {
    const found = [];
    const walk = (node) => {
      for (const child of node.children) {
        if (child instanceof Element) {
          if (child.matches(selector)) found.push(child);
          walk(child);
        }
      }
    };
    walk(this);
    return found;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

/** Starts the fake page: an empty document with the stand-ins in place. */
function fakePage() {
  const document = new Node();
  document.documentElement = new Element('html');
  document.documentElement.dataset = {};
  document.body = new Element('body');
  document.append(document.body);
  document.activeElement = document.body;
  document.addEventListener = () => {};
  document.removeEventListener = () => {};
  document.createElement = (tag) => new Element(tag);
  document.createElementNS = (space, tag) => new Element(tag);
  document.createTextNode = (data) => new Text(data);
  globalThis.Node = Node;
  globalThis.document = document;
  return document;
}

const document = fakePage();

test('a URL may name a part of this page or a file next to the scripts, and nothing else', () => {
  const file = new URL('../js/app.js', import.meta.url).href;
  for (const value of ['#/overview', '#', file]) assert.equal(safeUrl(value), true, value);
  for (const value of [
    'javascript:alert(1)',
    ' javascript:alert(1)',
    'JaVaScRiPt:alert(1)',
    '//host/ui/app.js',
    'https://host/ui/app.js',
    'data:text/html,x',
    '/api/logout',
    '/ui/app.js',
    '',
    null,
    undefined,
  ]) {
    assert.equal(safeUrl(value), false, String(value));
  }
});

test('an element refuses a javascript: URL, an attribute that starts with on, style and srcdoc', () => {
  for (const [tag, attributes] of [
    ['a', { href: 'javascript:alert(1)' }],
    ['a', { HREF: 'JavaScript:alert(1)' }],
    ['a', { href: '//host/x' }],
    ['img', { src: 'https://host/x.png' }],
    ['form', { action: 'javascript:alert(1)' }],
    ['button', { formaction: 'javascript:alert(1)' }],
    ['a', { onclick: 'alert(1)' }],
    ['a', { OnClick: 'alert(1)' }],
    ['img', { onerror: 'alert(1)' }],
    ['div', { style: 'color: red' }],
    ['div', { STYLE: 'color: red' }],
    ['iframe', { srcdoc: '<p>x</p>' }],
  ]) {
    assert.throws(() => el(tag, attributes), /not allowed/, JSON.stringify(attributes));
  }
  // An element that `el` did not make is bound to words under the same refusals.
  for (const name of ['onclick', 'style', 'href', 'srcdoc']) assert.throws(() => bindAttribute(el('a'), name, w('table.prev')), /not allowed/, name);
  // The attributes of the page itself pass, and the listeners go in through `on`.
  const link = el('a', { href: '#/overview', class: 'nav', 'aria-label': 'x', hidden: true, on: { click: () => {} } });
  assert.deepEqual(link.attributes, { href: '#/overview', class: 'nav', 'aria-label': 'x', hidden: '' });
});

test('a string given to an element is text and never markup', () => {
  const text = '<img src=x onerror=alert(1)>';
  const node = el('p', {}, text, 7, null, [false, 'b']);
  assert.deepEqual(node.children.map((child) => child.data), [text, '7', 'b']);
  assert.equal(node.children.length, 3);
});

test('words follow the language where they stand, and what was typed stays', () => {
  setLanguage('en');
  const input = el('input', { 'aria-label': w('table.filter') });
  input.value = 'typed text';
  const box = el('div', {}, el('p', {}, w('table.prev')), input, el('p', {}, w('table.count', { n: 7 })));
  document.body.append(box);
  assert.deepEqual([box.children[0].textContent, input.getAttribute('aria-label'), box.children[2].textContent], ['Previous', 'Filter this table', 'Rows: 7']);
  setLanguage('ja');
  retranslate();
  assert.deepEqual([box.children[0].textContent, input.getAttribute('aria-label'), box.children[2].textContent], ['前へ', '表の中を絞り込む', '7 件']);
  // The same elements are in place, with the text the user typed.
  assert.equal(box.children[1], input);
  assert.equal(input.value, 'typed text');
  // Words that were put in the place of other words are not worked out any more where they were taken away.
  const label = el('p', {}, w('table.next'));
  setText(label, w('table.prev'));
  mount(box, label);
  setLanguage('en');
  retranslate();
  assert.equal(label.textContent, 'Previous');
  setLanguage('en');
});

const press = (node) => node.dispatch('click');
const wait = () => new Promise((resolve) => setTimeout(resolve, 0));

const FP = 'a'.repeat(64);
const OTHER = 'b'.repeat(64);

/**
 * An answer of `GET /api/status` of this version. `chosen` and `rollback` are what the rules store says, by engine;
 * `running` is the generation that the proxy serves for each engine that it runs (`null`: a proxy that does not report
 * its engines); `proxy` is `null` for a proxy that cannot be reached, or what it says besides.
 */
function statusOf({ chosen = {}, rollback = {}, running = {}, proxy = {}, name = 'coraza' }) {
  const engines = ENGINE_IDS.map((engine) => ({ engine, current: chosen[engine] ?? null, rollback_to: rollback[engine] ?? null }));
  const ran = running === null ? null : Object.entries(running).map(([engine, generation]) => ({ engine, generation, mode: 'block', phase: 'ready' }));
  const base = { generation: FP, mode: 'block', engine: name, phase: 'ready', switching: false, ready: true, engines: ran };
  return { current: chosen[name] ?? null, reachable: proxy !== null, rollback_to: rollback[name] ?? null, default_engine: name, engines, proxy: proxy === null ? null : { ...base, ...proxy }, crs: { available: false, files: [] } };
}

test('the overview shows the numbers of the proxy, and a dash where the proxy gave none, with the reason said once', () => {
  setLanguage('en');
  const mountOverview = wafScreens[0].mount;
  const shown = (proxy) => {
    const data = statusOf({ chosen: { coraza: FP }, running: { coraza: FP }, proxy });
    const root = document.createElement('main');
    document.body.append(root);
    const api = { call: async () => ({ managed: false }) };
    mountOverview({ status: () => ({ data, error: null, at: new Date(0), busy: false }), onStatus: () => () => {}, refreshStatus() {}, describe: String, api }, root);
    return root.textContent;
  };
  const full = shown({ phase: 'ready', mode: 'block', engine: 'coraza', switching: false, generation: FP, uptime_ms: 3_700_000, requests: 12408, blocked: 31, policy_refused: 6, upstream_failures: 0, config: OTHER, config_reloads: { replaced: 3, refused: 1 } });
  for (const text of ['12,408', 'Up for 1 h 1 min', 'Refused 1', `${OTHER.slice(0, 12)}…`]) assert.equal(full.includes(text), true, text);
  assert.equal(full.includes('Unavailable'), false);
  const times = (text, part) => text.split(part).length - 1;
  // An old proxy gives none of the numbers; a number that is 0 is a number and is not confused with a missing one.
  const old = shown({ phase: 'ready', mode: 'block', engine: 'coraza', switching: false, generation: FP, requests: null, blocked: 0 });
  assert.equal(times(old, 'This proxy does not report the overview numbers shown as —.'), 1);
  assert.equal(old.includes('—'), true);
  const away = shown(null);
  assert.equal(times(away, 'The proxy cannot be reached.'), 1);
  assert.equal(times(away, 'Unavailable'), 6);
});

/** The overview with a fake API: `answers` give what `GET /api/notifications` answers, in turn (a function answers by its result, a thrown error is a refusal), and `asked` counts the reads. The state of the proxy could not be read. */
function notificationOverview(answers) {
  const asked = [];
  const api = {
    async call(method, path) {
      // The card of the IP reputation is not what these tests look at: its store is not configured.
      if (path === '/api/reputation') return { configured: false };
      if (path !== '/api/notifications') return { managed: false };
      asked.push(method);
      const answer = answers[Math.min(asked.length, answers.length) - 1];
      if (answer instanceof Error) throw answer;
      return typeof answer === 'function' ? answer() : answer;
    },
  };
  const root = document.createElement('main');
  document.body.append(root);
  const status = () => ({ data: null, error: new Error('no status'), at: null, busy: false });
  const mounted = wafScreens[0].mount({ status, onStatus: () => () => {}, refreshStatus() {}, describe: String, api }, root);
  return { root, asked, mounted };
}

const NOTIFICATIONS = { configured: true, phase: 'running', updated_at_ms: 1_800_000_000_000, status: 'normal', inspector: 'up', refusals: 'active', last_at_ms: 1_799_999_995_000, last_result: 'success', waiting: 2, failed: 3, dropped: 1000 };

test('the card of the notifications on the overview tells each state of the process without the state of the proxy, shows no value that it does not know, and is one line when they are not configured', async () => {
  setLanguage('en');
  const shown = async (answer) => {
    const { root, mounted } = notificationOverview([answer]);
    await wait();
    await wait();
    mounted.stop();
    return root;
  };
  const panels = (root) => root.querySelectorAll('section').filter((item) => item.querySelector('h2')?.textContent === 'Notifications');
  // A process that runs, with the proxy's own state unread: the card is there, with each value in words and each number as a number.
  const running = await shown(NOTIFICATIONS);
  assert.equal(panels(running).length, 1);
  for (const text of ['Running', 'Observing', 'High (active or more)', 'Sent', '1,000', 'tukuyomi-proxy notify test <config>', 'absolute path of the configuration file', 'rules blocked']) assert.equal(running.textContent.includes(text), true, text);
  assert.equal(running.textContent.includes('no status'), true);
  assert.equal(running.textContent.includes('values below are those from when it stopped'), false);
  // Stopping and stopped carry the values of the file as well; not confirmed and not updating carry none, and not updating shows only the last update.
  assert.equal((await shown({ ...NOTIFICATIONS, phase: 'stopping' })).textContent.includes('Stopping'), true);
  // A stopped process says that its values are those of the time it stopped; an inspector that is down is unavailable, and not told as stopped.
  const stopped = (await shown({ ...NOTIFICATIONS, phase: 'stopped', inspector: 'down', waiting: 0 })).textContent;
  assert.deepEqual(['Stopped', 'values below are those from when it stopped', 'Unavailable', 'Observing'].map((text) => stopped.includes(text)), [true, true, true, true]);
  const unconfirmed = (await shown({ configured: true, phase: 'unconfirmed' })).textContent;
  assert.deepEqual(['Not confirmed', 'has not written its state yet', 'Observing'].map((text) => unconfirmed.includes(text)), [true, true, false]);
  const stale = (await shown({ configured: true, phase: 'stale', updated_at_ms: NOTIFICATIONS.updated_at_ms })).textContent;
  assert.deepEqual(['Not updating', 'Last update', 'Observing', 'Waiting', 'Sent'].map((text) => stale.includes(text)), [true, true, false, false, false]);
  // Not configured is a line of words: no panel, no badge, and no way to try.
  const none = await shown({ configured: false });
  assert.deepEqual([panels(none).length, none.textContent.includes('Notifications are not configured.'), none.textContent.includes('notify test')], [0, true, false]);
  // What cannot be read is told as such, and nothing of an earlier answer stays: a refusal, a failure and an answer that is none of ours.
  for (const answer of [new ApiError('unavailable', 503, 'unavailable', {}), new Error('closed'), { managed: false }, { configured: 'yes' }, { configured: true, phase: 'paused' }, [], null]) {
    const root = await shown(answer);
    assert.deepEqual([panels(root).length, root.textContent.includes('Cannot be read'), root.textContent.includes('notify test')], [1, true, false], String(answer?.message ?? JSON.stringify(answer)));
  }
  // A word that is not known, and a number that is not one, are dashes; the time and the result of the last delivery come together.
  const odd = notificationStateOf({ ...NOTIFICATIONS, updated_at_ms: 'x', status: 'weird', inspector: 1, refusals: null, last_at_ms: 5, last_result: 'nope', waiting: 33, failed: -1, dropped: 1.5 });
  assert.deepEqual(odd, { kind: 'running', at: null, observation: null, inspector: null, refusals: null, last: null, waiting: null, failed: null, dropped: null });
  assert.equal(notificationStateOf({ ...NOTIFICATIONS, last_result: undefined }).last, null);
  // The inspector and the refusals are told only with an observation that is normal: with any other they are dashes, whatever the answer holds.
  for (const status of ['starting', 'stopping', 'unreadable']) {
    const other = notificationStateOf({ ...NOTIFICATIONS, status, inspector: 'up', refusals: 'quiet' });
    assert.deepEqual([other.observation, other.inspector, other.refusals], [status, null, null], status);
  }
  assert.deepEqual([notificationStateOf(NOTIFICATIONS).inspector, notificationStateOf(NOTIFICATIONS).refusals], ['up', 'active']);
  // A time that a date cannot hold is not shown as a number.
  assert.deepEqual([notificationStateOf({ ...NOTIFICATIONS, updated_at_ms: 9e15 }).at, notificationStateOf({ configured: true, phase: 'stale', updated_at_ms: 0 }).at], [null, null]);
  assert.deepEqual(notificationStateOf({ ...NOTIFICATIONS, waiting: 32 }).waiting, 32);
  const text = (await shown({ ...NOTIFICATIONS, updated_at_ms: 'x', status: 'weird', inspector: 1, refusals: null, last_at_ms: 5, last_result: 'nope', waiting: 33, failed: -1, dropped: 1.5 })).textContent;
  assert.deepEqual(['weird', 'nope', '33'].map((word) => text.includes(word)), [false, false, false]);
  assert.equal(text.split('—').length - 1 >= 8, true);
  // In Japanese the card says what it says in English.
  setLanguage('ja');
  const japanese = (await shown(NOTIFICATIONS)).textContent;
  for (const word of ['通知', '稼働中', '観測できています', '多い（active 以上）', '成功', '拒否数', 'tukuyomi-proxy notify test <config>', '設定ファイルの絶対パス']) assert.equal(japanese.includes(word), true, word);
  const japaneseStopped = (await shown({ ...NOTIFICATIONS, phase: 'stopped', inspector: 'down' })).textContent;
  for (const word of ['停止済み', '停止したときのもの', '利用できません']) assert.equal(japaneseStopped.includes(word), true, word);
  setLanguage('en');
});

test('the card of the notifications is read when the overview is opened and when it is read again, and an answer that came late is not shown', async () => {
  setLanguage('en');
  let release;
  const slow = () => new Promise((resolve) => {
    release = () => resolve({ ...NOTIFICATIONS, waiting: 7 });
  });
  const { root, asked, mounted } = notificationOverview([{ ...NOTIFICATIONS, waiting: 1 }, slow, { ...NOTIFICATIONS, waiting: 5 }]);
  await wait();
  assert.equal(asked.length, 1);
  const waitingOf = () => root.textContent.match(/Waiting(\d+)/)?.[1];
  assert.equal(waitingOf(), '1');
  // Read again twice: the answer of the first of the two comes after the second, and does not replace it.
  press(root.querySelectorAll('button').find((item) => item.textContent === 'Reload'));
  press(root.querySelectorAll('button').find((item) => item.textContent === 'Reload'));
  await wait();
  assert.equal(asked.length, 3);
  assert.equal(waitingOf(), '5');
  release();
  await wait();
  assert.equal(waitingOf(), '5');
  // A screen that was left shows nothing more.
  mounted.stop();
  const left = notificationOverview([{ ...NOTIFICATIONS, waiting: 9 }]);
  left.mounted.stop();
  await wait();
  assert.equal(left.root.textContent.includes('Notifications'), false);
});

/** The overview with a fake API: `answers` give what `GET /api/reputation` answers, in turn (a function answers by its result, a thrown error is a refusal), and `asked` counts the reads. The state of the proxy could not be read. */
function reputationOverview(answers) {
  const asked = [];
  const api = {
    async call(method, path) {
      if (path !== '/api/reputation') return { managed: false };
      asked.push(method);
      const answer = answers[Math.min(asked.length, answers.length) - 1];
      if (answer instanceof Error) throw answer;
      return typeof answer === 'function' ? answer() : answer;
    },
  };
  const root = document.createElement('main');
  document.body.append(root);
  const status = () => ({ data: null, error: new Error('no status'), at: null, busy: false });
  const mounted = wafScreens[0].mount({ status, onStatus: () => () => {}, refreshStatus() {}, describe: String, api }, root);
  return { root, asked, mounted };
}

const SELECTED = { sha256: FP, checked_at_ms: 1_800_000_000_000, age_ms: 3_600_000, stale: false, ipv4_ranges: 3421, ipv6_ranges: 18, allowed: 2 };
const LOADED = { enabled: true, applied: FP, age_ms: 3_600_000, stale: false };
const REPUTATION = { configured: true, current: SELECTED, proxy: LOADED };

test('the card of the IP reputation tells the list that is selected and the list that the proxy has loaded apart, warns of each way that the check refuses nothing, and is one line when the store is not configured', async () => {
  setLanguage('en');
  const shown = async (answer) => {
    const { root, mounted } = reputationOverview([answer]);
    await wait();
    await wait();
    mounted.stop();
    return root;
  };
  const panels = (root) => root.querySelectorAll('section').filter((item) => item.querySelector('h2')?.textContent === 'IP reputation');
  const textOf = async (answer) => (await shown(answer)).textContent;
  const has = (text, parts) => parts.map((part) => text.includes(part));
  // The list that is selected is the one that the proxy has loaded, and nothing is wrong: no warning, and the numbers of the list, the time and how long ago.
  const same = await shown(REPUTATION);
  assert.equal(panels(same).length, 1);
  assert.deepEqual(has(same.textContent, ['IP reputationEnabled', 'Selected list (SHA-256)', 'Loaded list (SHA-256)', 'Same as the selected list', '3,421', 'Selection last confirmed', '1 h 0 min ago', 'enables IP reputation globally or for at least one host', 'not the time the provider updated it']), [true, true, true, true, true, true, true, true, true]);
  // The last confirmation of the loaded list is told whenever a list is loaded, as the proxy and the store tell it at two moments: the same list, the same flag and another age is shown as it is.
  assert.equal(same.textContent.includes('Loaded list last confirmed'), true);
  const lateSame = await textOf({ ...REPUTATION, proxy: { ...LOADED, age_ms: 43_200_000 } });
  assert.deepEqual(has(lateSame, ['Loaded list last confirmed', '12 h 0 min ago', '1 h 0 min ago', 'Same as the selected list', 'Out of date', 'out of date']), [true, true, true, true, false, false]);
  assert.deepEqual(has(same.textContent, ['refuse any request', 'not been loaded', 'are different', 'no selected list', 'out of date', 'Out of date', 'cannot be confirmed']), [false, false, false, false, false, false, false]);
  // No list is selected or loaded: with the check on, nothing is refused and the card says so; with it off, it is only off.
  const empty = { configured: true, current: null, proxy: { enabled: true, applied: null, age_ms: null, stale: null } };
  assert.deepEqual(has(await textOf(empty), ['no reputation list is loaded', 'None selected', 'Not loaded']), [true, true, true]);
  const off = await textOf({ ...empty, proxy: { ...empty.proxy, enabled: false } });
  assert.deepEqual(has(off, ['IP reputationDisabled', 'IP reputation is disabled', 'no reputation list is loaded']), [true, true, false]);
  // A list that is selected and not loaded, a list that was loaded and is no longer selected, and a list other than the loaded one.
  const unloaded = await textOf({ ...REPUTATION, proxy: { enabled: true, applied: null, age_ms: null, stale: null } });
  assert.deepEqual(has(unloaded, ['no reputation list is loaded', 'has not been loaded yet', 'Not loaded', 'Same as the selected list']), [true, true, true, false]);
  const unloadedOff = await textOf({ ...REPUTATION, proxy: { enabled: false, applied: null, age_ms: null, stale: null } });
  assert.deepEqual(has(unloadedOff, ['no reputation list is loaded', 'has not been loaded yet', 'IP reputation is disabled']), [false, true, true]);
  const removed = await textOf({ configured: true, current: null, proxy: LOADED });
  assert.deepEqual(has(removed, ['has no selected list', 'The proxy still has a list loaded.', 'None selected', 'aaaaaaaaaaaa']), [true, true, true, true]);
  const differ = await textOf({ ...REPUTATION, proxy: { ...LOADED, applied: OTHER, age_ms: 9_000 } });
  assert.deepEqual(has(differ, ['are different', 'aaaaaaaaaaaa', 'bbbbbbbbbbbb', 'Loaded list last confirmed', '9 s ago', 'Same as the selected list']), [true, true, true, true, true, false]);
  // Old: the loaded list is told old in a notice and at its row, and the selected one at its row.
  const old = await textOf({ ...REPUTATION, current: { ...SELECTED, age_ms: 200_000_000, stale: true }, proxy: { ...LOADED, age_ms: 200_000_000, stale: true } });
  assert.deepEqual([old.includes('The loaded reputation list is out of date'), old.split('Out of date').length - 1], [true, 2]);
  const lagging = await textOf({ ...REPUTATION, proxy: { ...LOADED, age_ms: 200_000_000, stale: true } });
  assert.deepEqual([lagging.includes('The loaded reputation list is out of date'), lagging.split('Out of date').length - 1, lagging.includes('Loaded list last confirmed')], [true, 1, true]);
  // An age that is not known is told as not known, and the list is not called old.
  const ageless = await textOf({ ...REPUTATION, current: { ...SELECTED, age_ms: null, stale: null }, proxy: { ...LOADED, age_ms: null, stale: null } });
  assert.deepEqual([ageless.split('Age unknown').length - 1, ageless.includes('Loaded list last confirmed'), ageless.includes('Out of date'), ageless.includes('out of date')], [2, true, false, false]);
  // The proxy did not say: nothing is told of the check or of what it loaded, and the list that is selected is shown as the store has it.
  const unknown = await textOf({ ...REPUTATION, proxy: null });
  assert.deepEqual(has(unknown, ['IP reputationStatus unknown', 'cannot be confirmed', 'Selected list (SHA-256)', 'Same as the selected list', 'IP reputationEnabled', 'enables IP reputation globally or for at least one host']), [true, true, true, false, false, false]);
  // Not configured is a line of words: no panel and no badge.
  const none = await shown({ configured: false });
  assert.deepEqual([panels(none).length, none.textContent.includes('was not configured when the admin process started'), none.textContent.includes('restart the proxy and the admin process')], [0, true, true]);
  // What cannot be read is told as such, and nothing of an earlier answer stays: a refusal, a failure, and an answer that is not the one of the API (the one that would make the card say what is not so).
  const odd = [
    new ApiError('unavailable', 503, 'unavailable', {}),
    new Error('closed'),
    { managed: false },
    { configured: 'yes' },
    [],
    null,
    { configured: true, current: null },
    { configured: true, proxy: LOADED },
    { ...REPUTATION, current: { ...SELECTED, sha256: 'x' } },
    { ...REPUTATION, current: { ...SELECTED, stale: null } },
    { ...REPUTATION, proxy: { ...LOADED, enabled: 'yes' } },
    { ...REPUTATION, proxy: { ...LOADED, applied: 'x' } },
    { ...REPUTATION, proxy: { ...LOADED, age_ms: -1 } },
    { ...REPUTATION, proxy: { ...LOADED, stale: null } },
    { ...REPUTATION, proxy: { enabled: true, applied: null, age_ms: 5, stale: false } },
  ];
  for (const answer of odd) {
    const root = await shown(answer);
    // The card of the notifications cannot be read either (this API answers it with nothing that it knows), so the words are looked for in the panel of this card.
    assert.deepEqual([panels(root).length, ...has(panels(root)[0].textContent, ['Cannot be read', 'Selected list', 'Enabled', 'could not be read'])], [1, true, false, false, true], String(answer?.message ?? JSON.stringify(answer)));
  }
  // A count that is none, and a time that is none, are dashes; the rest of the list is told.
  const dashes = reputationStateOf({ ...REPUTATION, current: { ...SELECTED, ipv4_ranges: -1, allowed: 1.5, checked_at_ms: 'x' } });
  assert.deepEqual([dashes.selected.ipv4, dashes.selected.ipv6, dashes.selected.allowed, dashes.selected.at, dashes.selected.sha256], [null, null, null, null, FP]);
  // The ranges are 1 to 100000 together and each of them 0 to 100000; the allow lines 0 to 100000.
  const ranges = (v4, v6, allowed) => reputationStateOf({ ...REPUTATION, current: { ...SELECTED, ipv4_ranges: v4, ipv6_ranges: v6, allowed } }).selected;
  assert.deepEqual([ranges(100_000, 0, 100_000).ipv4, ranges(0, 1, 0).ipv6, ranges(100_000, 1, 0).ipv4, ranges(0, 0, 0).ipv4, ranges(1, 0, 100_001).allowed], [100_000, 1, null, null, null]);
  // In Japanese the card says what it says in English.
  setLanguage('ja');
  const japanese = (await shown(REPUTATION)).textContent;
  for (const word of ['IP レピュテーション', '有効', '選択中のリスト（SHA-256）', '読み込み済みのリスト（SHA-256）', '選択中のリストと同じ', 'IPv4 の範囲数', '許可行数', '選択の最終確認', '1 時間 0 分前', '全体または一部のホストが有効になっているという意味です']) assert.equal(japanese.includes(word), true, word);
  const japaneseAgeless = (await shown({ ...REPUTATION, current: { ...SELECTED, age_ms: null, stale: null } })).textContent;
  assert.equal(japaneseAgeless.includes('経過時間は不明'), true);
  assert.equal((await shown({ configured: false })).textContent.includes('管理プロセスの起動時には'), true);
  const japaneseEmpty = (await shown(empty)).textContent;
  for (const word of ['リストによる拒否は行われません', '未選択', '読み込まれていません']) assert.equal(japaneseEmpty.includes(word), true, word);
  setLanguage('en');
});

test('the card of the IP reputation is read when the overview is opened and when it is read again, and an answer that came late is not shown', async () => {
  setLanguage('en');
  const ranges = (count) => ({ ...REPUTATION, current: { ...SELECTED, ipv4_ranges: count } });
  let release;
  const slow = () => new Promise((resolve) => {
    release = () => resolve(ranges(33));
  });
  const { root, asked, mounted } = reputationOverview([ranges(11), slow, ranges(22)]);
  await wait();
  assert.equal(asked.length, 1);
  const rangesOf = () => root.textContent.match(/IPv4 ranges(\d+)/)?.[1];
  assert.equal(rangesOf(), '11');
  // Read again twice: the answer of the first of the two comes after the second, and does not replace it.
  press(root.querySelectorAll('button').find((item) => item.textContent === 'Reload'));
  press(root.querySelectorAll('button').find((item) => item.textContent === 'Reload'));
  await wait();
  assert.equal(asked.length, 3);
  assert.equal(rangesOf(), '22');
  release();
  await wait();
  assert.equal(rangesOf(), '22');
  // A read that fails takes the list that an earlier read showed away with it.
  const failing = reputationOverview([ranges(11), new ApiError('unavailable', 503, 'unavailable', {})]);
  await wait();
  assert.equal(failing.root.textContent.includes('Selected list'), true);
  press(failing.root.querySelectorAll('button').find((item) => item.textContent === 'Reload'));
  await wait();
  const failed = failing.root.querySelectorAll('section').filter((item) => item.querySelector('h2')?.textContent === 'IP reputation');
  assert.deepEqual([failing.root.textContent.includes('Selected list'), failed.length, failed[0]?.textContent.includes('Cannot be read')], [false, 1, true]);
  failing.mounted.stop();
  // A screen that was left shows nothing more.
  mounted.stop();
  const left = reputationOverview([ranges(9)]);
  left.mounted.stop();
  await wait();
  assert.equal(left.root.textContent.includes('IP reputation'), false);
});

// ---- the candidates of a false positive ----

const CURRENT = '0123456789abcdef'.padEnd(64, '0');
const MOVED = 'fedcba9876543210'.padEnd(64, '0');
const fpRecord = (patch = {}) => ({ ts: '2026-12-13T01:00:00.000Z', type: 'request', id: '9f3a51c0e2b47d18-2a', client: '192.0.2.1', method: 'PATCH', host: 'shop.example:8443', path: '/orders/v1.json', class: 'blocked', engine: 'coraza', mode: 'block', generation: '0123456789abcdef', rule: 949110, rules: [911100], ...patch });
const fpDetail = (fingerprint, engine = 'coraza') => ({
  fingerprint,
  mode: 'block',
  engine,
  current: true,
  made: 1,
  load: [CRS_SETUP, 'rules/before.conf', 'crs/rules/REQUEST-901-INIT.conf'],
  files: [{ path: CRS_SETUP, size: 40, sha256: 's0' }, { path: 'crs/rules/REQUEST-901-INIT.conf', size: 100, sha256: 'c1' }, { path: 'rules/before.conf', size: 20, sha256: 'r1' }],
  routes: [],
});

/**
 * The screen of the candidates with a fake API: `state.current` is the generation that the rules store has chosen for Coraza,
 * `navigated` the addresses that the screen went to, `state.gate` a promise that the detail of a generation waits for, and
 * `state.recordsGate` one that the records wait for.
 */
async function candidateScreen({ role = 'operator', records, keepDraft = false, statusFails = false, modsecurity = false, describing = (error) => String(error.sentence) }) {
  setLanguage('en');
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  if (!keepDraft) forgetRuleDraft();
  const state = { current: CURRENT, asked: [], modsecurity, gate: null, recordsGate: null, detailCurrent: true, tried: [], tryGate: null, tryAnswer: null, tryFails: null };
  const navigated = [];
  const api = {
    async call(method, path, body) {
      state.asked.push(path);
      if (path === '/api/try') {
        state.tried.push(JSON.parse(JSON.stringify(body)));
        await state.tryGate;
        if (state.tryFails !== null) throw state.tryFails;
        return state.tryAnswer;
      }
      if (path.startsWith('/api/records?')) {
        await state.recordsGate;
        return { records };
      }
      if (path === '/api/status' && statusFails) throw new ApiError('unavailable', 503, 'unavailable', {});
      if (path === '/api/status') return { engines: [{ engine: 'coraza', current: state.current, rollback_to: null }, { engine: 'modsecurity', current: state.modsecurity ? MOVED : null, rollback_to: null }] };
      if (path.startsWith('/api/generations/')) await state.gate;
      if (path === `/api/generations/${state.current}`) return { ...fpDetail(state.current), current: state.detailCurrent };
      if (state.modsecurity && path === `/api/generations/${MOVED}`) return fpDetail(MOVED, 'modsecurity');
      if (path === '/api/session') return {};
      throw new ApiError('not found', 404, 'not found', {});
    },
  };
  const ctx = { user: { name: 'ann', role }, api, describe: describing, navigate: (hash) => navigated.push(hash) };
  const root = document.createElement('main');
  document.body.append(root);
  const mounted = candidateScreens[0].mount(ctx, root, { id: null, query: {} });
  await wait();
  await wait();
  const buttons = (label) => root.querySelectorAll('button').filter((item) => item.textContent === label);
  return { root, state, navigated, mounted, buttons };
}

/** A promise that is settled from outside, for a read that the test holds back. */
function gate() {
  let release = () => {};
  const promise = new Promise((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

test('the candidates are counted from the part of the records that a rule judged, and a viewer gets the way to the record and no button, with the caution said once', async () => {
  const records = [fpRecord({ id: 'a-1' }), fpRecord({ id: 'a-2', client: '192.0.2.2' }), fpRecord({ id: 'a-3', rules: [942100, 949110], path: '/other' }), fpRecord({ id: 'a-4', path: '/cut', cut: ['path'], rules: [941100] })];
  const page = await candidateScreen({ role: 'viewer', records });
  assert.equal(page.state.asked[0], '/api/records?ruled=true');
  const text = page.root.textContent;
  for (const part of ['PATCH shop.example:8443/orders/v1.json', '911100', '942100', 'Requests in this range: 4,', 'View latest log entry']) assert.equal(text.includes(part), true, part);
  // The rule of the evaluation, listed with the rule that matched, is no row.
  assert.equal(text.includes('949110'), false);
  assert.equal(page.buttons('Create an exclusion').length, 0);
  assert.equal(text.split('cannot show that a request is a false positive').length - 1, 1);
  // The way to the log is the search of the access log for the request, and not the detail of the first record of that number, which can be the one of a tunnel.
  assert.equal(page.root.querySelectorAll('a').some((link) => link.getAttribute('href') === '#/records?type=request&id=a-1'), true);
  // The screen of the access log takes both of the two values of that address.
  const search = parseRoute('#/records?type=request&id=a-1', { records: wafScreens.find((screen) => screen.id === 'records').route });
  assert.deepEqual([search.screen, search.id, search.query, search.invalid], ['records', null, { type: 'request', id: 'a-1' }, []]);
  // A viewer is told that a row holds a request that was recorded in part, as an operator is by the reason that there is no button.
  assert.equal(text.includes('Includes log entries in which the host, path or method is recorded only in part.'), true);
  page.mounted.stop();
});

test('an operator is given the button only for a record that an exclusion can be made from, and for the others one sentence that says why not', async () => {
  const records = [
    fpRecord({ id: 'b-1', path: '/ok' }),
    fpRecord({ id: 'b-2', path: '/old', generation: 'fedcba9876543210' }),
    fpRecord({ id: 'b-3', path: '/cut', cut: ['path'] }),
    fpRecord({ id: 'b-4', path: '/bad', host: 'bad_host' }),
  ];
  const page = await candidateScreen({ records });
  const text = page.root.textContent;
  assert.equal(page.buttons('Create an exclusion').length, 1);
  for (const part of ['The log entry is from a generation other than the chosen one.', 'record the host, path or method only in part', 'The host is empty or in a form that an exclusion cannot use', 'A host can contain only letters, digits']) assert.equal(text.includes(part), true, part);
  assert.equal(text.includes('Includes log entries in which'), false);
  page.mounted.stop();
  // A status that could not be read leaves the generation unknown: the candidates are shown, and no exclusion is offered.
  const unknown = await candidateScreen({ records, statusFails: true });
  assert.deepEqual([unknown.buttons('Create an exclusion').length, unknown.root.textContent.includes('PATCH shop.example:8443/ok'), unknown.root.textContent.includes('The chosen generation cannot be determined')], [0, true, true]);
  unknown.mounted.stop();
});

test('the exclusion is shown as it will be added, and is added last before the CRS to the draft of the chosen generation, and the edit is opened', async () => {
  const page = await candidateScreen({ records: [fpRecord({ id: 'c-1' }), fpRecord({ id: 'c-2', path: '/report', method: 'GET', rule: 949110, rules: [932120] })] });
  press(page.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  const shown = page.root.querySelector('pre').textContent;
  assert.equal(shown.includes('SecRule REQUEST_URI_RAW "@rx ^/orders/v1[.]json([?]|$)" "t:none,ctl:ruleRemoveById=911100"'), true);
  assert.equal(page.root.textContent.includes('File to add: rules/fp-4001001.conf'), true);
  // An argument that does not fit is refused at its field and nothing is added; one that fits is in the text.
  const scope = page.root.querySelectorAll('select').find((item) => item.getAttribute('name') === 'scope');
  scope.value = 'arg';
  scope.dispatch('change');
  press(page.buttons('Add to draft')[0]);
  await wait();
  assert.deepEqual([heldRuleDraft(), page.navigated, page.root.textContent.includes('Enter up to 128 characters')], [null, [], true]);
  const arg = page.root.querySelectorAll('input').find((item) => item.getAttribute('name') === 'arg');
  arg.value = 'path';
  arg.dispatch('input');
  assert.equal(page.root.querySelector('pre').textContent.includes('ctl:ruleRemoveTargetById=911100;ARGS:path'), true);
  // For an argument the panel says what the name reaches, in the words of the engine of the record: Coraza does not tell the case apart.
  const says = (text) => ['Coraza treats argument names as case-insensitive', 'ModSecurity treats argument names as case-sensitive', 'Both the query string and the form data', 'write "json." followed by its name', 'has no effect if the rule does not inspect argument values'].map((part) => text.includes(part));
  assert.deepEqual(says(page.root.textContent), [true, false, true, true, true]);
  press(page.buttons('Add to draft')[0]);
  await wait();
  await wait();
  const draft = heldRuleDraft();
  assert.deepEqual([page.navigated, draft.base, draft.rules.map((file) => [file.path, file.placement])], [[`#/edit/${CURRENT}`], CURRENT, [['rules/before.conf', 'before'], ['rules/fp-4001001.conf', 'before']]]);
  assert.equal(draft.build().body.load.at(2), 'rules/fp-4001001.conf');
  // The next one is added to the same draft, with the next number, and the rule files that the user has are not touched.
  page.mounted.stop();
  const second = await candidateScreen({ records: [fpRecord({ id: 'c-2', path: '/report', method: 'GET', rules: [932120] })], keepDraft: true });
  press(second.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  assert.equal(second.root.textContent.includes('File to add: rules/fp-4001002.conf'), true);
  press(second.buttons('Add to draft')[0]);
  await wait();
  await wait();
  assert.deepEqual([heldRuleDraft() === draft, heldRuleDraft().rules.map((file) => file.path), second.navigated], [true, ['rules/before.conf', 'rules/fp-4001001.conf', 'rules/fp-4001002.conf'], [`#/edit/${CURRENT}`]]);
  second.mounted.stop();
  forgetRuleDraft();
});

test('a rule that the user added is told not to be reached by an exclusion that is read after it, and a rule of the CRS is not', async () => {
  const page = await candidateScreen({ records: [fpRecord({ id: 'f-1', rule: 5000, rules: [], path: '/own' }), fpRecord({ id: 'f-2' })] });
  const own = async (text) => {
    press(page.buttons('Create an exclusion').filter((_, at) => at === (text === 'own' ? 1 : 0))[0]);
    await wait();
    await wait();
    return page.root.querySelectorAll('li').find((item) => item.textContent.includes('A rule that you added yourself is not affected'))?.hidden;
  };
  // The rows are in the order of the most requests and then the latest: the rule of the CRS is the first.
  assert.equal(await own('crs'), true);
  assert.equal(await own('own'), false);
  page.mounted.stop();
});

test('the panel of a record of ModSecurity says that this engine tells the case of an argument name apart, and not what Coraza does', async () => {
  const page = await candidateScreen({ records: [fpRecord({ id: 'e-1', engine: 'modsecurity', generation: 'fedcba9876543210' })], modsecurity: true });
  press(page.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  const text = page.root.textContent;
  assert.deepEqual(['ModSecurity treats argument names as case-sensitive', 'Coraza treats argument names'].map((part) => text.includes(part)), [true, false]);
  page.mounted.stop();
});

test('a record whose generation is no longer the chosen one is not added to a draft, and a draft of another generation that holds changes is not given up without the question', async () => {
  const page = await candidateScreen({ records: [fpRecord({ id: 'd-1' })] });
  press(page.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  // The rules store chooses another generation while the panel is open.
  page.state.current = MOVED;
  press(page.buttons('Add to draft')[0]);
  await wait();
  await wait();
  assert.deepEqual([heldRuleDraft(), page.navigated, page.root.textContent.includes('The chosen generation changed, so the exclusion was not added to the draft.')], [null, [], true]);
  page.mounted.stop();

  // A draft of another generation that holds what is not saved: the question comes first, and a refusal keeps the draft.
  const other = await candidateScreen({ records: [fpRecord({ id: 'd-2' })] });
  const old = new RuleDraft({ detail: { ...fpDetail('e'.repeat(64)) } });
  old.add({ name: 'mine.conf', placement: 'before', text: '# mine\n' });
  holdRuleDraft(old);
  press(other.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  press(other.buttons('Add to draft')[0]);
  await wait();
  await wait();
  const dialog = other.root.querySelector('dialog');
  assert.equal(dialog.textContent.includes('Replace the draft?'), true);
  assert.deepEqual([heldRuleDraft() === old, other.navigated], [true, []]);
  press(dialog.querySelectorAll('button').find((item) => item.textContent === 'Cancel'));
  await wait();
  assert.deepEqual([heldRuleDraft() === old, other.navigated], [true, []]);
  // Confirmed, the draft of the chosen generation takes its place, with the exclusion in it.
  press(other.buttons('Add to draft')[0]);
  await wait();
  await wait();
  press(other.root.querySelector('dialog').querySelectorAll('button').find((item) => item.textContent === 'Replace the draft'));
  await wait();
  await wait();
  assert.deepEqual([heldRuleDraft().base, other.navigated], [CURRENT, [`#/edit/${CURRENT}`]]);
  assert.equal(heldRuleDraft().rules.some((file) => file.path === 'rules/fp-4001001.conf'), true);
  other.mounted.stop();
  forgetRuleDraft();
});

test('what is added is the file that was shown: the choices are off while it is added, and a draft that changed under the read is not added to', async () => {
  const page = await candidateScreen({ records: [fpRecord({ id: 'a-5' })] });
  press(page.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  const scope = page.root.querySelectorAll('select').find((item) => item.getAttribute('name') === 'scope');
  const arg = page.root.querySelectorAll('input').find((item) => item.getAttribute('name') === 'arg');
  const slow = gate();
  page.state.gate = slow.promise;
  press(page.buttons('Add to draft')[0]);
  await wait();
  // The read is on its way: what decides the file cannot be changed, and the button cannot be pressed again.
  assert.deepEqual([scope.disabled, arg.disabled, page.buttons('Add to draft')[0].disabled], [true, true, true]);
  // A draft of the chosen generation comes to be held while the read is on its way: the exclusion is not added to it, and the display is made again.
  const other = new RuleDraft({ detail: fpDetail(CURRENT) });
  other.add({ name: 'mine.conf', placement: 'before', text: '# mine\n' });
  holdRuleDraft(other);
  slow.release();
  await wait();
  await wait();
  assert.deepEqual([heldRuleDraft() === other, other.rules.map((file) => file.path), page.navigated, page.root.textContent.includes('changed before it was added')], [true, ['rules/before.conf', 'rules/mine.conf'], [], true]);
  assert.deepEqual([scope.disabled, arg.disabled, page.buttons('Add to draft')[0].disabled], [false, false, false]);
  // Pressed again, it is added to the draft that is held now.
  press(page.buttons('Add to draft')[0]);
  await wait();
  await wait();
  assert.deepEqual([heldRuleDraft() === other, other.rules.map((file) => file.path), page.navigated], [true, ['rules/before.conf', 'rules/mine.conf', 'rules/fp-4001001.conf'], [`#/edit/${CURRENT}`]]);
  page.mounted.stop();
  forgetRuleDraft();
});

test('a request with an `Upgrade` header has a row of its own with a mark and the reason, and no button, beside the row of the ordinary requests to the same path', async () => {
  const page = await candidateScreen({ records: [fpRecord({ id: 'a-8', method: 'GET', upgrade: true }), fpRecord({ id: 'a-9', method: 'GET' })] });
  const rows = page.root.querySelectorAll('tbody')[0].querySelectorAll('tr');
  assert.equal(rows.length, 2);
  const [marked, plain] = rows[0].textContent.includes('An exclusion cannot be created for a request that has an Upgrade header') ? rows : [rows[1], rows[0]];
  assert.equal(marked.querySelectorAll('span').some((item) => item.textContent === 'Upgrade'), true);
  assert.deepEqual([marked.querySelectorAll('button').length, plain.textContent.includes('Upgrade')], [0, false]);
  assert.equal(page.buttons('Create an exclusion').length, 1);
  page.mounted.stop();
});

test('a change that the last sign-in started no longer holds back the changes of the next one, and its end does not end theirs', async () => {
  const ends = [];
  const call = () => new Promise((resolve) => ends.push(resolve));
  const before = perform('activate', call);
  assert.equal((await perform('import', call)).skipped, true);
  forgetWorking();
  assert.equal(working.name, null);
  const after = perform('import', call);
  ends[0]({});
  await before;
  assert.equal(working.name, 'import');
  ends[1]({});
  assert.equal((await after).skipped, false);
  assert.equal(working.name, null);
});

test('while a change of the rules runs nothing is added to the draft, and the button is back when it ends', async () => {
  const page = await candidateScreen({ records: [fpRecord({ id: 'a-6' })] });
  press(page.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  working.start('activate');
  assert.deepEqual([page.buttons('Add to draft')[0].disabled, page.root.textContent.includes('Switching the generation.')], [true, true]);
  press(page.buttons('Add to draft')[0]);
  await wait();
  assert.deepEqual([heldRuleDraft(), page.navigated], [null, []]);
  working.end();
  assert.deepEqual([page.buttons('Add to draft')[0].disabled, page.root.textContent.includes('Switching the generation.')], [false, false]);
  page.mounted.stop();
});

test('the question about a draft of another generation comes before the read, and a generation that is chosen while it is open is not added to', async () => {
  const page = await candidateScreen({ records: [fpRecord({ id: 'a-7' })] });
  press(page.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  const old = new RuleDraft({ detail: fpDetail('e'.repeat(64)) });
  old.add({ name: 'mine.conf', placement: 'before', text: '# mine\n' });
  holdRuleDraft(old);
  const before = page.state.asked.length;
  press(page.buttons('Add to draft')[0]);
  await wait();
  await wait();
  const dialog = page.root.querySelector('dialog');
  assert.deepEqual([dialog.textContent.includes('Replace the draft?'), page.state.asked.length], [true, before]);
  // Another generation is chosen while the question is open: what is read after the answer is not the generation of the record.
  page.state.current = MOVED;
  press(dialog.querySelectorAll('button').find((item) => item.textContent === 'Replace the draft'));
  await wait();
  await wait();
  assert.deepEqual([heldRuleDraft() === old, page.navigated, page.root.textContent.includes('The chosen generation changed, so the exclusion was not added to the draft.')], [true, [], true]);
  page.mounted.stop();
  // A detail that says that its generation is not the chosen one (the choice moved between the two reads) is no ground for a draft either.
  forgetRuleDraft();
  const late = await candidateScreen({ records: [fpRecord({ id: 'a-8' })] });
  late.state.detailCurrent = false;
  press(late.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  assert.deepEqual([late.root.querySelector('pre'), late.root.textContent.includes('The log entry is from a generation other than the chosen one.')], [null, true]);
  late.mounted.stop();
});

test('the same exclusion is not added twice, and one for an argument of the same rule is another', async () => {
  const records = [fpRecord({ id: 'a-9' })];
  const first = await candidateScreen({ records });
  press(first.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  press(first.buttons('Add to draft')[0]);
  await wait();
  await wait();
  assert.deepEqual(heldRuleDraft().rules.map((file) => file.path), ['rules/before.conf', 'rules/fp-4001001.conf']);
  first.mounted.stop();
  const again = await candidateScreen({ records, keepDraft: true });
  press(again.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  press(again.buttons('Add to draft')[0]);
  await wait();
  await wait();
  assert.deepEqual([heldRuleDraft().rules.map((file) => file.path), again.navigated, again.root.textContent.includes('The draft already has the same exclusion in rules/fp-4001001.conf.')], [['rules/before.conf', 'rules/fp-4001001.conf'], [], true]);
  const scope = again.root.querySelectorAll('select').find((item) => item.getAttribute('name') === 'scope');
  scope.value = 'arg';
  scope.dispatch('change');
  const arg = again.root.querySelectorAll('input').find((item) => item.getAttribute('name') === 'arg');
  arg.value = 'path';
  arg.dispatch('input');
  press(again.buttons('Add to draft')[0]);
  await wait();
  await wait();
  assert.deepEqual([heldRuleDraft().rules.map((file) => file.path), again.navigated], [['rules/before.conf', 'rules/fp-4001001.conf', 'rules/fp-4001002.conf'], [`#/edit/${CURRENT}`]]);
  // A file that is not loaded does not work, so it is not the same exclusion that is there: the one for the whole rule is added again once the first file is not loaded.
  scope.value = 'rule';
  scope.dispatch('change');
  heldRuleDraft().place('rules/fp-4001001.conf', 'off');
  press(again.buttons('Add to draft')[0]);
  await wait();
  await wait();
  assert.deepEqual(heldRuleDraft().rules.map((file) => file.path).sort(), ['rules/before.conf', 'rules/fp-4001001.conf', 'rules/fp-4001002.conf', 'rules/fp-4001003.conf']);
  again.mounted.stop();
  forgetRuleDraft();
});

// ---- the try of an edit ----

const tryField = (page, name) => ['input', 'textarea', 'select'].flatMap((tag) => page.root.querySelectorAll(tag)).find((item) => item.getAttribute('name') === `try-${name}`);
const seenOf = (patch = {}) => ({ kind: 'block', rule: 949110, status: 403, rules: [941100, 941110], fixed: [949110], more: false, score: 20, severity: 2, ...patch });
const tryAnswer = (patch = {}) => ({
  base: CURRENT,
  edited: OTHER,
  engine: 'coraza',
  edited_engine: 'coraza',
  mode: 'block',
  edited_mode: 'block',
  request: { effect: 'passes', base: seenOf(), edited: seenOf({ kind: 'allow', rule: null, status: null, rules: [], fixed: [], score: null }) },
  samples: { tried: 27, newly_passing: [], newly_stopped: [], not_stopped_by_base: [], differ: [] },
  changed: true,
  ...patch,
});

/** The candidate screen with the panel of the exclusion open, and a way to fill the fields of the try and press its button. */
async function tryPage(options = {}) {
  const page = await candidateScreen({ records: [fpRecord({ id: 'a9-1', path: '/orders/v1.json' })], ...options });
  press(page.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  const fill = (name, value) => {
    tryField(page, name).value = value;
  };
  const run = async () => {
    press(page.buttons('Try')[0]);
    await wait();
    await wait();
  };
  return { ...page, fill, run, field: (name) => tryField(page, name) };
}

test('the try sends the exclusion as an edit of the chosen generation with the request of the log, shows what the answer says, empties the secrets, and keeps nothing of what was pasted but in its fields', async () => {
  setLanguage('en');
  const stored = [];
  globalThis.localStorage = { getItem: () => null, setItem: (key, value) => stored.push([key, value]), removeItem: () => {} };
  const page = await tryPage();
  page.state.tryAnswer = tryAnswer();
  page.fill('query', 'a=1&b=%3Cx%3E');
  page.fill('headers', 'Referer: http://x/\nContent-Length: 9');
  page.fill('cookie', 'SESSION=secret-cookie-1');
  page.fill('authorization', 'Bearer secret-token-2');
  page.fill('proxy-authorization', 'Basic secret-proxy-3');
  page.fill('api-key', 'secret-key-4');
  page.fill('body-type', 'application/x-www-form-urlencoded');
  page.fill('body', 'q=%3Cscript%3E');
  await page.run();
  // One request, of the form of the API: the body that a draft of the chosen generation with the exclusion would save, and the probe.
  assert.equal(page.state.tried.length, 1);
  const [body] = page.state.tried;
  assert.deepEqual([body.base, body.put.map((file) => file.path), body.load.at(2), Object.keys(body).sort()], [CURRENT, ['rules/fp-4001001.conf'], 'rules/fp-4001001.conf', ['base', 'load', 'probe', 'put']]);
  assert.deepEqual([body.probe.host, body.probe.method, body.probe.path, body.probe.arg], ['shop.example:8443', 'PATCH', '/orders/v1.json', undefined]);
  assert.deepEqual(body.probe.request.headers, [{ name: 'Referer', value: 'http://x/' }, { name: 'Cookie', value: 'SESSION=secret-cookie-1' }, { name: 'Authorization', value: 'Bearer secret-token-2' }, { name: 'Proxy-Authorization', value: 'Basic secret-proxy-3' }, { name: 'X-API-Key', value: 'secret-key-4' }]);
  assert.deepEqual([body.probe.request.query, body.probe.request.body.type], ['a=1&b=%3Cx%3E', 'application/x-www-form-urlencoded']);
  // The text that the screen shows for the answer says that the edit does not promise the real request.
  const text = page.root.textContent;
  for (const part of ['After this edit, no rule stops the request with the content you pasted.', 'This does not promise that the real request passes.', 'All 27 sample attacks', 'These headers were left out, because the request makes them from its host, the type of its body and its body: Content-Length']) assert.equal(text.includes(part), true, part);
  // The secrets are emptied after the call; the other fields stay for the next try, and no value of the secrets is anywhere on the screen.
  assert.deepEqual(['cookie', 'authorization', 'proxy-authorization', 'api-key'].map((name) => page.field(name).value), ['', '', '', '']);
  assert.deepEqual([page.field('query').value, page.field('body').value === 'q=%3Cscript%3E'], ['a=1&b=%3Cx%3E', true]);
  assert.equal(['secret-cookie-1', 'secret-token-2', 'secret-proxy-3', 'secret-key-4'].some((value) => text.includes(value)), false);
  // The four fields of the secrets are masked, and a browser is told that they are a new password: it neither fills them in nor offers to keep them.
  for (const name of ['cookie', 'authorization', 'proxy-authorization', 'api-key']) assert.deepEqual([page.field(name).getAttribute('type'), page.field(name).getAttribute('autocomplete')], ['password', 'new-password'], name);
  assert.deepEqual([page.field('query').getAttribute('autocomplete'), page.field('query').getAttribute('spellcheck')], ['off', 'false']);
  // Nothing was kept: no draft, no address, nothing in the storage of the browser.
  assert.deepEqual([heldRuleDraft(), page.navigated, stored], [null, [], []]);
  // The values go away with the screen.
  page.mounted.stop();
  assert.deepEqual(['query', 'headers', 'body', 'body-type'].map((name) => page.field(name).value), ['', '', '', '']);
  delete globalThis.localStorage;
});

test('the try does not call for a form with a fault: it says which field and why, puts the focus on the first, and sends nothing', async () => {
  setLanguage('en');
  const page = await tryPage();
  page.fill('query', 'a=b c');
  page.fill('headers', 'no colon\nCookie: a=b');
  page.fill('body', 'x');
  await page.run();
  assert.equal(page.state.tried.length, 0);
  const text = page.root.textContent;
  for (const part of ['The query has a character that cannot be sent as it is.', 'Line 1 is not in the form "Name: value".', 'When you enter a body, enter its type too.']) assert.equal(text.includes(part), true, part);
  assert.equal(document.activeElement, page.field('query'));
  assert.equal(page.field('query').getAttribute('aria-invalid'), 'true');
  // The part that holds what was pasted is open where a fault is in it.
  assert.equal(page.root.querySelectorAll('details').some((item) => item.open === true), true);
  // An argument that does not fit is refused before the request is made.
  const scope = page.root.querySelectorAll('select').find((item) => item.getAttribute('name') === 'scope');
  page.fill('query', '');
  page.fill('headers', '');
  page.fill('body', '');
  scope.value = 'arg';
  scope.dispatch('change');
  await page.run();
  assert.deepEqual([page.state.tried.length, page.root.textContent.includes('To exclude one argument only, enter the name of the argument.')], [0, true]);
  // With the argument, it is the name of the samples.
  const arg = page.root.querySelectorAll('input').find((item) => item.getAttribute('name') === 'arg');
  arg.value = 'user.name';
  arg.dispatch('input');
  page.state.tryAnswer = tryAnswer({ request: null });
  await page.run();
  assert.equal(page.state.tried[0].probe.arg, 'user.name');
  assert.equal(page.state.tried[0].probe.request, undefined);
  page.mounted.stop();
});

test('what stops the request is told as the rules that an exclusion can take away and the ones that it cannot, and the states of the answer have their words', async () => {
  setLanguage('en');
  const page = await tryPage();
  const shown = async (answer) => {
    page.state.tryAnswer = answer;
    await page.run();
    return page.root.textContent;
  };
  const still = (edited) => tryAnswer({ request: { effect: 'still_stopped', base: seenOf(), edited } });
  let text = await shown(still(seenOf({ rules: [941110, 941160], more: true, score: 15 })));
  for (const part of ['After this edit, the rules still stop this request.', 'Rules that stop it: 941110, 941160', '949110', 'This rule adds up the score and decides on the block. It cannot be excluded.', 'More rules matched than are shown.', 'Score: base generation 20, after the edit 15']) assert.equal(text.includes(part), true, part);
  // Only rules of the evaluation or the inspector's own: no rule is named as one to take away.
  text = await shown(still(seenOf({ rule: 4000003, rules: [] })));
  for (const part of ['Only rules that no exclusion can take away stop it.', '4000003', 'The inspector keeps this rule for itself.']) assert.equal(text.includes(part), true, part);
  assert.equal(text.includes('Rules that stop it:'), false);
  text = await shown(tryAnswer({ request: { effect: 'not_reproduced', base: seenOf({ kind: 'allow' }), edited: seenOf({ kind: 'allow' }) } }));
  assert.equal(text.includes('The base generation does not stop the pasted content either'), true);
  text = await shown(tryAnswer({ request: { effect: 'newly_stopped', base: seenOf({ kind: 'allow' }), edited: seenOf() } }));
  assert.equal(text.includes('which the base generation did not stop'), true);
  text = await shown(tryAnswer({ request: { proxy_answer: 415, reason: 'body type not supported', engine: 'modsecurity', run: 'base' } }));
  for (const part of ['With the base generation (ModSecurity), the proxy answers this with 415 before the rules inspect it', 'Coraza inspects XML, ModSecurity does not', 'The pasted request was not tried with either generation.']) assert.equal(text.includes(part), true, part);
  text = await shown(tryAnswer({ request: { effect: 'passes', base: seenOf(), edited: seenOf({ kind: 'bypassed', rule: null, rules: [], fixed: [] }) } }));
  assert.equal(text.includes('falls under a route that skips the inspection'), true);
  // A generation that only detects says that it lets the request through.
  text = await shown(tryAnswer({ edited_mode: 'detect', request: { effect: 'still_stopped', base: seenOf(), edited: seenOf({ kind: 'detected' }) } }));
  for (const part of ['After this edit, the generation only detects.', 'The edited generation only detects, so the request is let through.']) assert.equal(text.includes(part), true, part);
  // The samples: the ones that are no longer stopped, the ones that the base does not stop, and no change at all.
  text = await shown(tryAnswer({ samples: { tried: 27, newly_passing: [{ name: 'SQL injection: always true', place: 'query' }], newly_stopped: [], not_stopped_by_base: [{ name: 'SSRF: cloud metadata', place: 'cookie' }], differ: [{}] } }));
  for (const part of ['are no longer stopped after the edit.', 'SQL injection: always true', '(query)', 'SSRF: cloud metadata', '(cookie)', 'say nothing about the edit']) assert.equal(text.includes(part), true, part);
  assert.equal(text.includes('All 27 sample attacks'), false);
  text = await shown(tryAnswer({ request: null, changed: false }));
  assert.equal(text.includes('Without a pasted request, this cannot show whether the edit works for the request in the log.'), true);
  text = await shown(tryAnswer({ changed: false }));
  assert.equal(text.includes('In what was tried, this edit changed no result.'), true);
  // An answer that is not in the form is not drawn as one.
  text = await shown({ unexpected: true });
  assert.equal(text.includes('The answer could not be read.'), true);
  page.mounted.stop();
});

test('a change of the mode is told first and never as a stop that was there before, whichever way it goes', async () => {
  setLanguage('en');
  const page = await tryPage();
  const shown = async (answer) => {
    page.state.tryAnswer = answer;
    await page.run();
    return page.root.textContent;
  };
  const samples = (patch = {}) => ({ tried: 27, places: ['query', 'form', 'cookie'], newly_passing: [], newly_stopped: [], not_stopped_by_base: [], differ: [], ...patch });
  const has = (text, parts, yes = true) => parts.forEach((part) => assert.equal(text.includes(part), yes, part));
  const not = ['are stopped as before', 'All 27 sample attacks', 'the rules still stop this request', 'newly stopped'];
  // The base only detects and the edit blocks: nothing was stopped before, and the samples are not told as stopped as before.
  let text = await shown(tryAnswer({ mode: 'detect', edited_mode: 'block', request: { effect: 'still_stopped', base: seenOf({ kind: 'detected' }), edited: seenOf() }, samples: samples() }));
  has(text, ['After this edit, the generation blocks.', 'The base generation only detected', 'After this edit, rules match and stop this request. The base generation only detected, and did not stop it.', '27 sample attacks (put in query, form, cookie) were tried.']);
  has(text, not, false);
  // The base blocks and the edit only detects: the request is let through, and the samples are not told as stopped.
  text = await shown(tryAnswer({ mode: 'block', edited_mode: 'detect', request: { effect: 'still_stopped', base: seenOf(), edited: seenOf({ kind: 'detected' }) }, samples: samples() }));
  has(text, ['After this edit, the generation only detects.', 'After this edit, rules still match. The edited generation only detects, so the request is let through.', '27 sample attacks (put in query, form, cookie) were tried.']);
  has(text, not, false);
  // Both only detect: the line that nothing changed is there, and it does not say that anything was stopped.
  text = await shown(tryAnswer({ mode: 'detect', edited_mode: 'detect', request: null, samples: samples() }));
  has(text, ['All 27 sample attacks (put in query, form, cookie) match rules as before. This generation only detects, so it stops none.']);
  has(text, ['are stopped as before', 'the generation blocks'], false);
  // The base only detects and the edit takes the match away: it matched, it was not stopped.
  text = await shown(tryAnswer({ mode: 'detect', edited_mode: 'detect', request: { effect: 'passes', base: seenOf({ kind: 'detected' }), edited: seenOf({ kind: 'allow', rule: null, rules: [], fixed: [], score: null }) }, samples: samples({ newly_passing: [{ name: 'XSS: script element', place: 'query' }] }) }));
  has(text, ['The base generation only detected: rules matched the content you pasted, but it did not stop the request. After this edit, no rule matches it.', 'These samples matched rules in the base generation, and match none after the edit.']);
  has(text, ['no rule stops the request', 'no longer stopped'], false);
  // A request that the base does not match, and that the edit matches in a generation that only detects.
  text = await shown(tryAnswer({ mode: 'block', edited_mode: 'detect', request: { effect: 'newly_stopped', base: seenOf({ kind: 'allow' }), edited: seenOf({ kind: 'detected' }) }, samples: samples({ newly_stopped: [{ name: 'PHP code', place: 'cookie' }] }) }));
  has(text, ['After this edit, rules match this request. The edited generation only detects, so the request is let through.', 'These samples match a rule after the edit, and did not before.']);
  has(text, ['newly stopped', 'stop this request'], false);
  // The base skips the inspection: the pasted request says nothing about the edit, and it is not told as one that is not stopped.
  text = await shown(tryAnswer({ request: { effect: 'not_reproduced', base: seenOf({ kind: 'bypassed', rule: null, rules: [], fixed: [] }), edited: seenOf({ kind: 'allow' }) } }));
  has(text, ['In the base generation, the request falls under a route that skips the inspection, so it is not inspected.']);
  has(text, ['does not stop the pasted content either'], false);
  // A request with no body has no form among the places of the samples.
  text = await shown(tryAnswer({ request: null, samples: samples({ tried: 18, places: ['query', 'cookie'] }) }));
  has(text, ['All 18 sample attacks (put in query, cookie) are stopped as before.']);
  has(text, ['(put in query, form, cookie)'], false);
  page.mounted.stop();
});

test('a result is cleared, with a word, when the scope, the argument or what was pasted changes, and "Clear what was pasted" empties the fields', async () => {
  setLanguage('en');
  const page = await tryPage();
  const result = () => page.root.textContent.includes('All 27 sample attacks');
  page.state.tryAnswer = tryAnswer({ request: null });
  await page.run();
  assert.equal(result(), true);
  // The scope of the exclusion changes the edit that was tried.
  const scope = page.root.querySelectorAll('select').find((item) => item.getAttribute('name') === 'scope');
  scope.value = 'arg';
  scope.dispatch('change');
  assert.deepEqual([result(), page.root.textContent.includes('The earlier result was cleared because the input or the edit changed.')], [false, true]);
  const arg = page.root.querySelectorAll('input').find((item) => item.getAttribute('name') === 'arg');
  arg.value = 'user.name';
  arg.dispatch('input');
  page.fill('query', 'a=1');
  await page.run();
  assert.equal(result(), true);
  // A field that was pasted into, and the argument, each take the result away.
  page.field('query').value = 'a=2';
  page.field('query').dispatch('input');
  assert.deepEqual([result(), page.root.textContent.includes('The earlier result was cleared')], [false, true]);
  await page.run();
  arg.value = 'user.id';
  arg.dispatch('input');
  assert.equal(result(), false);
  // "Clear what was pasted" empties every field that was pasted into and takes the result away without a word of its own.
  page.fill('query', 'a=1');
  page.fill('headers', 'X-A: b');
  page.fill('cookie', 'c=1');
  page.fill('body', 'x');
  await page.run();
  press(page.buttons('Clear what was pasted')[0]);
  assert.deepEqual(['query', 'headers', 'cookie', 'authorization', 'proxy-authorization', 'api-key', 'body-type', 'body', 'client'].map((name) => page.field(name).value), ['', '', '', '', '', '', '', '', '']);
  assert.equal(result(), false);
  // The hint says what stays, and to make the route before a secret is pasted.
  const text = page.root.textContent;
  for (const part of ['stay in the fields after a try until you leave this screen', 'make /api/try a bypass route']) assert.equal(text.includes(part), true, part);
  page.mounted.stop();
});

test('a line of a secret in the box of the headers is refused with a hint, and so are a Set-Cookie and a Host of another value', async () => {
  setLanguage('en');
  const page = await tryPage();
  // The first fault of a field is the one that is shown there.
  for (const [line, part] of [['X-Api-Key: zz-secret-zz', 'cannot be entered here'], ['Set-Cookie: a=b', 'Set-Cookie is a header of a response'], ['Host: other.example', 'is not the host of the request']]) {
    page.fill('headers', line);
    await page.run();
    assert.equal(page.root.textContent.includes(part), true, part);
  }
  assert.equal(page.state.tried.length, 0);
  assert.equal(page.root.textContent.includes('zz-secret-zz'), false);
  page.mounted.stop();
});

test('a try that fails says how, and the secrets are emptied whatever the end is; a second press while one runs sends nothing', async () => {
  setLanguage('en');
  const page = await tryPage({ describing: describeError });
  const ends = async (failure) => {
    page.state.tryFails = failure;
    page.fill('cookie', 'SESSION=secret-cookie-9');
    await page.run();
    assert.equal(page.field('cookie').value, '');
    return page.root.textContent;
  };
  let text = await ends(new ApiError('conflict', 409, 'a try is under way', { error: 'a try is under way' }));
  assert.equal(text.includes('Another try is under way. Try again when it has ended.'), true);
  text = await ends(new ApiError('forbidden', 403, '', null));
  assert.equal(text.includes('The WAF of the proxy refused this request') && text.includes('/api/try'), true);
  text = await ends(new ApiError('forbidden', 403, 'forbidden', { error: 'forbidden' }));
  assert.equal(text.includes('The WAF of the proxy refused'), false);
  text = await ends(new ApiError('refused', 422, 'the try failed', { error: 'the try failed', run: 'edited', failure: 'the inspector refused to start (exit code 11)', detail: 'rules build failed: duplicated rule id 941100' }));
  for (const part of ['The try failed.', 'The inspection with the edited generation failed:', 'exit code 11', 'duplicated rule id 941100']) assert.equal(text.includes(part), true, part);
  text = await ends(new ApiError('refused', 400, 'a header value has a control byte or is over 4096 bytes', { error: 'a header value has a control byte or is over 4096 bytes', subject: 'X-A' }));
  assert.equal(text.includes('A header value has a control character, or is over 4096 bytes.') && text.includes('X-A'), true);
  text = await ends(new ApiError('refused', 404, 'not found', { error: 'not found' }));
  assert.equal(text.includes('The base generation is not in the rules store.'), true);
  text = await ends(new ApiError('unknown', 0, '', null));
  assert.equal(text.length > 0, true);
  // While a try runs the button is off, a second press sends nothing, and an answer that comes after the screen was left is not drawn.
  const hold = gate();
  page.state.tryFails = null;
  page.state.tryAnswer = tryAnswer();
  page.state.tryGate = hold.promise;
  const before = page.state.tried.length;
  press(page.buttons('Try')[0]);
  await wait();
  assert.equal(page.buttons('Try')[0].disabled, true);
  press(page.buttons('Try')[0]);
  await wait();
  assert.equal(page.state.tried.length, before + 1);
  page.mounted.stop();
  hold.release();
  await wait();
  assert.equal(page.root.textContent.includes('All 27 sample attacks'), false);
});

test('the editor of a draft has the try in a panel of its own and a button in its band; it starts with the request of the log that the draft was made for, and tries the body that a saving would send', async () => {
  setLanguage('en');
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  forgetRuleDraft();
  const draft = new RuleDraft({ detail: fpDetail(CURRENT), session: null });
  draft.hint = { host: 'shop.example:8443', method: 'PATCH', path: '/orders/v1.json', arg: 'path' };
  assert.equal(draft.add({ name: 'fp-4001001.conf', placement: 'before', text: 'SecRule X "@rx y" "id:4001001"\n' }).ok, true);
  holdRuleDraft(draft);
  const tried = [];
  const api = {
    async call(method, path, body) {
      if (path === '/api/try') {
        tried.push(JSON.parse(JSON.stringify(body)));
        return tryAnswer();
      }
      if (path === '/api/config') return { proxy: { max_body: 1 << 24 } };
      return {};
    },
  };
  const status = () => ({ data: { engines: [{ engine: 'coraza', current: CURRENT, rollback_to: null }] }, error: null, at: new Date(0), busy: false });
  const ctx = { user: { name: 'ann', role: 'operator' }, api, status, onStatus: () => () => {}, refreshStatus: async () => {}, describe: String, navigate: () => {} };
  const root = document.createElement('main');
  document.body.append(root);
  const mounted = editScreens[0].mount(ctx, root, { id: CURRENT, query: {} });
  await wait();
  const field = (name) => ['input', 'textarea', 'select'].flatMap((tag) => root.querySelectorAll(tag)).find((item) => item.getAttribute('name') === `try-${name}`);
  assert.deepEqual([field('host').value, field('method').value, field('path').value, field('arg').value], ['shop.example:8443', 'PATCH', '/orders/v1.json', 'path']);
  // The button of the band opens the panel and puts the focus in it.
  const details = root.querySelectorAll('details').find((item) => item.querySelector('summary')?.textContent === 'Try this edit');
  assert.equal(details.open === true, false);
  press(root.querySelectorAll('button').find((item) => item.textContent === 'Try this edit'));
  assert.deepEqual([details.open, document.activeElement === field('host')], [true, true]);
  // A host that is not one is told at the field; with a good one, the body of the draft goes with the probe, and the password fields are empty after.
  field('host').value = 'bad host';
  field('cookie').value = 'SESSION=secret-cookie-3';
  press(root.querySelectorAll('button').find((item) => item.textContent === 'Try'));
  await wait();
  assert.deepEqual([tried.length, field('host').getAttribute('aria-invalid'), field('cookie').value], [0, 'true', 'SESSION=secret-cookie-3']);
  field('host').value = 'shop.example:8443';
  press(root.querySelectorAll('button').find((item) => item.textContent === 'Try'));
  await wait();
  await wait();
  assert.equal(tried.length, 1);
  assert.deepEqual([tried[0].base, tried[0].put.map((file) => file.path), tried[0].probe.arg, tried[0].probe.request.headers, field('cookie').value], [CURRENT, ['rules/fp-4001001.conf'], 'path', [{ name: 'Cookie', value: 'SESSION=secret-cookie-3' }], '']);
  assert.equal(root.textContent.includes('After this edit, no rule stops the request'), true);
  // The same body as a saving: the draft is not changed by a try.
  assert.deepEqual([tried[0].put, tried[0].load], [draft.build().body.put, draft.build().body.load]);
  assert.equal(heldRuleDraft(), draft);
  // Leaving the screen empties what was pasted.
  field('query').value = 'a=1';
  mounted.stop();
  assert.deepEqual([field('query').value, field('cookie').value], ['', '']);
  forgetRuleDraft();
});

test('a new search closes the panel and takes the rows of the earlier part away until its answer comes', async () => {
  const page = await candidateScreen({ records: [fpRecord({ id: 'a-0' })] });
  press(page.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  assert.notEqual(page.root.querySelector('pre'), null);
  const slow = gate();
  page.state.recordsGate = slow.promise;
  page.mounted.show({ id: null, query: { engine: 'modsecurity' } });
  await wait();
  assert.deepEqual([page.root.querySelector('pre'), page.buttons('Create an exclusion').length, page.root.textContent.includes('PATCH shop.example:8443')], [null, 0, false]);
  slow.release();
  await wait();
  await wait();
  assert.deepEqual([page.buttons('Create an exclusion').length, page.root.querySelector('pre')], [1, null]);
  page.mounted.stop();
});

test('records of an older search that arrive late do not replace those of the newer search', async () => {
  setLanguage('en');
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  forgetRuleDraft();
  const first = gate();
  let asked = 0;
  const api = {
    async call(method, path) {
      if (path.startsWith('/api/records?')) {
        asked += 1;
        if (asked === 1) {
          await first.promise;
          return { records: [fpRecord({ id: 'a-b1', path: '/old' })] };
        }
        return { records: [fpRecord({ id: 'a-b2', path: '/new' })] };
      }
      if (path === '/api/status') return { engines: [{ engine: 'coraza', current: CURRENT, rollback_to: null }] };
      throw new ApiError('not found', 404, 'not found', {});
    },
  };
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: (error) => String(error.sentence), navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const mounted = candidateScreens[0].mount(ctx, root, { id: null, query: {} });
  await wait();
  // A new search is made while the first is still waited for; the first answers last.
  mounted.show({ id: null, query: { engine: 'coraza' } });
  await wait();
  await wait();
  first.release();
  await wait();
  await wait();
  assert.deepEqual([root.textContent.includes('/new'), root.textContent.includes('/old')], [true, false]);
  mounted.stop();
});

test('the number of a file of the base that was taken out is not used again', async () => {
  const detail = fpDetail(CURRENT);
  detail.files.push({ path: 'rules/fp-4001001.conf', size: 10, sha256: 'x' });
  const base = new RuleDraft({ detail });
  base.remove('rules/fp-4001001.conf');
  holdRuleDraft(base);
  const page = await candidateScreen({ records: [fpRecord({ id: 'b-7' })], keepDraft: true });
  press(page.buttons('Create an exclusion')[0]);
  await wait();
  await wait();
  assert.equal(page.root.textContent.includes('File to add: rules/fp-4001002.conf'), true);
  press(page.buttons('Add to draft')[0]);
  await wait();
  await wait();
  assert.deepEqual([heldRuleDraft() === base, base.rules.filter((file) => !file.removed).map((file) => file.path).includes('rules/fp-4001002.conf'), page.navigated], [true, true, [`#/edit/${CURRENT}`]]);
  page.mounted.stop();
  forgetRuleDraft();
});

test('a part where no request that a rule judged was read says so, and a part whose requests have no rule to exclude says that', async () => {
  const none = await candidateScreen({ records: [] });
  assert.deepEqual(['There are no log entries of requests that a rule judged in this range.', 'None of the requests in this range has a rule'].map((part) => none.root.textContent.includes(part)), [true, false]);
  none.mounted.stop();
  const bare = await candidateScreen({ records: [fpRecord({ id: 'b-5', rules: [949110] }), fpRecord({ id: 'b-6', rules: [] })] });
  const text = bare.root.textContent;
  assert.deepEqual(['None of the requests in this range has a rule that can be excluded.', 'Requests whose log names no rule that can be excluded: 2', 'There are no log entries'].map((part) => text.includes(part)), [true, true, false]);
  bare.mounted.stop();
});

test('the list of generations is a table, and the address of one generation opens its detail and closes it again', async () => {
  setLanguage('en');
  const item = (fingerprint, current) => ({ fingerprint, made: 1_795_000_000, mode: 'block', engine: 'coraza', routes: 2, current, serving: current });
  const calls = [];
  const api = {
    async call(method, path) {
      calls.push(path);
      if (path === '/api/generations') return { reachable: true, generations: [item(FP, true), item(OTHER, false)] };
      if (path === '/api/status') return statusOf({ chosen: { coraza: FP }, rollback: { coraza: OTHER }, running: { coraza: FP } });
      return { ...item(path.slice(-64), false), load: ['a.conf'], files: [{ path: 'a.conf', size: 10, sha256: 'c'.repeat(64) }], routes: [{ path: '/x', action: 'bypass' }] };
    },
  };
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: String, refreshStatus() {}, navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = generationScreens[0].mount(ctx, root, { id: null, query: {} });
  await wait();
  assert.equal(root.querySelectorAll('[data-row]').length, 2);
  assert.equal(root.querySelector('table').className, 'tc-table tc-table--dense tc-table--fold');
  // The other generation can be chosen and deleted; the chosen one only says why it cannot be deleted.
  assert.equal(root.querySelectorAll('button').filter((item) => item.textContent === 'Switch').length, 1);
  assert.equal(root.textContent.includes('It is chosen, so it cannot be deleted.'), true);

  screen.show({ id: OTHER, query: {} });
  await wait();
  assert.equal(calls.includes(`/api/generations/${OTHER}`), true);
  assert.equal(root.textContent.includes(OTHER), true);
  assert.equal(root.querySelector('[data-row="' + OTHER + '"]').getAttribute('aria-selected'), 'true');
  screen.show({ id: null, query: {} });
  assert.equal(root.querySelector('[data-row="' + OTHER + '"]').getAttribute('aria-selected'), null);
  screen.stop();
});

const [C1, C2, M1, M2] = ['c', 'd', 'e', 'f'].map((digit) => digit.repeat(64));

/** A fake API for the screens of the generations and the history: the changes that are sent are kept in `sent`, and answered as the proxy does when it switches. */
function generationsApi(status, generations, sent) {
  return {
    async call(method, path, body) {
      if (method === 'POST') {
        sent.push([path, body]);
        const target = body.generation ?? body.engine;
        return { result: 'switched', engine: body.engine ?? generations.find((item) => item.fingerprint === body.generation).engine, from: body.expect ?? target, generation: target, chosen: true };
      }
      if (path === '/api/generations') return { reachable: true, generations };
      if (path === '/api/status') return status;
      if (path === '/api/history') return { entries: [] };
      throw new Error(path);
    },
  };
}

const generation = (fingerprint, engine, flags = {}) => ({ fingerprint, made: 1_795_000_000, mode: 'block', engine, routes: 0, current: false, serving: false, ...flags });

/** Mounts a screen of the generations (0) or of the history (1) over `status`, with `generations` listed; gives the screen, its root and what is sent. */
async function openGenerations(index, status, generations) {
  setLanguage('en');
  const sent = [];
  const ctx = { user: { name: 'ann', role: 'operator' }, api: generationsApi(status, generations, sent), describe: String, refreshStatus() {}, navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = generationScreens[index].mount(ctx, root, { id: null, query: {} });
  await wait();
  const buttons = (label, within = root) => within.querySelectorAll('button').filter((item) => item.textContent === label);
  /** What the confirmation says, and then the confirmation answered with the button `label`. */
  const confirm = async (label) => {
    const dialog = root.querySelector('dialog');
    const said = dialog.textContent;
    press(buttons(label, dialog)[0]);
    await wait();
    await wait();
    return said;
  };
  return { screen, root, sent, buttons, confirm };
}

test('a generation is chosen with the generation that is chosen for its engine, and with none for an engine that has none', async () => {
  // The list is the newest first: the generation of Coraza that is chosen comes before the ones of ModSecurity.
  const list = [generation(C1, 'coraza', { current: true, serving: true }), generation(M1, 'modsecurity', { current: true, serving: true }), generation(M2, 'modsecurity')];
  const both = statusOf({ chosen: { coraza: C1, modsecurity: M1 }, running: { coraza: C1, modsecurity: M1 } });
  const { screen, root, sent, buttons, confirm } = await openGenerations(0, both, list);
  const row = (fingerprint) => root.querySelector(`[data-row="${fingerprint}"]`);
  press(buttons('Switch', row(M2))[0]);
  await wait();
  assert.equal((await confirm('Switch')).includes('The rules store will choose the generation below'), true);
  assert.deepEqual(sent, [['/api/activate', { generation: M2, expect: M1 }]]);
  screen.stop();

  // No generation is chosen for ModSecurity: the request says so with a null, which is in the JSON, and the engine is started.
  const alone = await openGenerations(0, statusOf({ chosen: { coraza: C1 }, running: { coraza: C1 } }), [list[0], generation(M2, 'modsecurity')]);
  press(alone.buttons('Switch', alone.root.querySelector(`[data-row="${M2}"]`))[0]);
  await wait();
  const said = await alone.confirm('Start');
  for (const text of ['Start the engine?', 'No generation is chosen for ModSecurity yet', 'the whole proxy stops']) assert.equal(said.includes(text), true, text);
  assert.deepEqual(alone.sent, [['/api/activate', { generation: M2, expect: null }]]);
  assert.equal(JSON.stringify(alone.sent[0][1]).includes('"expect":null'), true);
  assert.equal(alone.root.textContent.includes(`The proxy is now running generation ${M2.slice(0, 12)} for ModSecurity.`), true);
  alone.screen.stop();

  // Chosen and not run: the engine is started with the generation that is chosen, and the list says it does not run.
  const started = await openGenerations(0, statusOf({ chosen: { coraza: C1, modsecurity: M1 }, running: { coraza: C1 } }), [list[0], list[1]]);
  const chosenRow = started.root.querySelector(`[data-row="${M1}"]`);
  assert.equal(chosenRow.textContent.includes('Not running'), true);
  press(started.buttons('Start the engine', chosenRow)[0]);
  await wait();
  assert.equal((await started.confirm('Start')).includes('ModSecurity is not running in the proxy'), true);
  assert.deepEqual(started.sent, [['/api/activate', { generation: M1, expect: M1 }]]);
  started.screen.stop();
});

test('a refusal says what the proxy kept for the engine only as far as it was known before, and tells to choose the earlier generation again only when there is one', () => {
  setLanguage('en');
  const refused = (running, again) => outcomeView({ word: 'refused', ids: { from: again ? FP : OTHER, to: FP }, engine: 'modsecurity', running, chosen: true, unwritten: false, error: null }, String).textContent;
  const kept = refused(true, false);
  assert.equal(kept.includes('for ModSecurity, the proxy keeps running the generation it was running before') && kept.includes('choose generation'), true);
  // An engine that did not run is still not run, and with the same generation before and after there is none to choose again.
  const fresh = refused(false, true);
  assert.equal(fresh.includes('refused to start ModSecurity') && fresh.includes('Check the state on the Overview screen.') && !fresh.includes('choose generation'), true);
  // What was not known before is not said.
  const unsure = refused(null, false);
  assert.equal(unsure.includes('refused to switch ModSecurity') && !unsure.includes('the generation it was running before') && !unsure.includes('is not running'), true);
  assert.equal(refused(true, true).includes('Check the state on the Overview screen.'), true);
});

test('a proxy that cannot be reached is not said to leave the engine not running: what is asked for is a switch, and no start is told', async () => {
  const list = [generation(C2, 'coraza', { current: true }), generation(C1, 'coraza')];
  const away = statusOf({ chosen: { coraza: C2 }, rollback: { coraza: C1 }, proxy: null });
  const told = async (index, press_) => {
    const { screen, root, sent, buttons, confirm } = await openGenerations(index, away, list);
    press(press_(root, buttons));
    await wait();
    const said = await confirm('Cancel');
    assert.deepEqual(sent, []);
    screen.stop();
    return said;
  };
  const choose = await told(0, (root, buttons) => buttons('Switch', root.querySelector(`[data-row="${C1}"]`))[0]);
  assert.equal(choose.includes('Switch to this generation?'), true);
  const back = await told(1, (root, buttons) => buttons('Roll back')[0]);
  assert.equal(back.includes('Roll back Coraza to the previous generation?'), true);
  for (const said of [choose, back]) for (const text of ['not running', 'will start', 'the whole proxy stops']) assert.equal(said.includes(text), false, text);
});

test('a rollback is of one engine: its button names the engine and what is chosen for it, and an engine with nothing to go back to has none', async () => {
  const list = [generation(C2, 'coraza', { current: true, serving: true }), generation(C1, 'coraza'), generation(M2, 'modsecurity', { current: true, serving: true }), generation(M1, 'modsecurity')];
  const state = statusOf({ chosen: { coraza: C2, modsecurity: M2 }, rollback: { coraza: C1, modsecurity: M1 }, running: { coraza: C2, modsecurity: M2 } });
  const { screen, sent, buttons, confirm } = await openGenerations(1, state, list);
  assert.equal(buttons('Roll back').length, 2);
  // The first is the default engine, and it still names it.
  press(buttons('Roll back')[0]);
  await wait();
  assert.equal((await confirm('Roll back')).includes('Roll back Coraza to the previous generation?'), true);
  press(buttons('Roll back')[1]);
  await wait();
  await confirm('Roll back');
  assert.deepEqual(sent, [['/api/rollback', { engine: 'coraza', expect: C2 }], ['/api/rollback', { engine: 'modsecurity', expect: M2 }]]);
  screen.stop();

  // ModSecurity has nothing to go back to, so only Coraza has a button.
  const one = await openGenerations(1, statusOf({ chosen: { coraza: C2, modsecurity: M2 }, rollback: { coraza: C1 }, running: { coraza: C2, modsecurity: M2 } }), list);
  assert.equal(one.buttons('Roll back').length, 1);
  one.screen.stop();
});

test('a proxy that does not report its engines is offered no change, and the screens say why', async () => {
  const list = [generation(C2, 'coraza', { current: true }), generation(C1, 'coraza')];
  const old = statusOf({ chosen: { coraza: C2 }, rollback: { coraza: C1 }, running: null });
  for (const index of [0, 1]) {
    const { screen, root, buttons } = await openGenerations(index, old, list);
    for (const label of ['Switch to this generation', 'Switch', 'Apply to the proxy', 'Start the engine', 'Roll back']) assert.equal(buttons(label).length, 0, label);
    assert.equal(root.textContent.includes('This proxy does not report the state of its engines.'), true);
    screen.stop();
  }
});

test('the overview shows each engine that has something chosen or that runs, the default one marked, and says when the two processes have another default', async () => {
  setLanguage('en');
  const shown = (status) => {
    const root = document.createElement('main');
    document.body.append(root);
    const api = { call: async () => ({ managed: false }) };
    wafScreens[0].mount({ status: () => ({ data: status, error: null, at: new Date(0), busy: false }), onStatus: () => () => {}, refreshStatus() {}, describe: String, api }, root);
    return root;
  };
  const marks = (root) => root.querySelectorAll('span').filter((item) => item.textContent === 'Default').length;
  // Nothing is chosen or run for ModSecurity: only Coraza, the default engine, is there.
  const one = shown(statusOf({ chosen: { coraza: FP }, running: { coraza: FP } }));
  assert.equal(one.textContent.includes('ModSecurity'), false);
  assert.equal(marks(one), 1);
  // The proxy does not report its engines: it is told once for the panel, and for each engine that what the proxy serves is not known.
  const old = shown(statusOf({ chosen: { coraza: FP }, running: null }));
  for (const text of ['This proxy does not report the state of its engines.', 'This engine\'s running generation could not be read from the proxy.']) assert.equal(old.textContent.includes(text), true, text);
  // ModSecurity has a generation chosen and the proxy does not run it: it is there, and the way to start it is said.
  const two = shown(statusOf({ chosen: { coraza: FP, modsecurity: OTHER }, running: { coraza: FP } }));
  assert.equal(two.textContent.includes('ModSecurity'), true);
  assert.equal(two.textContent.includes('This engine has a chosen generation but is not running in the proxy.'), true);
  // The proxy runs another default engine than the admin process names: neither is marked, and it is said.
  const apart = shown(statusOf({ chosen: { coraza: FP }, running: { coraza: FP }, proxy: { engine: 'modsecurity' } }));
  assert.equal(marks(apart), 0);
  assert.equal(apart.textContent.includes('The admin process and the proxy have different default engines.'), true);
  // An engine that runs with no generation chosen is told, and the bar is not told of a difference.
  const bare = shown(statusOf({ chosen: {}, running: { coraza: FP } }));
  assert.equal(bare.textContent.includes('No generation is chosen. If the proxy is restarted, this engine will not start.'), true);
});

test('the engine of an import starts as the default engine that the status names', async () => {
  setLanguage('en');
  const ctx = { user: { name: 'ann', role: 'operator' }, api: { call: async () => statusOf({ name: 'modsecurity', chosen: { modsecurity: FP }, running: { modsecurity: FP } }) }, describe: String, refreshStatus() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = importScreens[0].mount(ctx, root, { id: null, query: {} });
  await wait();
  assert.equal(root.querySelectorAll('select').find((item) => item.getAttribute('name') === 'engine').value, 'modsecurity');
  assert.equal(root.textContent.includes('different default engines'), false);
  screen.stop();
  // The two processes have another default engine: none is the default one (the engine of the proxy is not taken for it), and that is said.
  const apart = { ...ctx, api: { call: async () => statusOf({ name: 'coraza', chosen: { coraza: FP }, running: { coraza: FP }, proxy: { engine: 'modsecurity' } }) } };
  const other = document.createElement('main');
  document.body.append(other);
  const second = importScreens[0].mount(apart, other, { id: null, query: {} });
  await wait();
  assert.notEqual(other.querySelectorAll('select').find((item) => item.getAttribute('name') === 'engine').value, 'modsecurity');
  assert.equal(other.textContent.includes('The admin process and the proxy have different default engines.'), true);
  second.stop();
});

test('the page opens the shell for the role of the user, follows the address, and takes a new language without drawing again', async () => {
  const answer = (body) => ({ status: 200, headers: { get: (name) => (name === 'content-type' ? 'application/json' : null) }, json: async () => body });
  const asked = [];
  let role = 'viewer';
  globalThis.fetch = async (path) => {
    asked.push(path);
    if (path === '/api/session') return answer({ name: 'ann', role, state: 'active', csrf: 'tok', mfa: false });
    if (path === '/api/managed') return answer({ managed: false });
    if (path === '/api/status') return answer(statusOf({ chosen: { coraza: FP }, running: { coraza: FP } }));
    return answer({ reachable: true, generations: [], entries: [], records: [], next: null });
  };
  const hash = { handlers: [] };
  globalThis.location = { hash: '' };
  globalThis.history = { replaceState: (state, title, value) => (globalThis.location.hash = value) };
  globalThis.addEventListener = (type, handler) => hash.handlers.push(handler);
  globalThis.removeEventListener = (type, handler) => hash.handlers.splice(hash.handlers.indexOf(handler), 1);
  document.getElementById = () => app;
  setLanguage('en');
  const app = document.createElement('div');
  document.body.append(app);
  start(app);
  await wait();
  await wait();

  const links = () => app.querySelectorAll('a').filter((link) => link.getAttribute('data-screen') !== null);
  // A viewer is offered the screens that a viewer may open, and no others; the address is made right at the start.
  assert.deepEqual(links().map((link) => link.getAttribute('data-screen')), ['overview', 'generations', 'history', 'records', 'candidates', 'upstream-state', 'managed', 'managed-history', 'account']);
  assert.equal(globalThis.location.hash, '#/overview');
  assert.equal(links()[0].getAttribute('aria-current'), 'page');
  const main = app.querySelector('main');
  assert.equal(main.querySelector('h1').textContent, 'Overview');

  // The address changes: the screen of it is shown, and the menu says where the user is.
  globalThis.location.hash = '#/generations';
  hash.handlers.forEach((handler) => handler());
  await wait();
  assert.equal(main.querySelector('h1').textContent, 'Rule generations');
  assert.deepEqual(links().map((link) => link.getAttribute('aria-current')), [null, 'page', null, null, null, null, null, null, null]);
  // A value that is not of its form is dropped from the address and told.
  globalThis.location.hash = '#/generations/not-a-fingerprint';
  hash.handlers.forEach((handler) => handler());
  assert.equal(globalThis.location.hash, '#/generations');
  assert.equal(app.textContent.includes('Removed the invalid parts of the address.'), true);
  // The content of a version is not for a viewer: its name is dropped from the address and told, and it is not asked for.
  globalThis.location.hash = `#/managed/${FP}`;
  hash.handlers.forEach((handler) => handler());
  await wait();
  await wait();
  assert.equal(globalThis.location.hash, '#/managed');
  assert.equal(app.textContent.includes('Removed the invalid parts of the address.'), true);
  assert.equal(asked.includes(`/api/managed/versions/${FP}`), false);
  globalThis.location.hash = '#/generations';
  hash.handlers.forEach((handler) => handler());
  await wait();

  // The language is switched: the words change where they are, and the elements, and what was typed, stay.
  const filter = main.querySelector('input');
  filter.value = 'typed';
  const menu = links()[1];
  const select = app.querySelector('select');
  select.value = 'ja';
  select.dispatch('change');
  assert.equal(main.querySelector('h1').textContent, 'ルールの世代');
  assert.equal(links()[1], menu);
  assert.equal(menu.textContent, 'ルールの世代');
  assert.equal(main.querySelector('input'), filter);
  assert.equal(filter.value, 'typed');
  setLanguage('en');
  void role;
});

test('while a job runs, the screen of the versions holds its buttons and says nothing of a difference', async () => {
  setLanguage('en');
  const job = { kind: 'activate', actor: 'ann', from: FP, to: OTHER, started: 1, state: 'running' };
  const spare = 'c'.repeat(64);
  const api = {
    async call(method, path) {
      if (path === '/api/managed') return { managed: true, current: FP, serving: OTHER, reachable: true, reloading: false, rollback_to: null, job };
      if (path === '/api/managed/versions') return { reachable: true, versions: [{ name: FP, made: 1, current: true, serving: false }, { name: OTHER, made: 1, current: false, serving: true }, { name: spare, made: 1, current: false, serving: false }] };
      if (path === '/api/status') return { proxy: { config: 'c'.repeat(64) } };
      return { sha256: 'c'.repeat(64), forward: {} };
    },
  };
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: String, refreshStatus() {}, navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = managedScreens[0].mount(ctx, root, { id: null, query: {} });
  await wait();
  await wait();
  await wait();
  const apply = root.querySelectorAll('button').filter((item) => item.textContent === 'Apply this version');
  assert.equal(apply.length, 2);
  assert.equal(apply.every((item) => item.disabled), true);
  // Only the version that is neither selected nor running may be removed, and not while the job runs.
  const remove = root.querySelectorAll('button').filter((item) => item.textContent === 'Remove this version');
  assert.equal(remove.length, 1);
  assert.equal(remove[0].disabled, true);
  assert.equal(root.textContent.includes('The selected version and the running version differ.'), false);
  screen.stop();
});

/** A fake API for the screen of the versions, where the two versions `FP` (selected) and `OTHER` (running) differ. */
function differingApi(asked = []) {
  return {
    async call(method, path) {
      asked.push(path);
      if (path === '/api/managed') return { managed: true, current: FP, serving: OTHER, reachable: true, reloading: false, rollback_to: null, job: null };
      if (path === '/api/managed/versions') return { reachable: true, versions: [{ name: FP, made: 1, current: true, serving: false }, { name: OTHER, made: 1, current: false, serving: true }] };
      if (path === '/api/status') return { proxy: { config: 'c'.repeat(64) } };
      if (path === `/api/managed/versions/${OTHER}`) return { name: OTHER, made: 1, current: false, serving: true, version: { sites: [], upstreams: {}, routes: [], default_upstream: 'a', secret: 'the secret', block_response: { content_type: 'text/plain', body: 'Blocked' }, reputation: false } };
      return { sha256: 'c'.repeat(64), forward: {} };
    },
  };
}

test('a viewer is not asked about the file, gets no way to correct a difference and no way to the content of a version', async () => {
  setLanguage('en');
  const asked = [];
  const ctx = { user: { name: 'ann', role: 'viewer' }, api: differingApi(asked), describe: String, refreshStatus() {}, navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = managedScreens[0].mount(ctx, root, { id: null, query: {} });
  await wait();
  await wait();
  await wait();
  assert.equal(root.textContent.includes('The selected version and the running version differ.'), true);
  assert.equal(asked.includes('/api/config'), false);
  assert.deepEqual(root.querySelectorAll('button').filter((item) => ['Apply the selected version again', 'Select the running version', 'Apply this version'].includes(item.textContent)), []);
  assert.deepEqual(root.querySelectorAll('a').filter((link) => /^#\/managed\/[0-9a-f]{64}$/.test(link.getAttribute('href'))), []);
  screen.stop();
});

test('an admin process that runs without the managed configuration is told so, with the steps that start it, on the screens of the versions, the history and the draft', async () => {
  setLanguage('en');
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  const api = {
    async call(method, path) {
      if (path === '/api/managed') return { managed: false };
      if (path === '/api/managed/history') throw new ApiError('conflict', 409, 'the configuration has no managed object');
      return {};
    },
  };
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: String, refreshStatus() {}, navigate() {} };
  for (const id of ['managed', 'managed-history', 'routes']) {
    const root = document.createElement('main');
    document.body.append(root);
    const screen = managedScreens.find((item) => item.id === id).mount(ctx, root, { id: null, query: {} });
    await wait();
    await wait();
    assert.equal(root.textContent.includes('The admin process started without the managed configuration.'), true, id);
    assert.equal(root.textContent.includes('Create the first version from that JSON file with the managed import and managed activate commands.'), true, id);
    assert.equal(root.querySelectorAll('a').some((link) => link.getAttribute('href') === '#/config'), true, id);
    screen.stop();
  }
});

test('once the content of a version is closed, nothing that the screen keeps reaches it', async () => {
  setLanguage('en');
  const ctx = { user: { name: 'ann', role: 'operator' }, api: differingApi(), describe: String, refreshStatus() {}, navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = managedScreens[0].mount(ctx, root, { id: OTHER, query: {} });
  await wait();
  await wait();
  await wait();
  const pre = root.querySelector('pre');
  assert.equal(pre.textContent.includes('the secret'), true);
  // A version that has one of the two response bodies tells each as it is.
  const valueOf = (label) => {
    const name = root.querySelectorAll('dt').find((item) => item.textContent === label);
    return name.parent.children[name.parent.children.indexOf(name) + 1].textContent;
  };
  assert.deepEqual([valueOf('Global block response'), valueOf('Global upstream error response')], ['Set', 'Not set']);
  assert.equal(valueOf('Global IP reputation'), 'Disabled');
  let panel = pre;
  while (panel.tag !== 'section') panel = panel.parent;
  const foot = panel.querySelector('[class="tc-panel__foot"]');
  const states = panel.querySelector('[class="tc-actions"]').children[0];
  const apply = foot.querySelector('button');
  assert.equal(apply.textContent, 'Apply this version');
  screen.show({ id: null, query: {} });
  const top = (node) => {
    let at = node;
    while (at.parent !== null) at = at.parent;
    return at;
  };
  for (const node of [foot, states, apply]) assert.equal(top(node).querySelector('pre'), null);
  assert.equal(root.querySelector('pre'), null);
  screen.stop();
});

test('the outcome of a job with a result that this page does not know is told as such, with the word as it came', () => {
  setLanguage('en');
  const box = jobResult({ state: 'ended', result: 'a new word', from: FP, to: OTHER });
  assert.equal(box.textContent.includes('The result is not recognized.'), true);
  assert.equal(box.textContent.includes('a new word'), true);
  // A word of an object's prototype is no result.
  assert.equal(jobResult({ state: 'ended', result: 'constructor', from: FP, to: OTHER }).textContent.includes('The result is not recognized.'), true);
});

test('the detail of a job is told in words when the dictionaries have the sentence, and as it came when they do not', () => {
  setLanguage('en');
  const ended = (detail) => jobResult({ state: 'ended', result: 'refused', reason: 'thread', detail, from: FP, to: OTHER });
  const codes = (box) => box.querySelectorAll('code').map((node) => node.textContent);
  const known = ended('the reload thread cannot be started');
  assert.deepEqual([codes(known), known.textContent.includes('The thread that reloads the configuration cannot be started.')], [['thread'], true]);
  assert.deepEqual(codes(ended('a sentence that nobody has')), ['thread', 'a sentence that nobody has']);
});

test('a removal that did not clean up says so, and one with a 503 or with no answer that names the version is not known', () => {
  setLanguage('en');
  const text = (body, error = null) => mount(document.createElement('div'), removalView(FP, { body, error }, (failure) => failure.sentence)).textContent;
  const unclean = 'The files that are no longer used could not all be cleaned up.';
  const lost = 'it is not known whether the version was removed';
  assert.equal(text({ removed: FP, cleaned: true }).includes(unclean), false);
  assert.equal(text({ removed: FP, cleaned: false }).includes(unclean), true);
  // A 503 also comes when the time of the answer is over and the removal goes on: it is not told as a refusal.
  assert.equal(text(null, new ApiError('unavailable', 503, 'unavailable')).includes(lost), true);
  assert.equal(text({ removed: OTHER, cleaned: true }).includes(lost), true);
  assert.equal(text(null, new ApiError('conflict', 409, 'the managed version is in use')), 'the managed version is in use');
});

test('the values of the configuration file number a list from 1 and stop drawing below sixteen levels', () => {
  const list = valueTree(['a', 'b']);
  assert.deepEqual(list.querySelectorAll('dt').map((node) => node.textContent), ['1', '2']);
  assert.equal(list.className, 'tc-kv tc-kv--tree tc-kv--numbered');
  // `nested(n)` is n objects, one in the other, with a value in the last: the value is at level n + 1.
  const nested = (n) => {
    let value = 'the end';
    for (let i = 0; i < n; i += 1) value = { a: value };
    return value;
  };
  assert.equal(valueTree(nested(15)).textContent.includes('the end'), true);
  const deep = valueTree(nested(16));
  assert.equal(deep.textContent.includes('the end'), false);
  assert.equal(deep.textContent.includes('…'), true);
});

test('a form that is sent with a field empty says which field and why, puts the focus on the first, and sends nothing', async () => {
  setLanguage('en');
  const sent = [];
  globalThis.fetch = async (path, init) => {
    sent.push(`${init.method} ${path}`);
    return { status: 401, headers: { get: () => 'application/json' }, json: async () => ({ error: 'unauthorized' }) };
  };
  const app = document.createElement('div');
  document.body.append(app);
  document.getElementById = () => app;
  start(app);
  await wait();
  await wait();
  const form = app.querySelector('form');
  const [name, password] = form.querySelectorAll('input');
  assert.equal(form.getAttribute('novalidate'), '');
  form.dispatch('submit');
  assert.equal(name.getAttribute('aria-invalid'), 'true');
  assert.equal(password.getAttribute('aria-invalid'), 'true');
  assert.equal(document.activeElement, name);
  const message = app.querySelector(`[id="${name.getAttribute('aria-describedby')}"]`);
  assert.equal(message.textContent, 'Fill in this field.');
  assert.deepEqual(sent, ['GET /api/session']);
  // Once the field is filled, the error goes.
  name.value = 'ann';
  password.value = 'secret secret';
  form.dispatch('submit');
  assert.equal(name.getAttribute('aria-invalid'), null);
  await wait();
  assert.deepEqual(sent, ['GET /api/session', 'POST /api/login']);
  assert.equal(password.value, '');
});

test('the import form tells a missing rule file at the field, a line of routes with a host and no path at the line, and sends neither', async () => {
  setLanguage('en');
  const ctx = {
    user: { name: 'ann', role: 'operator' },
    api: { call: async () => ({ crs: { available: false, files: [] } }) },
    describe: String,
    refreshStatus() {},
  };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = importScreens[0].mount(ctx, root, { id: null, query: {} });
  await wait();
  const buttons = (label) => root.querySelectorAll('button').filter((item) => item.textContent === label);
  press(buttons('Add a route')[0]);
  const hosts = root.querySelectorAll('input').filter((input) => input.getAttribute('name') === 'route-host');
  assert.equal(hosts.length, 2);
  hosts[0].value = 'a.example.com';
  hosts[0].dispatch('input');
  const form = root.querySelector('form');
  form.dispatch('submit');
  await wait();
  const rules = root.querySelectorAll('input').find((input) => input.getAttribute('type') === 'file');
  assert.equal(rules.getAttribute('aria-invalid'), 'true');
  const paths = root.querySelectorAll('input').filter((input) => input.getAttribute('name') === 'route-path');
  assert.equal(paths[0].getAttribute('aria-invalid'), 'true');
  assert.equal(paths[1].getAttribute('aria-invalid'), null);
  assert.equal(document.activeElement, rules);
  screen.stop();
});

test('the block of the trial of an import is offered to be accepted only while the form is as it was sent, or as it was drawn for an import of an earlier screen', async () => {
  setLanguage('en');
  // `whileRead` is called once, when a file is being read.
  let whileRead = null;
  globalThis.FileReader = class {
    readAsArrayBuffer(file) {
      whileRead?.();
      whileRead = null;
      this.result = file.bytes;
      this.onload();
    }
  };
  const trial = { passed: false, failure: 'probe: blocked by rule 1 in phase 2, status 403', accepted: [] };
  const sent = [];
  const ctx = {
    user: { name: 'ann', role: 'operator' },
    api: {
      call: (method, path, body) => (method === 'POST' ? new Promise((resolve, reject) => sent.push({ body, refuse: () => reject(new ApiError('refused', 422, 'the trial failed', { trial })) })) : Promise.resolve({ crs: { available: false, files: [] } })),
    },
    describe: String,
    refreshStatus() {},
  };
  const opened = async () => {
    const root = document.createElement('main');
    document.body.append(root);
    const screen = importScreens[0].mount(ctx, root, { id: null, query: {} });
    await wait();
    const buttons = (label) => root.querySelectorAll('button').filter((item) => item.textContent === label);
    const send = async () => {
      root.querySelector('form').dispatch('submit');
      await wait();
      await wait();
    };
    return { root, screen, buttons, send };
  };
  const refuse = async () => {
    sent.at(-1).refuse();
    await wait();
    await wait();
  };
  const changed = 'The form changed after the import started';
  const first = await opened();
  const engine = first.root.querySelector('select');
  engine.value = 'coraza';
  engine.dispatch('change');
  const rules = first.root.querySelectorAll('input').find((input) => input.getAttribute('type') === 'file');
  rules.files = [{ name: 'a.conf', size: 1, bytes: new Uint8Array([35]).buffer }];
  rules.dispatch('change');
  // The form is as it was sent: the block may be accepted. A change of the form takes the offer away.
  await first.send();
  await refuse();
  assert.deepEqual([sent.length, first.buttons('Accept the block and import').length, first.root.textContent.includes(changed)], [1, 1, false]);
  engine.dispatch('change');
  assert.equal(first.buttons('Accept the block and import').length, 0);
  // The form was changed while the import went: the refusal is told, and the block is not offered.
  await first.send();
  engine.dispatch('change');
  await refuse();
  assert.deepEqual([sent.length, first.buttons('Accept the block and import').length, first.root.textContent.includes(changed), first.root.textContent.includes('the trial failed')], [2, 0, true, true]);
  // So it is when the form was changed while the files were being read, before the request went.
  whileRead = () => engine.dispatch('change');
  await first.send();
  await refuse();
  assert.deepEqual([sent.length, first.buttons('Accept the block and import').length, first.root.textContent.includes(changed)], [3, 0, true]);
  // The user left the screen while the import went: the next one, whose form nobody has touched, offers it.
  await first.send();
  first.screen.stop();
  const second = await opened();
  await refuse();
  assert.deepEqual([sent.length, second.buttons('Accept the block and import').length], [4, 1]);
  second.screen.stop();
  delete globalThis.FileReader;
});

test('the block of a trial is offered to be accepted only for the draft as it was sent, and is sent again only if it still is', async () => {
  setLanguage('en');
  const { Teller } = await import('../js/waf/edit/save.js');
  const { forgetRuleDraft, holdRuleDraft } = await import('../js/waf/edit/draft.js');
  const draft = { revision: 1, changed: false };
  holdRuleDraft(draft);
  const sent = [];
  const ctx = { api: { call: async (method, path, body) => sent.push(body) }, describe: String, refreshStatus() {} };
  const [results, offer, layer] = [document.createElement('div'), document.createElement('div'), document.createElement('div')];
  document.body.append(results, offer, layer);
  const teller = new Teller(ctx, { results, offer, layer, alive: () => true });
  const trial = { passed: false, failure: 'probe: blocked by rule 1 in phase 2, status 403', accepted: [] };
  const refused = (kind, revision) => ({ body: null, error: new ApiError('refused', 422, 'the trial failed', { trial }), request: { base: 'x' }, kind, draft: kind === 'edit' ? draft : null, revision, kept: false });
  // What `tell` does with the end of a saving that waits (the end is not put in `saved`, which a screen that was left may still watch).
  const told = async (end) => {
    teller.withdraw();
    await teller.refused(end);
    return offer.querySelectorAll('button');
  };
  const yes = async () => {
    press(layer.querySelector('dialog').querySelectorAll('button').find((item) => item.textContent === 'Accept the block and save'));
    await wait();
    await wait();
  };

  // The draft is as it was sent: the block may be accepted, and the same request is sent with it accepted.
  press((await told(refused('edit', 1)))[0]);
  await wait();
  await yes();
  assert.deepEqual(sent, [{ base: 'x', accept_block: true }]);
  // The saving was made, so the draft was given up; the rest is for a draft that is held again.
  holdRuleDraft(draft);
  // The draft was changed while the request went, so the block was found for another draft: the refusal is told, the user is told to try again, and the block is not offered.
  const changed = 'The draft changed after the trial started';
  draft.revision = 2;
  assert.equal((await told(refused('edit', 1))).length, 0);
  assert.deepEqual([results.textContent.includes('the trial failed'), offer.textContent.includes(changed)], [true, true]);
  // The draft was changed while the question was asked: nothing is sent.
  press((await told(refused('edit', 2)))[0]);
  await wait();
  draft.revision = 3;
  await yes();
  assert.deepEqual([sent.length, offer.querySelectorAll('button').length, offer.textContent.includes(changed)], [1, 0, true]);
  // Another draft took its place.
  forgetRuleDraft();
  assert.equal((await told(refused('edit', 3))).length, 0);
  // An upgrade has no draft, and is offered as it was.
  assert.equal((await told(refused('upgrade', null))).length, 1);
  teller.stop();
});

test('the page forgets the user of a session that ended without a 401, so that whoever signs in next is the user of the new session', async () => {
  setLanguage('en');
  const json = (status, body) => ({ status, headers: { get: (name) => (name === 'content-type' ? 'application/json' : null) }, json: async () => body });
  const asked = [];
  globalThis.fetch = async (path) => {
    asked.push(path);
    // A password that must be changed, and a session that the API could not make again (its token is null).
    if (path === '/api/session') return json(200, { name: 'ann', role: 'operator', state: 'must_change', csrf: 'token-ann', mfa: false, must_change: true });
    if (path === '/api/account/password') return json(200, { csrf: null });
    if (path === '/api/login') return json(200, { name: 'bob', role: 'operator', csrf: 'token-bob', mfa: 'off', must_change: false });
    if (path === '/api/managed') return json(200, { managed: false });
    return json(200, { reachable: true, generations: [], entries: [], records: [], next: null });
  };
  globalThis.location = { hash: '' };
  globalThis.history = { replaceState: (state, title, value) => (globalThis.location.hash = value) };
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  const app = document.createElement('div');
  document.body.append(app);
  document.getElementById = () => app;
  const page = start(app);
  await wait();
  await wait();
  const [current, next, again] = app.querySelectorAll('input').filter((input) => input.getAttribute('type') === 'password');
  [current.value, next.value, again.value] = ['an old password', 'a new password 1', 'a new password 1'];
  // A change that is on its way when the sign-in ends does not hold back the next user.
  working.start('activate');
  app.querySelector('form').dispatch('submit');
  await wait();
  await wait();
  assert.equal(app.querySelector('main').querySelector('h1').textContent, 'Log in');
  // A change that ends now asks for the status too: nobody is signed in, so nothing is read.
  await page.refreshStatus();
  assert.equal(asked.includes('/api/status'), false);
  const [name, password] = app.querySelector('form').querySelectorAll('input');
  [name.value, password.value] = ['bob', 'secret secret'];
  app.querySelector('form').dispatch('submit');
  await wait();
  await wait();
  assert.equal(app.querySelectorAll('button').some((item) => item.textContent === 'Log out'), true);
  assert.equal(app.textContent.includes('Your session has ended'), false);
  const held = working.name;
  forgetWorking();
  assert.equal(held, null);
});

test('the screen of the upstream groups makes a draft from the selected version, and a refusal of a check is told at its field', async () => {
  setLanguage('en');
  // A draft with changes makes the page ask before it goes away, and these are what the fake page has for that.
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  const server = { address: '127.0.0.1:8080', weight: 1, max_fails: 1, fail_timeout_ms: 10000, backup: false };
  const version = { sites: [], upstreams: { app: { servers: [server] } }, routes: [], default_upstream: '' };
  const sent = [];
  const api = {
    async call(method, path, body) {
      if (method === 'POST') {
        sent.push(path, body);
        throw new ApiError('refused', 400, 'a server port is 0', { error: 'a server port is 0', at: 'upstreams.app.servers[0].address' });
      }
      if (path === '/api/managed') return { managed: true, current: FP, serving: FP, reachable: true, reloading: false, rollback_to: null, job: null };
      if (path === `/api/managed/versions/${FP}`) return { name: FP, made: 1, current: true, serving: true, version };
      if (path === '/api/status') return { proxy: { config: 'c'.repeat(64) } };
      return { sha256: 'c'.repeat(64), forward: {}, proxy: { max_body: 1_000_000 } };
    },
  };
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: (error) => lazy(() => error.sentence), refreshStatus() {}, navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = managedScreens.find((item) => item.id === 'upstreams').mount(ctx, root, { id: null, query: {} });
  await wait();
  await wait();
  await wait();
  assert.equal(heldDraft().base, FP);
  assert.equal(root.querySelectorAll('[data-row]').length, 1);
  assert.equal(root.querySelector('table').className, 'tc-table tc-table--fold');
  const pressed = (label) => press(root.querySelectorAll('button').find((item) => item.textContent === label));
  // The panel of the group opens and takes the focus; what is typed goes to the draft, and the field stays where it is.
  pressed('Edit');
  const addressOf = () => root.querySelectorAll('input').find((input) => input.value.startsWith('127.0.0.1'));
  const address = addressOf();
  assert.equal(address.isConnected, true);
  address.value = '127.0.0.1:0';
  address.dispatch('input');
  assert.equal(heldDraft().changed, true);
  assert.equal(heldDraft().revision, 1);
  assert.equal(address.isConnected, true);
  // The panel is closed, so the refusal of the check has to open it again.
  pressed('Close');
  assert.equal(addressOf(), undefined);
  pressed('Check');
  await wait();
  await wait();
  assert.equal(sent[0], '/api/managed/check');
  assert.equal(sent[1].expect, FP);
  assert.equal(sent[1].version.upstreams.app.servers[0].address, '127.0.0.1:0');
  assert.deepEqual(sent[1].files, []);
  const refused = addressOf();
  assert.equal(refused.value, '127.0.0.1:0');
  assert.equal(refused.getAttribute('aria-invalid'), 'true');
  assert.equal(root.querySelector(`[id="${refused.getAttribute('aria-describedby')}"]`).textContent, 'a server port is 0');
  assert.equal(document.activeElement, refused);
  // The list says where the error is, and the field that is corrected no longer says it.
  assert.equal(root.querySelector('[data-row]').textContent.includes('Has an error'), true);
  refused.value = '127.0.0.1:8081';
  refused.dispatch('input');
  assert.equal(refused.getAttribute('aria-invalid'), null);
  // Choosing the default group is told in the list, and the choice stays where it is, with the focus.
  const choice = root.querySelector('select');
  choice.focus();
  choice.value = String(heldDraft().groups[0].cid);
  choice.dispatch('change');
  assert.equal(heldDraft().defaultRef.cid, heldDraft().groups[0].cid);
  assert.equal(root.querySelector('select'), choice);
  assert.equal(document.activeElement, choice);
  assert.equal(root.querySelector('[data-row]').textContent.includes('Default'), true);
  screen.stop();
  assert.equal(forgetDraft(), true);
});

/**
 * A screen of the draft on the fake page, with an API that gives `version`, and answers a check with the 400 for `at` (and
 * `sentence`). `status` is the answer of `GET /api/status` and `config` what `GET /api/config` adds to its answer. `answer`, when it is given
 * (or when the function that is given gives something), is the answer of a check in the place of the refusal.
 */
async function editScreen(id, version, refusal, { status = { proxy: { config: 'c'.repeat(64) } }, config = {}, answer = null } = {}) {
  setLanguage('en');
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  const sent = [];
  const api = {
    async call(method, path, body) {
      if (method === 'POST') {
        sent.push(path, body);
        const given = typeof answer === 'function' ? answer() : answer;
        if (given !== null) return given;
        const { at, sentence } = refusal();
        throw new ApiError('refused', 400, sentence, { error: sentence, at });
      }
      if (path === '/api/managed') return { managed: true, current: FP, serving: FP, reachable: true, reloading: false, rollback_to: null, job: null };
      if (path === `/api/managed/versions/${FP}`) return { name: FP, made: 1, current: true, serving: true, version };
      if (path === '/api/status') return status;
      return { sha256: 'c'.repeat(64), forward: {}, proxy: { max_body: 1_000_000 }, ...config };
    },
  };
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: (error) => lazy(() => error.sentence), refreshStatus() {}, navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = managedScreens.find((item) => item.id === id).mount(ctx, root, { id: null, query: {} });
  await wait();
  await wait();
  await wait();
  const pressed = (label) => press(root.querySelectorAll('button').find((item) => item.textContent === label));
  /** The control of the field whose name starts with `label`. */
  const control = (label) => {
    const name = root.querySelectorAll('label').find((item) => item.textContent.startsWith(label));
    return root.querySelector(`[id="${name.getAttribute('for')}"]`);
  };
  const errorOf = (input) => root.querySelector(`[id="${input.getAttribute('aria-describedby')}"]`).textContent;
  return { root, screen, sent, pressed, control, errorOf };
}

const groupOfOne = { app: { servers: [{ address: '127.0.0.1:8080', weight: 1, max_fails: 1, fail_timeout_ms: 10000, backup: false }] } };

test('the screen of the sites opens a site, and a refusal of a check names the line of the box of its host', async () => {
  const version = { sites: [{ name: 'main', hosts: ['a.example', 'b.example'], certificate: { chain: 'c'.repeat(64), key: 'd'.repeat(64) } }], upstreams: groupOfOne, routes: [], default_upstream: '' };
  const { root, screen, sent, pressed, control, errorOf } = await editScreen('sites', version, () => ({ at: 'sites[0].hosts[1]', sentence: 'a site host is written twice in the sites' }));
  assert.equal(heldDraft().sites.length, 1);
  assert.equal(root.querySelector('[data-row]').textContent.includes('a.example and 1 more'), true);
  pressed('Edit');
  const hosts = control('Hosts');
  assert.equal(hosts.value, 'a.example\nb.example');
  hosts.value = 'a.example\n\nc.example';
  hosts.dispatch('input');
  assert.equal(heldDraft().revision, 1);
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.equal(sent[0], '/api/managed/check');
  assert.deepEqual(sent[1].version.sites[0].hosts, ['a.example', 'c.example']);
  assert.deepEqual(sent[1].version.sites[0].certificate, { chain: 'c'.repeat(64), key: 'd'.repeat(64) });
  // The panel opens again for the fault; the number of the API is turned into the line that the box shows.
  const refused = control('Hosts');
  assert.equal(refused.getAttribute('aria-invalid'), 'true');
  assert.equal(errorOf(refused), 'Line 3: a site host is written twice in the sites');
  assert.equal(document.activeElement, refused);
  assert.equal(root.querySelector('[data-row]').textContent.includes('Has an error'), true);
  // What another screen is to correct is told in the band with the way there.
  heldDraft().putFaults([{ screen: 'routes', panel: null, cid: 'routes', field: 'notice', words: lazy(() => 'too many routes') }]);
  assert.equal(root.textContent.includes('Fix it on the Routes screen'), true);
  screen.stop();
  assert.equal(forgetDraft(), true);
});

test('the screen of the routes makes a form when it opens, and a refusal of a field in a part that is closed opens the part', async () => {
  const version = { sites: [], upstreams: groupOfOne, routes: [{ path: '/', upstream: 'app' }], default_upstream: '' };
  let answer = { at: 'routes[0].rewrite.host', sentence: 'a rewrite host is malformed' };
  const { root, screen, sent, pressed, control, errorOf } = await editScreen('routes', version, () => answer);
  const route = heldDraft().routes[0];
  assert.equal(route.form, null);
  assert.equal(root.querySelector('[data-row]').textContent.includes('Any'), true);
  pressed('Edit');
  assert.notEqual(route.form, null);
  assert.equal(heldDraft().revision, 0);
  // The part of the rewrite holds nothing, so it stays closed.
  const details = () => root.querySelectorAll('details');
  assert.deepEqual(details().map((part) => part.open), [false, false, false]);
  const host = control('Host');
  host.value = 'a.example';
  host.dispatch('input');
  assert.equal(heldDraft().revision, 1);
  assert.equal(root.querySelector('[data-row]').textContent.includes('a.example'), true);
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.deepEqual(sent[1].version.routes, [{ path: '/', upstream: 'app', host: 'a.example' }]);
  // The panel opens, the closed part around the field opens, and the field has the focus.
  const refused = control('Host to rewrite to');
  assert.equal(refused.getAttribute('aria-invalid'), 'true');
  assert.equal(errorOf(refused), 'a rewrite host is malformed');
  assert.equal(document.activeElement, refused);
  assert.deepEqual(details().map((part) => part.open), [false, false, true]);
  // A refusal of a list as a whole is told above the lists of that part, which is opened for it.
  answer = { at: 'routes[0].stream', sentence: 'a stream idle_ms is above its total_ms' };
  pressed('Check');
  await wait();
  await wait();
  const stream = details()[1];
  assert.equal(stream.open, true);
  assert.equal(stream.textContent.includes('a stream idle_ms is above its total_ms'), true);
  // What another screen is to correct is told in the band with the way there.
  heldDraft().putFaults([{ screen: 'sites', panel: null, cid: 'sites', field: 'notice', words: lazy(() => 'too many sites') }]);
  assert.equal(root.textContent.includes('Fix it on the Sites screen'), true);
  screen.stop();
  assert.equal(forgetDraft(), true);
});

test('the screen of the routes writes the path as a regular expression when it is chosen, marks it in the list with its priority, and tells a refusal at the field of the path', async () => {
  const version = { sites: [], upstreams: groupOfOne, routes: [{ path: '/', upstream: 'app' }], default_upstream: '' };
  const { root, screen, sent, pressed, control, errorOf } = await editScreen('routes', version, () => ({ at: 'routes[0].path_regex', sentence: 'a route path regex is not a valid regular expression' }));
  pressed('Edit');
  const type = (input, value) => {
    input.value = value;
    input.dispatch('input');
  };
  const hintOf = (input) => root.querySelector(`[id="${input.getAttribute('aria-describedby')}"]`).textContent;
  const path = control('Path');
  assert.equal(hintOf(path).includes('matches every path below it'), true);
  type(path, '^/api/');
  // The choice is the checkbox in the label of its name; the help of the path follows it.
  const regex = root.querySelectorAll('label').find((item) => item.textContent.startsWith('Treat the path')).children[0];
  regex.checked = true;
  regex.dispatch('change');
  assert.equal(hintOf(path).includes('as the proxy received it'), true);
  type(control('Priority'), '7');
  const line = root.querySelector('[data-row]').textContent;
  assert.deepEqual(['^/api/', 'Regex', 'Priority 7'].filter((word) => !line.includes(word)), []);
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.deepEqual(sent[1].version.routes, [{ path_regex: '^/api/', priority: 7, upstream: 'app' }]);
  const refused = control('Path');
  assert.equal(refused.getAttribute('aria-invalid'), 'true');
  assert.equal(errorOf(refused), 'a route path regex is not a valid regular expression');
  screen.stop();
  assert.equal(forgetDraft(), true);
});

test('the screen of the routes offers the capture, writes what is chosen and tells a refusal at the choice, and says that the file needs capture only when it has none', async () => {
  const version = { sites: [], upstreams: groupOfOne, routes: [{ path: '/', upstream: 'app' }], default_upstream: '' };
  const hintOf = (root, input) => root.querySelector(`[id="${input.getAttribute('aria-describedby')}"]`).textContent;
  const bare = await editScreen('routes', version, () => ({ at: 'routes[0].capture', sentence: 'a route has capture judged while the file has no capture object' }));
  bare.pressed('Edit');
  const choice = bare.control('Capture');
  assert.deepEqual(choice.querySelectorAll('option').map((option) => [option.getAttribute('value'), option.textContent]), [['', 'Not set'], ['off', 'off'], ['judged', 'judged']]);
  assert.equal(choice.value, '');
  assert.equal(hintOf(bare.root, choice).includes('the configuration file needs capture'), true);
  choice.value = 'judged';
  choice.dispatch('change');
  assert.equal(bare.root.querySelector('[data-row]').textContent.includes('Capture'), true);
  bare.pressed('Close');
  bare.pressed('Check');
  await wait();
  await wait();
  assert.deepEqual(bare.sent[1].version.routes, [{ path: '/', upstream: 'app', capture: 'judged' }]);
  const refused = bare.control('Capture');
  assert.equal(refused.getAttribute('aria-invalid'), 'true');
  assert.equal(bare.errorOf(refused), 'a route has capture judged while the file has no capture object');
  bare.screen.stop();
  assert.equal(forgetDraft(), true);
  // With capture in the file, the help does not say it, and a route that has a choice shows it.
  const set = await editScreen('routes', { ...version, routes: [{ path: '/', upstream: 'app', capture: 'off' }] }, () => ({ at: null, sentence: 'refused' }), { config: { capture: { dir: '/var/lib/example/capture' } } });
  set.pressed('Edit');
  const chosen = set.control('Capture');
  assert.equal(chosen.value, 'off');
  assert.equal(hintOf(set.root, chosen).includes('the configuration file needs capture'), false);
  assert.equal(hintOf(set.root, chosen).includes('capture.requests'), true);
  // Opening the panel changed nothing.
  set.screen.stop();
  assert.equal(forgetDraft(), false);
});

test('typing in a field of a route draws the list again only when a line of it would change', async () => {
  const version = { sites: [], upstreams: groupOfOne, routes: [{ path: '/', upstream: 'app', stream: { idle_ms: 5, total_ms: 9, websocket: false } }], default_upstream: '' };
  const { root, screen, pressed, control } = await editScreen('routes', version, () => ({ at: null, sentence: 'refused' }));
  pressed('Edit');
  const line = () => root.querySelector('[data-row]');
  const type = (input, value) => {
    input.value = value;
    input.dispatch('input');
  };
  const idle = control('Idle timeout');
  // The first change of the route is a change that the list shows.
  const unchanged = line();
  type(idle, '50');
  assert.notEqual(line(), unchanged);
  assert.equal(line().textContent.includes('Changed'), true);
  // Another keystroke changes nothing that the list shows: the line stays the same element.
  const drawn = line();
  const seen = heldDraft().routeList;
  type(idle, '500');
  assert.equal(line(), drawn);
  assert.equal(heldDraft().routeList, seen);
  // A field that the list shows draws it again.
  type(control('Path'), '/app/');
  assert.notEqual(line(), drawn);
  assert.equal(line().textContent.includes('/app/'), true);
  screen.stop();
  assert.equal(forgetDraft(), true);
});

test('a key file that is chosen for a site is named on the panel, and what is in it is shown nowhere', async () => {
  const secret = '-----BEGIN PRIVATE KEY-----\nSECRETKEYTEXT\n-----END PRIVATE KEY-----\n';
  // The fake page has no reader of files: this one gives the bytes that the test put on the file.
  globalThis.FileReader = class {
    readAsArrayBuffer(file) {
      this.result = file.content;
      this.onload();
    }
  };
  const version = { sites: [{ name: 'main', hosts: ['a.example'], certificate: { chain: 'c'.repeat(64), key: 'd'.repeat(64) } }], upstreams: groupOfOne, routes: [], default_upstream: '' };
  const { root, screen, pressed, control } = await editScreen('sites', version, () => ({ at: null, sentence: 'refused' }));
  pressed('Edit');
  const input = control('Choose the private key file');
  input.files = [{ name: 'key.pem', size: secret.length, content: new TextEncoder().encode(secret).buffer }];
  input.dispatch('change');
  for (let turns = 0; turns < 200 && heldDraft().files.size === 0; turns += 1) await wait();
  assert.equal(heldDraft().files.size, 1);
  assert.equal(root.textContent.includes('key.pem'), true);
  assert.equal(root.textContent.includes('SECRETKEYTEXT'), false);
  assert.equal(root.textContent.includes('BEGIN PRIVATE'), false);
  screen.stop();
  assert.equal(forgetDraft(), true);
  delete globalThis.FileReader;
});

test('the sites show the certificate of the store that each names, read for the version that the draft carries', async () => {
  setLanguage('en');
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  const chain = 'c'.repeat(64);
  const key = 'd'.repeat(64);
  const version = { sites: [{ name: 'main', hosts: ['a.example'], certificate: { chain, key } }, { name: 'auto', hosts: ['b.example'], certificate: { acme: { renew_before_days: 30 } } }], upstreams: groupOfOne, routes: [], default_upstream: '' };
  const files = { name: 'main', kind: 'files', chain, key, state: 'present', names: ['a.example', 'www.a.example'], more: 2, not_after: 2_000_000_000, expired: false };
  let carried = { name: OTHER, sites: [files, { name: 'auto', kind: 'acme', hosts: ['b.example'], state: 'waiting' }] };
  const asked = [];
  const api = {
    async call(method, path) {
      asked.push(path);
      if (path === '/api/managed') return { managed: true, current: FP, serving: FP, reachable: true, reloading: false, rollback_to: null, job: null };
      if (path === `/api/managed/versions/${FP}`) return { name: FP, made: 1, current: true, serving: true, version };
      // The selected version cannot be read: that adds nothing, and the screen goes on.
      if (path === `/api/managed/certificates/${FP}`) throw new ApiError('broken', 500, 'the managed version is not JSON');
      if (path === `/api/managed/certificates/${OTHER}`) return carried;
      if (path === '/api/status') return { proxy: { config: 'c'.repeat(64) } };
      return { sha256: 'c'.repeat(64), forward: {} };
    },
  };
  // The draft carries the version OTHER, as one made on the screen of the versions on top of the selected one.
  draftFromVersion(FP, version, OTHER, version, null);
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: (error) => lazy(() => error.sentence), refreshStatus() {}, navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = managedScreens.find((item) => item.id === 'sites').mount(ctx, root, { id: null, query: {} });
  const settle = async () => {
    for (let turns = 0; turns < 3; turns += 1) await wait();
  };
  await settle();
  assert.equal(asked.includes(`/api/managed/certificates/${FP}`), true);
  assert.equal(asked.includes(`/api/managed/certificates/${OTHER}`), true);
  const lines = () => root.querySelectorAll('[data-row]');
  assert.notEqual(lines()[0].querySelector('time'), null);
  assert.equal(lines()[1].textContent.includes('Not issued'), true);
  press(root.querySelectorAll('button').find((item) => item.textContent === 'Edit'));
  assert.equal(root.textContent.includes('Host names in the certificate'), true);
  assert.equal(root.textContent.includes('a.example, www.a.example and 2 more'), true);
  // A read that finds the same values draws no line again, and one that finds other values does.
  const reload = () => press(root.querySelectorAll('button').find((item) => item.textContent === 'Reload'));
  const drawn = lines()[0];
  reload();
  await settle();
  assert.equal(lines()[0], drawn);
  carried = { ...carried, sites: [{ ...files, state: 'missing', expired: true }, carried.sites[1]] };
  reload();
  await settle();
  assert.notEqual(lines()[0], drawn);
  assert.equal(lines()[0].textContent.includes('Expired') && lines()[0].textContent.includes('Missing'), true);
  const panel = root.querySelectorAll('section').find((item) => item.textContent.startsWith('Edit the site'));
  assert.equal(panel.textContent.includes('Missing') && panel.textContent.includes('a.example, www.a.example and 2 more'), true);
  // A key chosen again keeps the expiry of the chain, and the state that the old key had is no longer told.
  heldDraft().write(heldDraft().sites[0], 'key', 'e'.repeat(64));
  assert.equal(lines()[0].textContent.includes('Expired'), true);
  assert.equal(lines()[0].textContent.includes('Missing'), false);
  assert.equal(root.textContent.includes('Missing'), false);
  screen.stop();
  assert.equal(forgetDraft(), true);
});

test('the content of a version shows the certificates of its sites row by row, or says that they could not be read', async () => {
  setLanguage('en');
  let answer = null;
  const versions = differingApi();
  const api = {
    async call(method, path) {
      if (path !== `/api/managed/certificates/${OTHER}`) return versions.call(method, path);
      if (answer === null) throw new ApiError('broken', 500, 'the managed version is not JSON');
      return answer;
    },
  };
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: String, refreshStatus() {}, navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = managedScreens[0].mount(ctx, root, { id: OTHER, query: {} });
  await wait();
  await wait();
  await wait();
  assert.equal(root.textContent.includes('The certificate information could not be read.'), true);
  // Two sites of one name, as a version put in the store by hand may have, are two rows.
  answer = { name: OTHER, sites: [{ name: 'main', kind: 'files', chain: 'c'.repeat(64), key: 'd'.repeat(64), state: 'present', names: [], more: 0, not_after: 1, expired: true }, { name: 'main', kind: null, state: 'unreadable' }] };
  screen.show({ id: null, query: {} });
  screen.show({ id: OTHER, query: {} });
  await wait();
  await wait();
  const part = root.querySelectorAll('h3').find((item) => item.textContent === 'Certificates').parent;
  const rows = part.querySelectorAll('[data-row]').map((item) => item.textContent);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].includes('Files') && rows[0].includes('Expired') && rows[0].includes('Present'), true);
  assert.equal(rows[1].includes('Unknown') && rows[1].includes('Unreadable') && rows[1].includes('—'), true);
  assert.equal(root.textContent.includes('The certificate information could not be read.'), false);
  screen.stop();
});

test('no default upstream is told as such in a confirmation and in the content of a version', () => {
  setLanguage('en');
  const version = (name) => ({ sites: [], upstreams: {}, routes: [], default_upstream: name });
  const row = (before, after) => diffRows(FP, OTHER, before, after).find((one) => String(one.label) === 'Default upstream');
  const rows = row(countsOf(version('')), countsOf(version('a')));
  assert.equal(String(rows.now), 'Not set');
  assert.equal(rows.after, 'a');
  assert.equal(rows.changed, true);
  assert.equal(String(defaultGroupView('')), 'Not set');
  assert.equal(defaultGroupView('app'), 'app');
  assert.equal(defaultGroupView(null), '—');
});

test('the screen of the policy turns on the WAF detection headers for all and chooses them for a host policy, tells in the screen and in the confirmation what the change does not reach, and tells a refusal at the place that the API names', async () => {
  const policy = { name: 'shop', hosts: ['shop.example'], access: { deny_cidrs: ['192.0.2.0/24'] } };
  const version = { sites: [], upstreams: groupOfOne, routes: [], default_upstream: '', host_policies: [policy] };
  let refusal = null;
  const { root, screen, sent, pressed, control } = await editScreen('policy', version, () => refusal, { answer: () => (refusal === null ? { version: OTHER, detect: [] } : null) });
  const choose = (label, value) => {
    control(label).value = value;
    control(label).dispatch('change');
  };
  const use = () => root.querySelectorAll('label').find((item) => item.textContent.startsWith('Add WAF detection headers')).querySelector('input');
  const reach = 'do not inherit the global WAF detection headers';
  /** The text of the confirmation that a saving asks, which is then cancelled. */
  const confirmation = async () => {
    pressed('Save and apply');
    await wait();
    await wait();
    const dialog = root.querySelector('dialog');
    const said = dialog.textContent;
    press(dialog.querySelectorAll('button').find((item) => item.textContent === 'Cancel'));
    await wait();
    return said;
  };
  // Opened, the choice is off and the draft holds no change; the warning is read out with the choice.
  assert.equal(use().checked, false);
  assert.equal(heldDraft().changed, false);
  assert.equal(root.querySelector(`[id="${use().getAttribute('aria-describedby')}"]`).textContent.startsWith('Clients can see the rule IDs'), true);
  use().checked = true;
  use().dispatch('change');
  assert.equal(heldDraft().build().version.expose_waf_debug_headers, true);
  assert.equal(root.textContent.includes(reach), false);
  // The choice of a host policy is made in its panel, among the three that the list names.
  pressed('Edit');
  const options = control('WAF detection headers').querySelectorAll('option');
  assert.deepEqual(options.map((one) => [one.getAttribute('value'), one.textContent]), [['inherit', 'Inherit'], ['on', 'Enabled'], ['off', 'Disabled']]);
  assert.equal(control('WAF detection headers').value, 'inherit');
  choose('WAF detection headers', 'off');
  assert.equal(heldDraft().build().version.host_policies[0].expose_waf_debug_headers, false);
  assert.equal(root.querySelector('[data-row]').textContent.includes('Disabled'), true);
  assert.equal(root.querySelector('[data-row]').textContent.includes('Changed'), true);
  // A host policy that holds a value does not follow the global choice: the screen and the confirmation both say which.
  assert.equal(root.textContent.includes(`Per-host settings that ${reach}: 1 (shop)`), true);
  const asked = await confirmation();
  assert.equal(sent[0], '/api/managed/check');
  assert.equal(asked.includes('Add Global WAF detection headers'), true);
  assert.equal(asked.includes(`Per-host settings that ${reach}: 1 (shop)`), true);
  assert.equal(asked.includes('Disabled (default)'), true);
  // Back to inheriting, both stop saying it.
  choose('WAF detection headers', 'inherit');
  assert.equal(root.textContent.includes(reach), false);
  assert.equal((await confirmation()).includes(reach), false);
  // A refusal of a policy that inherits all five is told at the policy, whose panel opens again, and is taken away with what is chosen.
  choose('Access control', 'inherit');
  refusal = { at: 'host_policies[0]', sentence: 'a host policy has none of access, rate_limit, expose_waf_debug_headers, block_response, upstream_error_response and reputation' };
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  const said = document.activeElement;
  assert.equal(said.getAttribute('tabindex'), '-1');
  assert.equal(said.textContent, refusal.sentence);
  assert.equal(control('WAF detection headers').value, 'inherit');
  choose('WAF detection headers', 'on');
  assert.equal(root.textContent.includes(refusal.sentence), false);
  // A refusal about the whole proxy is told in the panel of the WAF detection headers, which takes the focus.
  refusal = { at: 'expose_waf_debug_headers', sentence: 'configuration has a value of the wrong type' };
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  const whole = document.activeElement;
  assert.equal(whole.textContent, refusal.sentence);
  let panel = whole;
  while (panel !== null && panel.tag !== 'section') panel = panel.parent;
  assert.equal(panel.querySelector('h2').textContent, 'Global WAF detection headers');
  screen.stop();
  assert.equal(forgetDraft(), true);
  // A draft made from a version that wrote `false`, on a base that left the key out, holds a change that the confirmation lists, and says nothing of what it does not reach: the headers are off in both.
  refusal = null;
  const written = { ...version, expose_waf_debug_headers: false, host_policies: [{ ...policy, expose_waf_debug_headers: false }] };
  draftFromVersion(FP, version, OTHER, written, null);
  const again = await editScreen('policy', version, () => null, { answer: { version: OTHER, detect: [] } });
  assert.equal(heldDraft().changed, true);
  assert.equal(again.root.textContent.includes(reach), false);
  press(again.root.querySelectorAll('button').find((item) => item.textContent === 'Save and apply'));
  await wait();
  await wait();
  const dialog = again.root.querySelector('dialog');
  assert.equal(dialog.textContent.includes('Add Global WAF detection headers'), true);
  assert.equal(dialog.textContent.includes(reach), false);
  press(dialog.querySelectorAll('button').find((item) => item.textContent === 'Cancel'));
  again.screen.stop();
  forgetDraft();
});

test('a confirmation and the content of a version tell the WAF detection headers as enabled, disabled, disabled by default (left out) or not read', () => {
  setLanguage('en');
  const version = (more) => ({ sites: [], upstreams: {}, routes: [], default_upstream: '', ...more });
  const row = (before, after) => diffRows(FP, OTHER, before, after).find((one) => String(one.label) === 'Global WAF detection headers');
  const [left, off, on] = [{}, { expose_waf_debug_headers: false }, { expose_waf_debug_headers: true }].map((more) => countsOf(version(more)));
  assert.deepEqual([String(row(left, on).now), String(row(left, on).after), row(left, on).changed], ['Disabled (default)', 'Enabled', true]);
  // A key that is left out and a `false` are told apart, for what a version holds is what is saved.
  assert.deepEqual([String(row(left, off).after), row(left, off).changed], ['Disabled', true]);
  assert.equal(row(off, off).changed, false);
  // What is not a boolean, and a version that was not read, are not told as a state.
  assert.equal(row(countsOf(version({ expose_waf_debug_headers: 'false' })), on).now, '—');
  assert.equal(row(countsOf([]), on).now, '—');
  assert.equal(row(null, on).now, '—');
  assert.equal(row(on, countsOf(null)).after, '—');
  // The IP reputation is told the same way, and apart from the WAF detection headers.
  const reputation = (before, after) => diffRows(FP, OTHER, before, after).find((one) => String(one.label) === 'Global IP reputation');
  const [none, written, enabled] = [{}, { reputation: false }, { reputation: true }].map((more) => countsOf(version(more)));
  assert.deepEqual([String(reputation(none, enabled).now), String(reputation(none, enabled).after), reputation(none, enabled).changed], ['Disabled (default)', 'Enabled', true]);
  assert.deepEqual([String(reputation(none, written).after), reputation(none, written).changed, reputation(written, written).changed], ['Disabled', true, false]);
  assert.equal(row(none, enabled).changed, false);
  assert.equal(reputation(countsOf(version({ reputation: 'false' })), enabled).now, '—');
  assert.equal(reputation(countsOf([]), enabled).now, '—');
});

test('the screen of the policy chooses the IP reputation for all and for a host policy, says what a change does not reach in the screen and in the confirmation, says when the file has no place for the lists, and tells a refusal at the place that the API names', async () => {
  const policy = { name: 'shop', hosts: ['shop.example'], access: { deny_cidrs: ['192.0.2.0/24'] } };
  const version = { sites: [], upstreams: groupOfOne, routes: [], default_upstream: '', host_policies: [policy] };
  let refusal = null;
  const config = {};
  const { root, screen, sent, pressed, control, errorOf } = await editScreen('policy', version, () => refusal, { config, answer: () => (refusal === null ? { version: OTHER, detect: [] } : null) });
  const choose = (label, value) => {
    control(label).value = value;
    control(label).dispatch('change');
  };
  const use = () => root.querySelectorAll('label').find((item) => item.textContent.startsWith('Refuse requests from IP addresses')).querySelector('input');
  const describedBy = (node) => root.querySelector(`[id="${node.getAttribute('aria-describedby')}"]`)?.textContent ?? '';
  const reach = 'Per-host settings that do not inherit the global IP reputation: 1 (shop)';
  const confirmation = async () => {
    pressed('Save and apply');
    await wait();
    await wait();
    const dialog = root.querySelector('dialog');
    const said = dialog.textContent;
    press(dialog.querySelectorAll('button').find((item) => item.textContent === 'Cancel'));
    await wait();
    return said;
  };
  // Off at first, and the file that was read has no place for the lists: that is read out with the choice.
  assert.equal(use().checked, false);
  assert.equal(heldDraft().changed, false);
  assert.equal(root.querySelector(`[id="${use().getAttribute('aria-describedby')}"]`).textContent.startsWith('The configuration file has no reputation_store'), true);
  use().checked = true;
  use().dispatch('change');
  assert.equal(heldDraft().build().version.reputation, true);
  // The choice of a host policy is one of three, and a host policy that holds one does not follow the global choice: the screen and the confirmation both say which.
  pressed('Edit');
  assert.deepEqual(control('IP reputation').querySelectorAll('option').map((one) => [one.getAttribute('value'), one.textContent]), [['inherit', 'Inherit'], ['on', 'Enabled'], ['off', 'Disabled']]);
  assert.equal(root.textContent.includes(reach), false);
  choose('IP reputation', 'off');
  assert.equal(heldDraft().build().version.host_policies[0].reputation, false);
  assert.equal(root.querySelector('[data-row]').textContent.includes('Changed'), true);
  assert.equal(root.textContent.includes(reach), true);
  const asked = await confirmation();
  assert.equal(sent[0], '/api/managed/check');
  assert.equal(asked.includes('Add Global IP reputation'), true);
  assert.equal(asked.includes(reach), true);
  choose('IP reputation', 'inherit');
  assert.equal(root.textContent.includes(reach), false);
  assert.equal((await confirmation()).includes(reach), false);
  // A refusal about the whole proxy is told in the panel of the IP reputation, which takes the focus; one about the choice of a host policy is told at the choice.
  refusal = { at: 'reputation', sentence: 'reputation is enabled while reputation_store is left out' };
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.equal(document.activeElement.textContent, refusal.sentence);
  pressed('Edit');
  choose('IP reputation', 'on');
  refusal = { at: 'host_policies[0].reputation', sentence: 'reputation is enabled while reputation_store is left out' };
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.equal(document.activeElement, control('IP reputation'));
  assert.equal(errorOf(control('IP reputation')), refusal.sentence);
  // A reading again that finds a place for the lists in the file, with the draft kept, says so at the choice and at the panel that is open; and one that finds none says it again.
  refusal = null;
  choose('IP reputation', 'on');
  const sayings = () => [describedBy(use()).startsWith('The configuration file has no reputation_store'), describedBy(control('IP reputation')).includes('The configuration file has no reputation_store')];
  assert.deepEqual(sayings(), [true, true]);
  config.reputation_store = { dir: true };
  pressed('Reload');
  await wait();
  await wait();
  assert.deepEqual([...sayings(), root.textContent.includes('no reputation_store'), heldDraft().build().version.host_policies[0].reputation], [false, false, false, true]);
  delete config.reputation_store;
  pressed('Reload');
  await wait();
  await wait();
  assert.deepEqual(sayings(), [true, true]);
  screen.stop();
  forgetDraft();
  // With a place for the lists in the file, nothing is said of it, and nothing either of a file that was not read: an answer with no SHA-256 (a body that was cut short) is that.
  for (const more of [{ reputation_store: { dir: true } }, { sha256: undefined }]) {
    const placed = await editScreen('policy', version, () => null, { config: more, answer: { version: OTHER, detect: [] } });
    assert.equal(placed.root.textContent.includes('no reputation_store'), false, JSON.stringify(more));
    placed.screen.stop();
    forgetDraft();
  }
});

test('a confirmation tells each response body as set, not set or not read, and tells the two apart', () => {
  setLanguage('en');
  const version = (more) => ({ sites: [], upstreams: {}, routes: [], default_upstream: '', ...more });
  const body = { content_type: 'text/plain', body: 'Blocked' };
  const row = (before, after, label) => diffRows(FP, OTHER, countsOf(before), countsOf(after)).find((one) => String(one.label) === label);
  const [block, upstream] = ['Global block response', 'Global upstream error response'];
  const left = version({});
  const onlyBlock = version({ block_response: body });
  const onlyUpstream = version({ upstream_error_response: body });
  // A version that has only one of them, taken both ways: the row of the other does not move.
  for (const [from, to, moved, still] of [[left, onlyBlock, block, upstream], [onlyBlock, left, block, upstream], [left, onlyUpstream, upstream, block], [onlyUpstream, left, upstream, block]]) {
    const [was, now] = [row(from, to, moved).now, row(from, to, moved).after].map(String);
    assert.deepEqual([was, now, row(from, to, moved).changed], from === left ? ['Not set', 'Set', true] : ['Set', 'Not set', true]);
    assert.equal(row(from, to, still).changed, false);
  }
  assert.deepEqual([block, upstream].map((label) => String(row(onlyBlock, onlyBlock, label).after)), ['Set', 'Not set']);
  // A value that is not a type and a body is not told as set or not set, and a version that was not read is no state.
  const unread = version({ block_response: null, upstream_error_response: {} });
  assert.deepEqual([block, upstream].map((label) => String(row(left, unread, label).after)), ['—', '—']);
  assert.equal(row(left, version({ block_response: { content_type: 'text/xml', body: 'x' } }), block).after, '—');
  assert.equal(row(left, [], block).after, '—');
  assert.deepEqual([countsOf(onlyBlock).blockResponse, countsOf(onlyBlock).upstreamErrorResponse, countsOf(unread).blockResponse], ['set', 'unset', null]);
});

test('the screen of the policy edits the response bodies as text: the bytes are counted as it is typed, markup is not made of it, what a change does not reach is told in the screen and in the confirmation, and a refusal is told at the place that the API names', async () => {
  const policy = { name: 'shop', hosts: ['shop.example'], access: { deny_cidrs: ['192.0.2.0/24'] } };
  // The body of the upstream error response has the three kinds of line break, spaces and a letter of four bytes.
  const kept = 'a\r\nb\rc\n 😀 ';
  const version = { sites: [], upstreams: groupOfOne, routes: [], default_upstream: '', host_policies: [policy], upstream_error_response: { content_type: 'text/plain', body: kept } };
  let refusal = null;
  const { root, screen, sent, pressed } = await editScreen('policy', version, () => refusal, { answer: () => (refusal === null ? { version: OTHER, detect: [] } : null) });
  const labelled = (label) => root.querySelectorAll('label').filter((item) => item.textContent.startsWith(label));
  const controlOf = (item) => root.querySelector(`[id="${item.getAttribute('for')}"]`);
  // The section of the global body and the group of the open host policy that a heading names: the two have fields of the same names.
  const named = (title) => [...root.querySelectorAll('section'), ...root.querySelectorAll('[role="group"]')].filter((node) => node.getAttribute('aria-labelledby') !== null && root.querySelector(`[id="${node.getAttribute('aria-labelledby')}"]`)?.textContent === title);
  const fieldIn = (node, label) => controlOf(node.querySelectorAll('label').find((item) => item.textContent.startsWith(label)));
  const switchOf = (label) => labelled(label)[0].querySelector('input');
  const use = switchOf('Return a body when a rule blocks a request');
  const hiddenFrom = (node) => {
    for (let at = node; at !== null && at !== undefined; at = at.parent) if (at.hidden) return true;
    return false;
  };
  const choose = (control, value) => {
    control.value = value;
    control.dispatch('change');
  };
  const typed = (control, value) => {
    control.value = value;
    control.dispatch('input');
  };
  const hintOf = (control) => root.querySelector(`[id="${control.getAttribute('aria-describedby')}"]`).textContent;
  const confirmation = async () => {
    pressed('Save and apply');
    await wait();
    await wait();
    const dialog = root.querySelector('dialog');
    const said = dialog.textContent;
    press(dialog.querySelectorAll('button').find((item) => item.textContent === 'Cancel'));
    await wait();
    return said;
  };
  // A body that was only read is as it was, though its box holds it as a browser does.
  const upstreamBody = fieldIn(named('Upstream error response')[0], 'Body');
  assert.equal(upstreamBody.value, 'a\nb\nc\n 😀 ');
  assert.equal(heldDraft().build().version.upstream_error_response.body, kept);
  assert.equal(heldDraft().changed, false);
  // Not used at first: its fields are hidden, nothing is written, and the draft holds no change.
  const body = fieldIn(named('Block response')[0], 'Body');
  assert.equal(use.checked, false);
  assert.equal(hiddenFrom(body), true);
  assert.equal(Object.hasOwn(heldDraft().build().version, 'block_response'), false);
  assert.equal(heldDraft().changed, false);
  use.checked = true;
  use.dispatch('change');
  assert.equal(hiddenFrom(body), false);
  // What is typed goes to the draft as it is, and the bytes that it has are counted, with the longest ID of a request in the place of the mark.
  const markup = '<img src=x onerror=alert(1)> ::REQUEST_ID::';
  typed(body, markup);
  assert.deepEqual([heldDraft().block.body, heldDraft().build().version.block_response], [markup, { content_type: 'text/plain', body: markup }]);
  assert.equal(hintOf(body).includes('43 bytes (62 of 4096 bytes with the longest request ID)'), true);
  typed(body, 'あいう');
  assert.equal(hintOf(body).includes('9 of 4096 bytes'), true);
  // A letter that UTF-8 cannot write is told in the place of the bytes.
  typed(body, 'a\ud800b');
  assert.equal(hintOf(body).includes('The body has a character that cannot be written in UTF-8.'), true);
  assert.equal(hintOf(body).includes('bytes'), false);
  // What is said of the body follows its type; it is made into text and into nothing else.
  const type = fieldIn(named('Block response')[0], 'Content type');
  assert.deepEqual(type.querySelectorAll('option').map((one) => [one.getAttribute('value'), one.textContent]), [['text/html', 'HTML (text/html)'], ['text/plain', 'Plain text (text/plain)'], ['application/json', 'JSON (application/json)']]);
  choose(type, 'text/html');
  typed(body, markup);
  assert.equal(hintOf(body).includes('In HTML, scripts do not run and nothing is loaded from outside.'), true);
  assert.equal(root.querySelectorAll('img').length, 0);
  assert.equal(root.textContent.includes('onerror'), false);
  choose(type, 'application/json');
  assert.equal(hintOf(body).includes('In HTML, scripts'), false);
  assert.equal(hintOf(body).includes('Write valid JSON.'), true);
  // A body that is not JSON is told at its field when the draft is checked, and the telling goes when the type is one for which the body is right.
  pressed('Check');
  await wait();
  assert.equal(body.getAttribute('aria-invalid'), 'true');
  choose(type, 'text/plain');
  assert.equal(body.getAttribute('aria-invalid'), null);
  assert.equal(hintOf(body).includes('bytes'), true);
  choose(type, 'text/html');
  assert.equal(heldDraft().build().version.block_response.content_type, 'text/html');
  // A host policy uses its own body, which the global change does not reach: the screen and the confirmation both say so.
  const reach = 'Per-host settings that do not inherit the global block response: 1 (shop)';
  assert.equal(root.textContent.includes(reach), false);
  pressed('Edit');
  const [, group] = named('Block response');
  const mode = fieldIn(group, 'Block response');
  assert.deepEqual(mode.querySelectorAll('option').map((one) => [one.getAttribute('value'), one.textContent]), [['inherit', 'Inherit'], ['own', 'Settings for this host'], ['off', 'Not used']]);
  assert.equal(mode.value, 'inherit');
  choose(mode, 'own');
  const shopBody = fieldIn(group, 'Body');
  // The Accept header is said with the global body.
  assert.equal(named('Block response')[0].textContent.includes('The body does not change with the Accept header.'), true);
  assert.equal(hiddenFrom(shopBody), false);
  assert.equal(root.textContent.includes(reach), true);
  // A body of its own that has nothing is told at the part when the draft is checked, with the panel open and the focus on the body; it is taken away with the typing.
  pressed('Check');
  await wait();
  assert.equal(sent.length, 0);
  assert.equal(document.activeElement, shopBody);
  assert.equal(shopBody.getAttribute('aria-invalid'), 'true');
  assert.equal(root.textContent.includes('Fill in this field.'), true);
  // The same for a host policy: a body that is not JSON is told, and the telling goes with the type.
  const shopType = fieldIn(group, 'Content type');
  typed(shopBody, 'hello');
  choose(shopType, 'application/json');
  pressed('Check');
  await wait();
  assert.equal(shopBody.getAttribute('aria-invalid'), 'true');
  choose(shopType, 'text/plain');
  assert.equal(shopBody.getAttribute('aria-invalid'), null);
  typed(shopBody, '{"error":"blocked"}');
  choose(shopType, 'application/json');
  assert.equal(shopBody.getAttribute('aria-invalid'), null);
  assert.deepEqual(heldDraft().build().version.host_policies[0].block_response, { content_type: 'application/json', body: '{"error":"blocked"}' });
  // The confirmation lists the change and the host policies that it does not reach; the body itself is not in it.
  refusal = null;
  const asked = await confirmation();
  assert.equal(sent[0], '/api/managed/check');
  assert.equal(asked.includes('Add Global block response'), true);
  assert.equal(asked.includes(reach), true);
  assert.equal(asked.includes('{"error"'), false);
  choose(mode, 'inherit');
  assert.equal(root.textContent.includes(reach), false);
  assert.equal((await confirmation()).includes(reach), false);
  // A refusal of the API about the body at the top, about its type and about the policy as a whole is told at each place, with the focus.
  refusal = { at: 'block_response.body', sentence: 'block_response body has more than one ::REQUEST_ID::' };
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.equal(document.activeElement, body);
  assert.equal(errorText(body), refusal.sentence);
  const upstream = switchOf('Return a body when the upstream fails');
  upstream.checked = true;
  upstream.dispatch('change');
  typed(upstreamBody, 'The service is not available.');
  refusal = { at: 'upstream_error_response.content_type', sentence: 'upstream_error_response content_type is not text/html, text/plain or application/json' };
  pressed('Check');
  await wait();
  await wait();
  assert.equal(document.activeElement, fieldIn(named('Upstream error response')[0], 'Content type'));
  refusal = { at: 'block_response', sentence: 'configuration has a value of the wrong type' };
  pressed('Check');
  await wait();
  await wait();
  assert.equal(document.activeElement.textContent, refusal.sentence);
  screen.stop();
  forgetDraft();

  function errorText(control) {
    return root.querySelector(`[id="${control.getAttribute('aria-describedby')}"]`).textContent;
  }
});

test('the screen of the upstream groups chooses the engine of a group, says what is known of the engine before a saving, and tells a refusal at the choice', async () => {
  const version = { sites: [], upstreams: groupOfOne, routes: [], default_upstream: '' };
  const status = statusOf({ chosen: { coraza: FP }, running: { coraza: FP } });
  const { root, screen, sent, pressed, control, errorOf } = await editScreen('upstreams', version, () => ({ at: 'upstreams.app.engine', sentence: 'kernel.engines has no inspector for the engine of an upstream' }), { status });
  // The list says the engine that inspects the group, and that it is the default one.
  const line = root.querySelector('[data-row]').textContent;
  assert.equal(line.includes('Coraza') && line.includes('(default engine)'), true);
  pressed('Edit');
  const engine = control('Engine');
  assert.deepEqual(engine.querySelectorAll('option').map((option) => option.textContent), ['Default engine (Coraza)', 'Coraza', 'ModSecurity']);
  // The choice is written to the draft; what the status and the file say of the engine is told where the choice is, before a saving.
  engine.value = 'modsecurity';
  engine.dispatch('change');
  assert.equal(heldDraft().groups[0].engine, 'modsecurity');
  assert.equal(heldDraft().changed, true);
  for (const text of ['No generation is chosen for ModSecurity.', 'The ModSecurity inspector process is not in kernel.engines']) assert.equal(root.textContent.includes(text), true, text);
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.equal(sent[1].version.upstreams.app.engine, 'modsecurity');
  // The refusal opens the group at its choice, and the choice is where the focus goes; changing the choice takes it away.
  const refused = control('Engine');
  assert.equal(refused.getAttribute('aria-invalid'), 'true');
  assert.equal(errorOf(refused), 'kernel.engines has no inspector for the engine of an upstream');
  assert.equal(document.activeElement, refused);
  refused.value = '';
  refused.dispatch('change');
  assert.equal(refused.getAttribute('aria-invalid'), null);
  assert.equal(Object.hasOwn(heldDraft().build().version.upstreams.app, 'engine'), false);
  assert.equal(root.textContent.includes('No generation is chosen for ModSecurity.'), false);
  // The choice is back to what the version had, so there is no change.
  assert.equal(heldDraft().changed, false);
  screen.stop();
  forgetDraft();
  // The default engine that the admin process names is not the one that the proxy runs: the choice does not name it, and the two are asked to be started again.
  const apart = await editScreen('upstreams', version, () => ({ at: null, sentence: 'x' }), { status: statusOf({ chosen: { coraza: FP }, running: { coraza: FP }, proxy: { engine: 'modsecurity' } }) });
  apart.pressed('Edit');
  assert.equal(apart.control('Engine').querySelectorAll('option')[0].textContent, 'Default engine');
  assert.equal(apart.root.textContent.includes('The admin process and the proxy have different default engines.'), true);
  apart.screen.stop();
  forgetDraft();
  // An engine that is not one of ours is kept in the choice, so that the choice does not read as the default one.
  const odd = await editScreen('upstreams', { ...version, upstreams: { app: { ...groupOfOne.app, engine: 'Coraza' } } }, () => ({ at: null, sentence: 'x' }), { status });
  odd.pressed('Edit');
  assert.equal(odd.control('Engine').value, 'Coraza');
  assert.equal(heldDraft().changed, false);
  odd.screen.stop();
  forgetDraft();
});

test('the screen of the upstream groups chooses how a server is chosen, asks for the key of a hash only for a hash, marks the group in the list, and tells a refusal at the field', async () => {
  const version = { sites: [], upstreams: groupOfOne, routes: [], default_upstream: '' };
  const { root, screen, sent, pressed, control, errorOf } = await editScreen('upstreams', version, () => ({ at: 'upstreams.app.hash_key', sentence: 'an upstream hash_key is not a name of 1 to 64 token characters' }));
  const line = () => root.querySelector('[data-row]').textContent;
  const type = (input, value) => {
    input.value = value;
    input.dispatch('input');
  };
  const choose = (input, value) => {
    input.value = value;
    input.dispatch('change');
  };
  const hidden = (input) => {
    for (let node = input; node !== null; node = node.parent) if (node.hidden) return true;
    return false;
  };
  // The weighted round robin is what a group has when it names no method, and the list does not mark it.
  assert.equal(line().includes('round robin'), false);
  pressed('Edit');
  const balance = control('Load balancing method');
  assert.deepEqual(balance.querySelectorAll('option').map((option) => option.textContent), ['Weighted round robin', 'Least connections', 'Hash']);
  assert.deepEqual([hidden(control('Hash key')), hidden(control('Header or cookie name'))], [true, true]);
  choose(balance, 'least_conn');
  assert.equal(line().includes('Least connections'), true);
  assert.equal(hidden(control('Hash key')), true);
  // A hash asks for the kind of key, and for a name only when the kind is a header or a cookie.
  choose(balance, 'hash');
  assert.deepEqual([hidden(control('Hash key')), hidden(control('Header or cookie name'))], [false, true]);
  assert.deepEqual(control('Hash key').querySelectorAll('option').map((option) => option.textContent), ['Choose one', 'Client IP address', 'Header', 'Cookie']);
  choose(control('Hash key'), 'header');
  assert.equal(hidden(control('Header or cookie name')), false);
  type(control('Header or cookie name'), 'X-User');
  for (const text of ['Hash', 'Header X-User']) assert.equal(line().includes(text), true, text);
  choose(control('Hash key'), 'client_ip');
  assert.equal(hidden(control('Header or cookie name')), true);
  assert.deepEqual(heldDraft().build().version.upstreams.app, { ...groupOfOne.app, balance: 'hash', hash_policy: 'client_ip' });
  choose(control('Hash key'), 'header');
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.deepEqual(sent[1].version.upstreams.app, { ...groupOfOne.app, balance: 'hash', hash_policy: 'header', hash_key: 'X-User' });
  // The refusal opens the group at the name of the key; a method that does not use the key takes it away, and the key is not written.
  const refused = control('Header or cookie name');
  assert.equal(refused.getAttribute('aria-invalid'), 'true');
  assert.equal(errorOf(refused), 'an upstream hash_key is not a name of 1 to 64 token characters');
  assert.equal(document.activeElement, refused);
  choose(control('Load balancing method'), 'round_robin');
  assert.equal(refused.getAttribute('aria-invalid'), null);
  assert.deepEqual(heldDraft().build().version.upstreams.app, groupOfOne.app);
  assert.equal(heldDraft().changed, false);
  screen.stop();
  forgetDraft();
});

test('the screen of the upstream groups turns on the health check of a group, asks for its path, writes what was typed, and tells a refusal at the field that holds it', async () => {
  const version = { sites: [], upstreams: groupOfOne, routes: [], default_upstream: '' };
  let refusal = { at: 'upstreams.app.health.timeout_ms', sentence: 'an upstream health timeout_ms is above its interval_ms' };
  const { root, screen, sent, pressed, control, errorOf } = await editScreen('upstreams', version, () => refusal);
  const type = (input, value) => {
    input.value = value;
    input.dispatch('input');
  };
  const hidden = (input) => {
    for (let node = input; node !== null; node = node.parent) if (node.hidden) return true;
    return false;
  };
  pressed('Edit');
  // The panel is drawn again for a refusal, so the choice is looked up each time.
  const use = () => root.querySelectorAll('label').find((item) => item.textContent.startsWith('Run a health check')).querySelector('input');
  const labels = ['Path', 'Host header', 'Interval (ms)', 'Timeout (ms)', 'Failures to mark unhealthy', 'Successes to mark healthy', 'Lowest success status code', 'Highest success status code'];
  assert.equal(use().checked, false);
  for (const label of labels) assert.equal(hidden(control(label)), true, label);
  assert.equal(Object.hasOwn(heldDraft().build().version.upstreams.app, 'health'), false);
  use().checked = true;
  use().dispatch('change');
  for (const label of labels) assert.equal(hidden(control(label)), false, label);
  // The path is required, and the rest are left out when they are empty.
  assert.deepEqual(heldDraft().build().faults.map((one) => one.field), ['health_path']);
  type(control('Path'), '/healthz');
  type(control('Timeout (ms)'), '9000');
  type(control('Interval (ms)'), '2000');
  assert.deepEqual(heldDraft().build().version.upstreams.app.health, { path: '/healthz', timeout_ms: 9000, interval_ms: 2000 });
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.deepEqual(sent[1].version.upstreams.app.health, { path: '/healthz', timeout_ms: 9000, interval_ms: 2000 });
  // The refusal opens the group at the field, and writing the field takes it away.
  const refused = control('Timeout (ms)');
  assert.equal(refused.getAttribute('aria-invalid'), 'true');
  assert.equal(errorOf(refused), 'an upstream health timeout_ms is above its interval_ms');
  assert.equal(document.activeElement, refused);
  type(refused, '1000');
  assert.equal(refused.getAttribute('aria-invalid'), null);
  // A refusal about the status codes is told at the field of the lowest code.
  refusal = { at: 'upstreams.app.health.status', sentence: 'an upstream health status is not a range of 100 to 599' };
  type(control('Lowest success status code'), '600');
  type(control('Highest success status code'), '700');
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.deepEqual(sent[3].version.upstreams.app.health.status, [600, 700]);
  assert.equal(control('Lowest success status code').getAttribute('aria-invalid'), 'true');
  assert.equal(errorOf(control('Lowest success status code')), 'an upstream health status is not a range of 100 to 599');
  // Turned off, the group has no health check and nothing is told about it; what was typed is there when it is turned on again.
  use().checked = false;
  use().dispatch('change');
  assert.equal(hidden(control('Path')), true);
  assert.equal(Object.hasOwn(heldDraft().build().version.upstreams.app, 'health'), false);
  assert.equal(heldDraft().faults.length, 0);
  assert.equal(heldDraft().changed, false);
  use().checked = true;
  use().dispatch('change');
  assert.equal(control('Path').value, '/healthz');
  assert.deepEqual(heldDraft().build().version.upstreams.app.health, { path: '/healthz', timeout_ms: 1000, interval_ms: 2000, status: [600, 700] });
  screen.stop();
  forgetDraft();
});

test('the screen of the upstream groups turns on the sticky sessions of a group, writes what was typed and chosen, and tells a refusal at the field that holds it', async () => {
  const version = { sites: [], upstreams: groupOfOne, routes: [], default_upstream: '' };
  let refusal = { at: 'upstreams.app.sticky.cookie', sentence: 'two upstream groups have the same sticky cookie' };
  const { root, screen, sent, pressed, control, errorOf } = await editScreen('upstreams', version, () => refusal);
  const type = (input, value) => {
    input.value = value;
    input.dispatch('input');
  };
  const hidden = (input) => {
    for (let node = input; node !== null; node = node.parent) if (node.hidden) return true;
    return false;
  };
  pressed('Edit');
  // The panel is drawn again for a refusal, so the choices are looked up each time.
  const choiceOf = (label) => root.querySelectorAll('label').find((item) => item.textContent.startsWith(label)).querySelector('input');
  const use = () => choiceOf('Use sticky sessions');
  const labels = ['Cookie name', 'Cookie lifetime (ms)', 'Cookie path', 'Cookie domain', 'SameSite'];
  assert.equal(use().checked, false);
  for (const label of labels) assert.equal(hidden(control(label)), true, label);
  assert.equal(Object.hasOwn(heldDraft().build().version.upstreams.app, 'sticky'), false);
  use().checked = true;
  use().dispatch('change');
  for (const label of labels) assert.equal(hidden(control(label)), false, label);
  // Every key is optional: what is left empty is not written, and the cookie is `HttpOnly` unless the choice is taken off.
  assert.deepEqual(heldDraft().build().version.upstreams.app.sticky, {});
  assert.equal(choiceOf('HttpOnly').checked, true);
  type(control('Cookie name'), 'pin_app');
  type(control('Cookie lifetime (ms)'), '2592000000');
  control('SameSite').value = 'strict';
  control('SameSite').dispatch('change');
  choiceOf('HttpOnly').checked = false;
  choiceOf('HttpOnly').dispatch('change');
  const written = { cookie: 'pin_app', ttl_ms: 2592000000, same_site: 'strict', http_only: false };
  assert.deepEqual(heldDraft().build().version.upstreams.app.sticky, written);
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.deepEqual(sent[1].version.upstreams.app.sticky, written);
  // The refusal opens the group at the field, and writing the field takes it away.
  const refused = control('Cookie name');
  assert.equal(refused.getAttribute('aria-invalid'), 'true');
  assert.equal(errorOf(refused), 'two upstream groups have the same sticky cookie');
  assert.equal(document.activeElement, refused);
  type(refused, 'pin_app2');
  assert.equal(refused.getAttribute('aria-invalid'), null);
  // A refusal about the lifetime is told at its field too.
  refusal = { at: 'upstreams.app.sticky.ttl_ms', sentence: 'an upstream sticky ttl_ms is not whole seconds from 1 s to 30 days' };
  pressed('Close');
  pressed('Check');
  await wait();
  await wait();
  assert.equal(control('Cookie lifetime (ms)').getAttribute('aria-invalid'), 'true');
  // Turned off, the group has no sticky sessions and nothing is told about them; what was typed is there when they are turned on again.
  use().checked = false;
  use().dispatch('change');
  assert.equal(hidden(control('Cookie name')), true);
  assert.equal(Object.hasOwn(heldDraft().build().version.upstreams.app, 'sticky'), false);
  assert.equal(heldDraft().faults.length, 0);
  assert.equal(heldDraft().changed, false);
  use().checked = true;
  use().dispatch('change');
  assert.equal(control('Cookie name').value, 'pin_app2');
  assert.deepEqual(heldDraft().build().version.upstreams.app.sticky, { ...written, cookie: 'pin_app2' });
  screen.stop();
  forgetDraft();
});

test('the confirmation of a saving names the groups whose engine changes, counts the groups by engine, and says which are inspected by a generation that only detects', async () => {
  const version = { sites: [], upstreams: groupOfOne, routes: [], default_upstream: '' };
  const status = statusOf({ chosen: { coraza: FP, modsecurity: OTHER }, running: { coraza: FP, modsecurity: OTHER } });
  // The check passes, and says that the group is inspected by a generation that only detects.
  const answer = { version: OTHER, detect: [{ upstream: 'app', engine: 'modsecurity' }] };
  const { root, screen, sent, pressed, control } = await editScreen('upstreams', version, () => null, { status, answer });
  pressed('Edit');
  const engine = control('Engine');
  engine.value = 'modsecurity';
  engine.dispatch('change');
  pressed('Close');
  pressed('Save and apply');
  await wait();
  await wait();
  assert.equal(sent[0], '/api/managed/check');
  const dialog = root.querySelector('dialog');
  assert.notEqual(dialog, null);
  assert.equal(dialog.querySelector('h2').textContent, 'Save and apply?');
  const said = dialog.textContent;
  for (const text of ['Change Upstream engine app', 'Upstreams inspected by an engine whose generation is detect-only: 1 (app).', 'ModSecurity upstreams', 'Coraza upstreams']) assert.equal(said.includes(text), true, text);
  // The user does not confirm: nothing is sent but the check.
  press(dialog.querySelectorAll('button').find((item) => item.textContent === 'Cancel'));
  await wait();
  assert.equal(sent.length, 2);
  screen.stop();
  forgetDraft();
});

test('a version that is applied by its name is counted by engine in the confirmation with the engines that only detect, and a refusal that names an upstream says which', async () => {
  setLanguage('en');
  const spare = 'c'.repeat(64);
  const version = { sites: [], upstreams: { app: { servers: [], engine: 'modsecurity' }, api: { servers: [] } }, routes: [], default_upstream: 'app' };
  const sentence = 'no generation is chosen for the engine of an upstream';
  const status = statusOf({ chosen: { coraza: FP, modsecurity: OTHER }, running: { coraza: FP, modsecurity: OTHER } });
  status.proxy.engines[1].mode = 'detect';
  const sent = [];
  const api = {
    async call(method, path, body) {
      if (method === 'POST') {
        sent.push([path, body]);
        throw new ApiError('conflict', 409, sentence, { error: sentence, at: 'upstreams.app.engine' });
      }
      if (path === '/api/managed') return { managed: true, current: FP, serving: FP, reachable: true, reloading: false, rollback_to: null, job: null };
      if (path === '/api/managed/versions') return { reachable: true, versions: [{ name: FP, made: 1, current: true, serving: true }, { name: spare, made: 1, current: false, serving: false }] };
      if (path === '/api/status') return status;
      if (path.startsWith('/api/managed/versions/')) return { name: path.slice(-64), made: 1, version };
      return { sha256: 'c'.repeat(64), forward: {} };
    },
  };
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: (error) => lazy(() => error.sentence), refreshStatus() {}, navigate() {} };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = managedScreens[0].mount(ctx, root, { id: null, query: {} });
  await wait();
  await wait();
  await wait();
  const apply = (within) => within.querySelectorAll('button').filter((item) => item.textContent === 'Apply this version')[0];
  press(apply(root.querySelector(`[data-row="${spare}"]`)));
  await wait();
  await wait();
  const dialog = root.querySelector('dialog');
  assert.equal(dialog.querySelector('h2').textContent, 'Apply this version?');
  // The groups are counted by the engine that inspects them (the default engine for the one that names none), and ModSecurity runs a generation of detection.
  const said = dialog.textContent;
  for (const text of ['Coraza upstreams', 'ModSecurity upstreams', 'Currently detect-only']) assert.equal(said.includes(text), true, text);
  press(apply(dialog));
  await wait();
  await wait();
  assert.deepEqual(sent, [['/api/managed/activate', { expect: FP, version: spare }]]);
  assert.equal(root.textContent.includes(`Upstream app: ${sentence}`), true);
  screen.stop();
});

test('a group whose engine the proxy does not run is told so before a saving, one that is starting is told to wait, and one that stopped or failed is not running', async () => {
  const version = { sites: [], upstreams: groupOfOne, routes: [], default_upstream: '' };
  for (const [phase, text] of [['absent', 'ModSecurity is not running in the proxy.'], ['starting', 'ModSecurity is starting.'], ['stopping', 'ModSecurity is not running in the proxy.'], ['failed', 'ModSecurity is not running in the proxy.'], ['ready', null]]) {
    const status = statusOf({ chosen: { coraza: FP, modsecurity: OTHER }, running: phase === 'absent' ? { coraza: FP } : { coraza: FP, modsecurity: OTHER } });
    if (phase !== 'absent') status.proxy.engines[1].phase = phase;
    const { root, screen, pressed, control } = await editScreen('upstreams', version, () => null, { status });
    pressed('Edit');
    const engine = control('Engine');
    engine.value = 'modsecurity';
    engine.dispatch('change');
    const told = ['is not running in the proxy.', 'is starting.'].filter((part) => root.textContent.includes(`ModSecurity ${part}`));
    assert.deepEqual(told, text === null ? [] : [text.slice('ModSecurity '.length)], phase);
    screen.stop();
    forgetDraft();
  }
});

test('the numbers of a version are by the engine that inspects its groups, and a line of an engine that only detects says so', () => {
  setLanguage('en');
  const group = (engine) => ({ servers: [], ...(engine === undefined ? {} : { engine }) });
  const version = { upstreams: { a: group(), b: group('coraza'), c: group('modsecurity') } };
  const pick = (counts) => [counts.coraza, counts.modsecurity, counts.pinned];
  assert.deepEqual(pick(countsOf(version, 'coraza')), [2, 1, 2]);
  assert.deepEqual(pick(countsOf(version, 'modsecurity')), [1, 2, 2]);
  assert.deepEqual(pick(countsOf(version, null)), [null, null, 2]);
  assert.deepEqual(pick(countsOf({ upstreams: 'x' }, 'coraza')), [null, null, null]);
  const labels = (lines) => lines.map((line) => String(line.label));
  const known = diffRows(FP, OTHER, countsOf(version, 'coraza'), countsOf({ upstreams: { a: group('modsecurity'), b: group('coraza') } }, 'coraza'));
  assert.equal(labels(known).includes('Coraza upstreams') && labels(known).includes('ModSecurity upstreams'), true);
  assert.equal(labels(known).includes('Upstreams that name an engine'), false);
  const line = (label, lines) => lines.find((one) => String(one.label) === label);
  assert.equal(line('Coraza upstreams', known).changed, true);
  assert.equal(line('ModSecurity upstreams', known).changed, false);
  // Without the default engine only the groups that name one are counted.
  const unknown = diffRows(FP, OTHER, countsOf(version, null), countsOf(version, null));
  assert.equal(labels(unknown).includes('Upstreams that name an engine'), true);
  assert.equal(labels(unknown).includes('Coraza upstreams'), false);
  // The proxy runs ModSecurity with a generation that only detects: the line of that engine says so, and the other does not.
  const detecting = diffRows(FP, OTHER, countsOf(version, 'coraza'), countsOf(version, 'coraza'), { detecting: ['modsecurity'] });
  assert.equal(Array.isArray(line('ModSecurity upstreams', detecting).after), true);
  assert.equal(typeof line('Coraza upstreams', detecting).after, 'string');
});

test('the groups that a generation of detection inspects are named, twenty of them and then how many more', () => {
  setLanguage('en');
  const names = (n) => Array.from({ length: n }, (_, at) => `g${at}`);
  assert.equal(detectNotice([]), null);
  const twenty = detectNotice(names(20)).textContent;
  assert.equal(twenty.includes('only: 20 (') && twenty.includes('g19') && !twenty.includes('more'), true);
  const more = detectNotice(names(21)).textContent;
  assert.equal(more.includes('g19') && !more.includes('g20') && more.includes('and 1 more'), true);
});

// The state of the upstreams: what the proxy answers is shown as it is, with the configuration that it was read from.
const SEAL = { config: FP, managed: OTHER, replaced: 2, uptime_ms: 5000 };
const listOf = (upstreams, more = {}) => ({ reachable: true, older: false, proxy: { groups: upstreams.length, pages: 1, page: 0, ...SEAL, upstreams, ...more } });
const entry = (index, more = {}) => ({ index, address: `10.0.0.${index + 1}:8080`, weight: 1, weight_override: null, backup: false, max_fails: 3, fail_timeout_ms: 10000, usable: true, drain: false, excluded_ms: 0, fails: 0, in_progress: 0, health: null, ...more });
const groupOf = (name, entries, more = {}) => ({ reachable: true, older: false, proxy: { group: name, balance: 'least_conn', servers: entries.length, pages: 1, page: 0, ...SEAL, entries, ...more } });

/**
 * Mounts the screen of the state of the upstreams for a user of `role` with the answers of the API by path (a change is
 * answered by `POST <path>`, and by `done` when none is given); an `Error` is thrown, and a function is called for the
 * answer, which lets a test hold one back. Gives what the tests look at: the paths that were read (`asked`), the changes
 * that were sent (`sent`, as `[path, body]`), and the buttons by their words.
 */
function upstreamState(answers, route = { id: null, query: {} }, role = 'viewer') {
  const asked = [];
  const sent = [];
  const navigated = [];
  const api = {
    async call(method, path, body) {
      const key = method === 'GET' ? path : `${method} ${path}`;
      if (method === 'GET') asked.push(path);
      else sent.push([path, body]);
      if (answers[key] instanceof Error) throw answers[key];
      if (typeof answers[key] === 'function') return answers[key]();
      return answers[key] ?? (method === 'GET' ? {} : { result: 'done', replaced: 2 });
    },
  };
  const root = document.createElement('main');
  document.body.append(root);
  const screen = upstreamScreens[0].mount({ user: { name: 'ann', role }, api, describe: String, navigate: (hash) => navigated.push(hash) }, root, route);
  const cells = () => root.querySelectorAll('[data-row]').map((line) => line.querySelectorAll('td').map((cell) => cell.textContent));
  const buttons = (words, within = root) => within.querySelectorAll('button').filter((item) => item.textContent === words);
  const button = (words) => buttons(words)[0];
  return { root, screen, asked, sent, navigated, cells, button, buttons };
}

test('the upstream status lists the upstreams, opens one to show its servers, and tells a server that is excluded, a backup and a limit of 0', async () => {
  setLanguage('en');
  const { root, screen, asked, cells } = upstreamState({
    '/api/upstreams?page=0': listOf([
      { name: 'app', balance: 'least_conn', servers: 3, usable: 2, in_progress: 1234 },
      { name: 'api', balance: 'hash', servers: 1, usable: 1, in_progress: 0 },
    ]),
    '/api/upstreams/app?page=0': groupOf('app', [entry(0), entry(1, { usable: false, excluded_ms: 11_200, fails: 3 }), entry(2, { backup: true, max_fails: 0 })]),
  });
  await wait();
  assert.deepEqual(cells(), [['app', 'Least connections', '3', '2', '1,234'], ['api', 'Hash', '1', '1', '0']]);
  assert.equal(root.querySelectorAll('a').some((link) => link.getAttribute('href') === '#/upstream-state/app'), true);
  // The page says which configuration it was read from, in the short form of its two names and the number of reloads.
  for (const text of ['Status as of', `${FP.slice(0, 12)}…`, `${OTHER.slice(0, 12)}…`, 'Reloads that switched the configuration']) assert.equal(root.textContent.includes(text), true, text);
  const intro = () => root.querySelectorAll('p').find((item) => item.getAttribute('class') === 'tc-intro');
  assert.equal(intro().hidden, false);

  screen.show({ id: 'app', query: {} });
  await wait();
  assert.deepEqual(asked, ['/api/upstreams?page=0', '/api/upstreams/app?page=0']);
  assert.deepEqual(cells(), [
    ['0', '10.0.0.1:8080', '1', 'Usable', '0 / 3', '0'],
    ['1', '10.0.0.2:8080', '1', 'Excluded (12 s left)', '3 / 3', '0'],
    ['2', '10.0.0.3:8080 Backup', '1', 'Usable', 'Not counted', '0'],
  ]);
  assert.equal(root.textContent.includes('A backup server is not used while any server that is not a backup is usable.'), true);
  assert.equal(root.textContent.includes('only server'), false);
  assert.equal(intro().hidden, true);
  assert.equal(root.querySelectorAll('a').some((link) => link.getAttribute('href') === '#/upstream-state'), true);
});

test('a server of an upstream with a health check says that it fails the check, before it says that failures exclude it, and says when it has not been checked; an upstream with no check says neither', async () => {
  setLanguage('en');
  const health = (more = {}) => ({ down: false, streak: 0, status: 200, reason: 'ok', checked_ms: 3200, ...more });
  const down = (more = {}) => health({ down: true, streak: 1, status: 500, reason: 'status', checked_ms: 12_900, ...more });
  const { root, cells } = upstreamState(
    {
      '/api/upstreams/app?page=0': groupOf('app', [
        entry(0, { health: health() }),
        entry(1, { health: health({ status: null, reason: null, checked_ms: null }) }),
        entry(2, { usable: false, health: down() }),
        // A code that is held with a result that got none is not shown: it is not the code of the last check.
        entry(3, { usable: false, health: down({ status: 500, reason: 'timeout', checked_ms: 5000 }) }),
        entry(4, { usable: false, excluded_ms: 3000, fails: 3, health: down() }),
        entry(5, { usable: false, drain: true, excluded_ms: 3000, fails: 3, health: down() }),
        entry(6, { usable: false, drain: true, health: health() }),
      ]),
    },
    { id: 'app', query: {} },
  );
  await wait();
  assert.deepEqual(
    cells().map((row) => row[3]),
    [
      'Usable',
      'UsableNot checked yet',
      'UnhealthyLast health check 12 s ago, status 500',
      'UnhealthyLast health check 5 s ago',
      'UnhealthyExcluded (3 s left)Last health check 12 s ago, status 500',
      'DrainingUnhealthyExcluded (3 s left)Last health check 12 s ago, status 500',
      'Draining',
    ],
  );
  // The line below the badges is two phrases that are not broken inside; the rest of what the cell says is not one.
  const phrases = () => root.querySelectorAll('[data-row]').map((line) => line.querySelectorAll('[class="tc-phrase"]').map((item) => item.textContent));
  const checked12 = ['Last health check 12 s ago', 'status 500'];
  assert.deepEqual(phrases(), [[], [], checked12, ['Last health check 5 s ago'], checked12, checked12, []]);
  setLanguage('ja');
  retranslate();
  assert.deepEqual(phrases()[2], ['最後のヘルスチェックは 12 秒前', 'ステータスコード 500']);
  assert.equal(cells()[2][3], '異常（ヘルスチェック）最後のヘルスチェックは 12 秒前、ステータスコード 500');
  setLanguage('en');
  retranslate();
  assert.equal(root.textContent.includes('An unhealthy server is chosen again after its health check succeeds'), true);
  // An upstream with no health check shows the states that it had, and no note about the check.
  const plain = upstreamState({ '/api/upstreams/web?page=0': groupOf('web', [entry(0), entry(1, { usable: false, excluded_ms: 1000 })]) }, { id: 'web', query: {} });
  await wait();
  assert.deepEqual(plain.cells().map((row) => row[3]), ['Usable', 'Excluded (1 s left)']);
  assert.equal(plain.root.textContent.includes('health check'), false);
  // The seconds since the last check are rounded down, and what the answer does not give is not guessed.
  assert.deepEqual(healthOf({ health: health({ checked_ms: 999 }) }), { down: false, unchecked: false, seconds: 0, status: 200 });
  assert.deepEqual(healthOf({ health: { down: true, status: 99, checked_ms: 'x' } }), { down: true, unchecked: false, seconds: null, status: null });
  assert.equal(healthOf({ health: null }), null);
  assert.deepEqual(stateOf({ usable: false, drain: true, health: down() }), { kind: 'draining', seconds: 0 });
  assert.deepEqual(stateOf({ usable: false, excluded_ms: 1500, health: down() }), { kind: 'unhealthy', seconds: 2 });
});

test('the only server of an upstream whose failures reached its limit stays usable, and the line says why it is not excluded', async () => {
  setLanguage('en');
  const { root, cells } = upstreamState(
    { '/api/upstreams/solo?page=0': groupOf('solo', [entry(0, { max_fails: 2, fails: 2 })], { balance: 'round_robin' }) },
    { id: 'solo', query: {} },
  );
  await wait();
  assert.deepEqual(cells(), [['0', '10.0.0.1:8080', '1', 'Usable', '2 / 2It is the only server, so it is not excluded.', '0']]);
  assert.equal(root.textContent.includes('Weighted round robin'), true);
});

test('a proxy that cannot be reached, that is older or that is busy, and an upstream that the running configuration has not, are told with no table', async () => {
  setLanguage('en');
  for (const [answer, text] of [
    [{ reachable: false, older: false, proxy: null }, 'The proxy cannot be reached.'],
    [{ reachable: true, older: true, proxy: null }, 'This proxy does not report the state of its upstreams.'],
    [{ reachable: true, older: false, proxy: null }, 'The proxy is too busy to report its status right now.'],
  ]) {
    const { root, cells } = upstreamState({ '/api/upstreams?page=0': answer });
    await wait();
    assert.equal(root.textContent.includes(text), true, text);
    assert.equal(root.textContent.includes('Status as of'), false);
    assert.deepEqual(cells(), []);
  }
  const { root } = upstreamState({ '/api/upstreams/gone?page=0': new ApiError('refused', 404, 'not found') }, { id: 'gone', query: {} });
  await wait();
  assert.equal(root.textContent.includes('This upstream is not in the running configuration.'), true);
  assert.equal(root.querySelectorAll('a').some((link) => link.getAttribute('href') === '#/upstream-state'), true);
});

test('the pages of the upstreams are moved by the address, and each page is shown with the configuration that it was read from', async () => {
  setLanguage('en');
  const upstream = (name) => ({ name, balance: 'hash', servers: 1, usable: 1, in_progress: 0 });
  const { root, screen, asked, navigated, cells, button } = upstreamState({
    '/api/upstreams?page=0': listOf([upstream('a')], { groups: 40, pages: 3 }),
    '/api/upstreams?page=1': listOf([upstream('b')], { groups: 40, pages: 3, page: 1, config: OTHER, managed: null, replaced: 3 }),
    '/api/upstreams?page=9': listOf([], { groups: 40, pages: 3, page: 9 }),
  });
  await wait();
  assert.equal(root.textContent.includes('Page 1 of 3'), true);
  // The count is of the whole list, not of the one row that this page has.
  assert.equal(root.textContent.includes('Rows: 40'), true);
  assert.equal(root.textContent.includes('Rows 1–1 of 1'), false);
  assert.equal(button('Previous').disabled, true);
  press(button('Next'));
  assert.deepEqual(navigated, ['#/upstream-state?page=1']);
  screen.show({ id: null, query: { page: '1' } });
  await wait();
  // The second page replaces the table and the configuration together: nothing of the first is left.
  assert.deepEqual(cells(), [['b', 'Hash', '1', '1', '0']]);
  assert.equal(root.textContent.includes(`${OTHER.slice(0, 12)}…`), true);
  assert.equal(root.textContent.includes(`${FP.slice(0, 12)}…`), false);
  press(button('Previous'));
  assert.equal(navigated[1], '#/upstream-state');
  // A page past the last one is empty, with the right number of pages, and goes back to the last page.
  screen.show({ id: null, query: { page: '9' } });
  await wait();
  assert.equal(root.textContent.includes('This page is past the last page.'), true);
  assert.equal(root.textContent.includes('Page 10 of 3'), true);
  press(button('Previous'));
  assert.equal(navigated[2], '#/upstream-state?page=2');
  assert.equal(asked.length, 3);
  // The servers of an upstream are counted all together too: this is the second page of 17.
  const big = upstreamState({ '/api/upstreams/big?page=1': groupOf('big', Array.from({ length: 7 }, (_, at) => entry(7 + at)), { servers: 17, pages: 3, page: 1 }) }, { id: 'big', query: { page: '1' } });
  await wait();
  assert.equal(big.root.textContent.includes('Rows: 17') && big.root.textContent.includes('Page 2 of 3'), true);
  assert.equal(big.root.textContent.includes('Rows 1–7 of 7'), false);
});

const upstreamRoute = { 'upstream-state': upstreamScreens[0].route };

test('an upstream name of 1 to 64 characters and a page from 0 to 63 are taken from the address, and the first value past each is dropped', () => {
  const name = (n) => 'a'.repeat(n);
  const taken = parseRoute(`#/upstream-state/${name(64)}?page=63`, upstreamRoute);
  assert.deepEqual([taken.id, taken.query, taken.invalid], [name(64), { page: '63' }, []]);
  assert.deepEqual(parseRoute('#/upstream-state/web_1-b', upstreamRoute).invalid, []);
  assert.deepEqual(parseRoute(`#/upstream-state/${name(65)}`, upstreamRoute).invalid, ['id']);
  for (const bad of ['a%2Fb', 'a%20b', '%C3%A9']) assert.deepEqual(parseRoute(`#/upstream-state/${bad}`, upstreamRoute).invalid, ['id'], bad);
  for (const bad of ['64', '07', '-1', '1.5', 'x']) {
    const dropped = parseRoute(`#/upstream-state?page=${bad}`, upstreamRoute);
    assert.deepEqual([dropped.query, dropped.invalid], [{}, ['page']], bad);
  }
});

test('an answer is read as unreachable first, then as an older proxy, then as busy; a proxy that has no rows is older too', () => {
  const proxy = { upstreams: [] };
  assert.equal(readOf({ reachable: false, older: true, proxy: null }, 'upstreams').kind, 'unreachable');
  assert.equal(readOf({ reachable: true, older: true, proxy: null }, 'upstreams').kind, 'older');
  assert.equal(readOf({ reachable: true, older: false, proxy: null }, 'upstreams').kind, 'busy');
  assert.equal(readOf({ reachable: true, older: false, proxy: {} }, 'upstreams').kind, 'older');
  assert.equal(readOf({ reachable: true, older: false, proxy }, 'entries').kind, 'older');
  assert.deepEqual(readOf({ reachable: true, older: false, proxy }, 'upstreams'), { kind: 'ready', proxy });
});

test('an excluded server says the seconds left rounded up, and the only server of an upstream is told as not excluded when its failures reach the limit', () => {
  assert.deepEqual(stateOf({ usable: true, excluded_ms: 0 }), { kind: 'usable', seconds: 0 });
  assert.deepEqual(stateOf({ usable: false, excluded_ms: 1 }), { kind: 'excluded', seconds: 1 });
  assert.deepEqual(stateOf({ usable: false, excluded_ms: 10_000 }), { kind: 'excluded', seconds: 10 });
  assert.deepEqual(stateOf({ usable: false, excluded_ms: 0 }), { kind: 'excluded', seconds: 0 });
  // A server that is drained is told so first, whatever else is true of it, with the time that failures keep it out when there is one.
  assert.deepEqual(stateOf({ usable: false, drain: true, excluded_ms: 0 }), { kind: 'draining', seconds: 0 });
  assert.deepEqual(stateOf({ usable: false, drain: true, excluded_ms: 1500 }), { kind: 'draining', seconds: 2 });
  assert.equal(stateOf({}), null);
  // A limit of 0 counts nothing, whatever the number of failures says.
  assert.deepEqual(failsOf({ max_fails: 0, fails: 0 }, 3), { kind: 'off' });
  assert.deepEqual(failsOf({ max_fails: 3, fails: 2 }, 1), { kind: 'count', fails: 2, limit: 3, alone: false });
  assert.deepEqual(failsOf({ max_fails: 3, fails: 3 }, 1), { kind: 'count', fails: 3, limit: 3, alone: true });
  assert.deepEqual(failsOf({ max_fails: 3, fails: 3 }, 2), { kind: 'count', fails: 3, limit: 3, alone: false });
  assert.deepEqual(failsOf({ max_fails: 3 }, 1), { kind: 'none' });
});

// The changes of a server: an operator drains it, overrides its weight and clears its failure counts, naming the server
// and the reloads of the configuration that the page was read from; a viewer is offered none of it.
const appPath = '/api/upstreams/app?page=0';
const operatorOf = (entries, answers = {}, more = {}) => upstreamState({ [appPath]: groupOf('app', entries, more), ...answers }, { id: 'app', query: {} }, 'operator');

test('a viewer is offered no change of a server, and an operator is, with the state and the weight told as draining and as an override', async () => {
  setLanguage('en');
  const entries = [entry(0), entry(1, { usable: false, drain: true, excluded_ms: 11_200, fails: 3, weight: 2, weight_override: 5 }), entry(2, { fails: 1 })];
  const viewer = upstreamState({ [appPath]: groupOf('app', entries) }, { id: 'app', query: {} });
  await wait();
  assert.deepEqual(viewer.cells()[1], ['1', '10.0.0.2:8080', '2 (override 5)', 'DrainingExcluded (12 s left)', '3 / 3', '0']);
  assert.equal(viewer.root.querySelectorAll('input').length + viewer.root.querySelectorAll('button').filter((item) => ['Drain', 'Stop draining', 'Override', 'Clear failure counts'].includes(item.textContent)).length, 0);

  const { root, buttons } = operatorOf(entries);
  await wait();
  assert.equal(root.querySelectorAll('input').length, 3);
  assert.deepEqual([buttons('Drain').length, buttons('Stop draining').length, buttons('Override').length, buttons('Remove override').length], [2, 1, 3, 1]);
  // The marks have something to clear where a failure is counted or the server is out: not on the first server.
  assert.deepEqual(buttons('Clear failure counts').map((item) => item.disabled), [true, false, false]);
  assert.equal(root.textContent.includes('All of them are cleared when the proxy restarts.'), true);
});

test('a drain asks first, names the server and the reloads of its page, and asks more strongly when no other server can be chosen', async () => {
  setLanguage('en');
  const { root, sent, asked, button, buttons } = operatorOf([entry(0), entry(1)]);
  await wait();
  press(button('Drain'));
  assert.equal(root.querySelector('dialog').textContent.includes('502'), false);
  press(buttons('Cancel', root.querySelector('dialog'))[0]);
  await wait();
  assert.deepEqual(sent, []);
  press(button('Drain'));
  press(buttons('Drain', root.querySelector('dialog'))[0]);
  await wait();
  await wait();
  assert.deepEqual(sent, [['/api/upstreams/app/drain', { index: 0, address: '10.0.0.1:8080', replaced: 2, drain: true }]]);
  // The page is read again, and the end is told above it.
  assert.deepEqual(asked, [appPath, appPath]);
  assert.equal(root.textContent.includes('10.0.0.1:8080 is now draining.'), true);

  // The only server: draining it would leave the upstream with none, and the question says that every request then fails.
  const solo = upstreamState({ '/api/upstreams/solo?page=0': groupOf('solo', [entry(0)]) }, { id: 'solo', query: {} }, 'operator');
  await wait();
  press(solo.button('Drain'));
  assert.equal(solo.root.querySelector('dialog').textContent.includes('Every request to solo fails with 502'), true);
  press(solo.buttons('Cancel', solo.root.querySelector('dialog'))[0]);
  await wait();
  assert.deepEqual(solo.sent, []);
});

test('draining is the last server that can be chosen only when no other server of the upstream can be, and a page that does not show them all cannot tell', () => {
  const on = entry(0);
  const out = entry(1, { usable: false, drain: true });
  assert.equal(drainLeaves([on, entry(1)], on, 2), 'plain');
  assert.equal(drainLeaves([on, out], on, 2), 'last');
  assert.equal(drainLeaves([on], on, 1), 'last');
  assert.equal(drainLeaves([on, out], on, 17), 'unseen');
  assert.equal(drainLeaves([on, out], on, null), 'unseen');
  // A server that is draining already is not asked about again.
  assert.equal(drainLeaves([out, on], out, 2), 'plain');
  // A server that failures keep out comes back by itself, but a drain does not: draining it leaves the upstream with none for good unless another server can be chosen.
  const kept = entry(1, { usable: false, excluded_ms: 5000 });
  assert.equal(drainLeaves([out, kept], kept, 2), 'last');
  assert.equal(drainLeaves([kept, on], kept, 2), 'plain');
});

test('a weight override is a whole number from 1 to 100, asks first, and is removed by sending null with the key', async () => {
  setLanguage('en');
  assert.deepEqual(['1', '100', '0', '101', 'x'].map(parseWeight), [1, 100, null, null, null]);
  const { root, sent, button, buttons } = operatorOf([entry(0, { weight_override: 5 }), entry(1)]);
  await wait();
  const input = () => root.querySelectorAll('input')[0];
  for (const bad of ['0', '101', 'x']) {
    input().value = bad;
    press(button('Override'));
    assert.equal(input().getAttribute('aria-invalid'), 'true', bad);
    assert.equal(root.querySelector('dialog'), null, bad);
  }
  assert.equal(root.textContent.includes('Enter a whole number from 1 to 100.'), true);
  assert.deepEqual(sent, []);
  input().value = '100';
  press(button('Override'));
  assert.equal(root.querySelector('dialog').textContent.includes('changes from 5 to 100'), true);
  press(buttons('Override', root.querySelector('dialog'))[0]);
  await wait();
  await wait();
  assert.deepEqual(sent, [['/api/upstreams/app/weight', { index: 0, address: '10.0.0.1:8080', replaced: 2, weight: 100 }]]);

  // Taking the override away asks nothing, and names the weight as null: a key that is left out would not be read as that.
  press(button('Remove override'));
  await wait();
  await wait();
  assert.equal(sent.length, 2);
  assert.deepEqual(sent[1], ['/api/upstreams/app/weight', { index: 0, address: '10.0.0.1:8080', replaced: 2, weight: null }]);
  assert.equal(Object.hasOwn(sent[1][1], 'weight'), true);
});

test('Enter in the field of a weight does nothing while a change is sent or the table is read, as its button does', async () => {
  setLanguage('en');
  const held = () => {
    const hold = {};
    hold.promise = new Promise((resolve) => {
      hold.release = resolve;
    });
    return hold;
  };
  const post = held();
  const read = held();
  const page = groupOf('app', [entry(0, { fails: 1 })]);
  let reads = 0;
  const { root, sent, button, buttons } = operatorOf([entry(0, { fails: 1 })], {
    [appPath]: () => {
      reads += 1;
      return reads === 2 ? read.promise : page;
    },
    'POST /api/upstreams/app/clear': () => post.promise,
  });
  await wait();
  // The table is drawn again with every state, so the field is looked up when Enter is pressed.
  const enter = () => {
    const input = root.querySelectorAll('input')[0];
    input.value = '7';
    input.dispatch('keydown', { key: 'Enter' });
  };
  enter();
  assert.equal(root.querySelector('dialog') !== null, true);
  press(buttons('Cancel', root.querySelector('dialog'))[0]);
  await wait();
  assert.equal(root.querySelector('dialog') === null, true);
  // A change is on its way.
  press(button('Clear failure counts'));
  await wait();
  enter();
  assert.equal(root.querySelector('dialog') === null, true);
  // The change is done and the table is being read again.
  post.release({ result: 'done', replaced: 2 });
  await wait();
  await wait();
  assert.equal(sent.length, 1);
  enter();
  assert.equal(root.querySelector('dialog') === null, true);
  read.release(page);
  await wait();
  await wait();
  enter();
  assert.equal(root.querySelector('dialog') !== null, true);
});

test('a change that was not made says nothing changed, and one whose end is not known says so; both read the page again', async () => {
  setLanguage('en');
  const nothing = ['Not changed', 'The table has been reloaded. Check it, then try again.'];
  const unknown = ['Result unknown', 'it is not known whether the change took effect'];
  const cases = [
    [new ApiError('conflict', 409, 'configuration changed'), [...nothing, 'configuration changed']],
    [new ApiError('conflict', 409, 'server changed'), [...nothing, 'server changed']],
    [new ApiError('conflict', 409, 'the proxy does not know this operation'), nothing],
    // A 503 that says that nothing was done: the proxy had no room for the order.
    [new ApiError('unavailable', 503, 'the proxy is busy'), nothing],
    // A 503 `unavailable` does not say it: the audit log could not be written, or the answer did not come in time and the change may have been made. It is read as an end that is not known, with words of its own.
    [new ApiError('unavailable', 503, 'unavailable'), [...unknown, 'The admin process could not finish the request']],
    // The order may have been taken: the proxy could not be reached, or did not answer, or no answer came at all.
    [new ApiError('unavailable', 503, 'the result is not known'), unknown],
    [new ApiError('unknown', 0, ''), unknown],
  ];
  for (const [error, texts] of cases) {
    const { root, asked, sent, buttons } = operatorOf([entry(0, { fails: 1 })], { 'POST /api/upstreams/app/clear': error });
    await wait();
    press(buttons('Clear failure counts')[0]);
    await wait();
    await wait();
    // The counts are cleared with no question: the one change that was sent names the server as the page showed it.
    assert.deepEqual(sent, [['/api/upstreams/app/clear', { index: 0, address: '10.0.0.1:8080', replaced: 2 }]]);
    assert.equal(root.querySelector('dialog'), null);
    const said = root.textContent;
    for (const text of texts) assert.equal(said.includes(text), true, `${error.sentence}: ${text}`);
    assert.equal(said.includes('Result unknown'), texts.includes('Result unknown'), error.sentence);
    assert.equal(asked.length, 2, error.sentence);
  }
});

test('the search in the database asks for nothing without a range, says how far it got when it found nothing, and goes on from that place', async () => {
  setLanguage('en');
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  const asked = [];
  const record = { ts: '2026-12-30T12:00:00.000Z', type: 'request', client: '192.0.2.9', method: 'GET', host: 'h.example', path: '/x', class: 'blocked', status: 403, rule: 949110, id: 'a-1' };
  const answers = [
    { records: [], next: { ts: '2026-12-30T18:00:00.000001Z', id: '0' }, latest: '2026-12-31T00:00:00.000000Z' },
    { records: [record], next: null, latest: '2026-12-31T00:00:00.000000Z' },
  ];
  const api = {
    async call(method, path) {
      asked.push(`${method} ${path}`);
      const answer = answers.shift();
      if (answer === undefined) throw new ApiError('unavailable', 503, 'the database did not answer in time', {});
      return answer;
    },
  };
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: describeError, navigate: () => {} };
  const [screen] = searchScreens;

  const bare = document.createElement('main');
  document.body.append(bare);
  const idle = screen.mount(ctx, bare, { id: null, query: {} });
  await wait();
  assert.deepEqual(asked, []);
  assert.equal(bare.textContent.includes('Choose a range and the filters, then search.'), true);
  idle.stop();

  const root = document.createElement('main');
  document.body.append(root);
  const query = { from: '2026-12-30T00:00:00Z', to: '2026-12-31T00:00:00Z', client: '192.0.2.9' };
  screen.mount(ctx, root, { id: null, query });
  await wait();
  await wait();
  assert.deepEqual(asked, ['GET /api/records/search?from=2026-12-30T00%3A00%3A00Z&to=2026-12-31T00%3A00%3A00Z&client=192.0.2.9']);
  // Nothing was found, and the place that the search got to is said, with the way to go on.
  for (const text of ['No log matched so far', 'The search went back to', 'The logs in the database go up to:']) assert.equal(root.textContent.includes(text), true, text);
  const next = root.querySelectorAll('button').find((item) => item.textContent === 'Next');
  assert.notEqual(next, undefined);
  press(next);
  await wait();
  await wait();
  assert.equal(asked[1], `${asked[0]}&after_ts=2026-12-30T18%3A00%3A00.000001Z&after_id=0`);
  assert.equal(root.textContent.includes('/x'), true);
  assert.equal(root.textContent.includes('The whole range was searched.'), true);
  // A failure of the search is told with its words, and a timeout says what to do.
  const failing = document.createElement('main');
  document.body.append(failing);
  screen.mount(ctx, failing, { id: null, query });
  await wait();
  await wait();
  assert.equal(failing.textContent.includes('The database did not answer in time.'), true);
  assert.equal(failing.textContent.includes('Make the range shorter'), true);
});

test('an answer that is under way when the filters are cleared is dropped, and the screen shows no record of the search that was left', async () => {
  setLanguage('en');
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  const record = { ts: '2026-12-30T12:00:00.000Z', type: 'request', client: '192.0.2.9', method: 'GET', host: 'h.example', path: '/left-behind', class: 'blocked', status: 403, id: 'a-1' };
  const held = gate();
  const api = {
    async call() {
      await held.promise;
      return { records: [record], next: null, latest: null };
    },
  };
  const ctx = { user: { name: 'ann', role: 'operator' }, api, describe: describeError, navigate: () => {} };
  const root = document.createElement('main');
  document.body.append(root);
  const mounted = searchScreens[0].mount(ctx, root, { id: null, query: { from: '2026-12-30T00:00:00Z', to: '2026-12-31T00:00:00Z' } });
  await wait();
  // The user clears the filters while the read is under way, and then the answer comes.
  mounted.show({ id: null, query: {} });
  held.release();
  await wait();
  await wait();
  assert.equal(root.textContent.includes('/left-behind'), false);
  assert.equal(root.textContent.includes('Choose a range and the filters, then search.'), true);
  // The buttons of the screen are not left turned off by the read that was dropped.
  const search = root.querySelectorAll('button').find((item) => item.textContent === 'Search');
  assert.equal(search.disabled, false);
});
