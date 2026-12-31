import assert from 'node:assert/strict';
import { test } from 'node:test';

import { dictionaries } from '../js/i18n.js';
import { FOLLOW_LIMIT_MS, KINDS, POLL_MS, REASONS, RESULTS, followRun, isRun, runOf } from '../js/remote.js';
import { DIFFERS, FETCH_GAP_MS, LIST_MAX, bytesOf, fetchedSoon, mayForce, remoteOf, soonLeft } from '../js/waf/reputation/reputation.js';

const FP = 'a'.repeat(64);
const running = { kind: 'issue', actor: 'ola', target: FP, started: 1_700_000_000, ended: null, state: 'running', result: null, reason: null, lines: null };
const ended = { ...running, ended: 1_700_000_005, state: 'ended', result: 'done', lines: ['site a renewed'] };

test('a run is read only in the form that the API gives, and an answer with another one is none', () => {
  assert.equal(isRun(running), true);
  assert.equal(isRun(ended), true);
  assert.equal(isRun({ ...ended, result: 'unreachable', reason: 'missing', lines: [] }), true);
  assert.equal(isRun({ ...ended, target: null, kind: 'fetch' }), true);
  for (const odd of [
    null,
    [],
    {},
    { ...running, kind: 'activate' },
    { ...running, actor: 7 },
    { ...running, started: -1 },
    { ...running, started: 1.5 },
    { ...running, target: 7 },
    { ...running, ended: 3 },
    { ...running, result: 'done' },
    { ...running, lines: [] },
    { ...ended, state: 'lost' },
    { ...ended, ended: null },
    { ...ended, result: 'ok' },
    { ...ended, reason: 'unplugged' },
    { ...ended, lines: null },
    { ...ended, lines: ['a', 7] },
  ]) {
    assert.equal(isRun(odd), false, JSON.stringify(odd));
  }
  assert.equal(runOf({ configured: true, run: null }), null);
  assert.deepEqual(runOf({ configured: true, run: ended }), ended);
  for (const odd of [null, {}, { run: 7 }, { run: { ...ended, result: 'x' } }]) assert.equal(runOf(odd), undefined);
  // The answers of the two routes that tell the last run.
  assert.deepEqual(remoteOf({ fetch: true, import: false, run: null }), { fetch: true, import: false, run: null });
  for (const odd of [null, { fetch: true, run: null }, { fetch: 'yes', import: true, run: null }, { fetch: true, import: true, run: 3 }]) assert.equal(remoteOf(odd), null);
});

test('every result, every reason and every kind of a run has its words in both languages', () => {
  const keys = [...Object.keys(RESULTS).map((name) => `remote.result.${name}`), ...REASONS.map((name) => `remote.reason.${name}`), ...KINDS.map((name) => `remote.kind.${name}`), 'remote.state.running', 'remote.by', 'remote.gone'];
  for (const code of ['en', 'ja']) for (const key of keys) assert.equal(typeof dictionaries[code][key], 'string', `${code} ${key}`);
});

/** A timer of the test: what is set is run by `tick`, in the order of its time. */
function clock() {
  const timers = [];
  let now = 0;
  return {
    set: (fn, ms) => {
      const timer = { fn, at: now + ms, live: true };
      timers.push(timer);
      return timer;
    },
    clear: (timer) => {
      timer.live = false;
    },
    now: () => now,
    async tick(ms) {
      now += ms;
      for (const timer of timers.filter((one) => one.live && one.at <= now)) {
        timer.live = false;
        await timer.fn();
      }
    },
  };
}

test('a run is read every two seconds until it has ended, and then once more is not asked', async () => {
  const time = clock();
  const reads = [running, running, ended];
  const shown = [];
  const done = [];
  const follow = followRun({ read: async () => reads.shift(), show: (run) => shown.push(run.state), done: (run) => done.push(run.result), gone: () => assert.fail('gone'), fail: () => assert.fail('fail') }, time.set, time.clear, time.now);
  await time.tick(0);
  await time.tick(POLL_MS);
  await time.tick(POLL_MS);
  assert.deepEqual(shown, ['running', 'running', 'ended']);
  assert.deepEqual(done, ['done']);
  await time.tick(POLL_MS * 3);
  assert.equal(reads.length, 0);
  follow.stop();
});

test('the follow ends when the screen is gone, when the run is none, when a read fails and when it has gone on too long', async () => {
  const run = async (read, tell) => {
    const time = clock();
    const told = [];
    const follow = followRun({ read, show: () => told.push('show'), done: () => told.push('done'), gone: () => told.push('gone'), fail: () => told.push('fail') }, time.set, time.clear, time.now);
    await tell(time, follow);
    return told;
  };
  // A run that no longer exists, and a read that throws.
  assert.deepEqual(await run(async () => null, (time) => time.tick(0)), ['gone']);
  assert.deepEqual(await run(async () => undefined, (time) => time.tick(0)), ['gone']);
  assert.deepEqual(await run(async () => Promise.reject(new Error('x')), (time) => time.tick(0)), ['fail']);
  // A follow that is stopped reads nothing more, and one whose read comes after the stop shows nothing.
  assert.deepEqual(await run(async () => running, async (time, follow) => { await time.tick(0); follow.stop(); await time.tick(POLL_MS * 5); }), ['show']);
  let release;
  assert.deepEqual(await run(() => new Promise((resolve) => { release = resolve; }), async (time, follow) => { const pending = time.tick(0); follow.stop(); release(running); await pending; }), []);
  // A run that goes on past the limit is given up with a word, once.
  assert.deepEqual(await run(async () => running, async (time) => { await time.tick(0); await time.tick(FOLLOW_LIMIT_MS); await time.tick(POLL_MS); }), ['show', 'show', 'gone']);
});

test('a list that the command refuses for being far from the list in use may be imported as it is, and nothing else may', () => {
  const refused = { ...ended, kind: 'import', result: 'failed', lines: [DIFFERS] };
  assert.equal(mayForce(refused), true);
  for (const odd of [null, running, ended, { ...refused, kind: 'fetch' }, { ...refused, result: 'refused' }, { ...refused, lines: ['reputation import: the reputation store is in use'] }, { ...refused, lines: [`${DIFFERS} `] }]) {
    assert.equal(mayForce(odd), false, JSON.stringify(odd));
  }
});

test('a fetch is not offered within ten minutes of the time that the list was put in, and is again when the clock has run past them', () => {
  const selected = (age) => ({ age });
  const read = 1_700_000_000_000;
  // The age that the admin process gave at the time of the read, and the time that has passed on the clock of the page since.
  assert.equal(fetchedSoon(selected(FETCH_GAP_MS - 1), read, read), true);
  assert.equal(fetchedSoon(selected(FETCH_GAP_MS), read, read), false);
  assert.equal(fetchedSoon(selected(60_000), read, read + 60_000), true);
  assert.equal(soonLeft(selected(60_000), read, read + 60_000), FETCH_GAP_MS - 120_000);
  assert.equal(fetchedSoon(selected(60_000), read, read + FETCH_GAP_MS - 60_000 - 1), true);
  assert.equal(fetchedSoon(selected(60_000), read, read + FETCH_GAP_MS - 60_000), false);
  assert.equal(soonLeft(selected(60_000), read, read + 3_600_000), 0);
  // No list, an age that is not known, and a clock of the page that went back: nothing is held back for them.
  assert.equal(fetchedSoon(null, read, read), false);
  assert.equal(fetchedSoon({ age: null }, read, read), false);
  assert.equal(soonLeft(selected(1000), read, read - 5000), FETCH_GAP_MS - 1000);
  assert.equal(bytesOf('a\u00e9'), 3);
  assert.equal(bytesOf('x'.repeat(LIST_MAX)), LIST_MAX);
});
