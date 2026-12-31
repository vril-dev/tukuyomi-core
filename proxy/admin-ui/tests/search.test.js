import assert from 'node:assert/strict';
import { test } from 'node:test';

import { parseRoute } from '../js/app.js';
import { dictionaries, setLanguage, t } from '../js/i18n.js';
import { CHECKS, FIELDS, RANGE_MAX, buildQuery, rangeProblem, screens } from '../js/search/search.js';

const DAY = 24 * 3600 * 1000;

test('the query holds the filters that were typed, in the order of the form, and the place to go on from', () => {
  const values = { client: ' 192.0.2.1 ', from: '2026-12-30T00:00:00Z', to: '2026-12-31T00:00:00.5Z', status: '403', class: '', rule: '-5' };
  assert.deepEqual(buildQuery(values), { query: 'from=2026-12-30T00%3A00%3A00Z&to=2026-12-31T00%3A00%3A00.5Z&status=403&rule=-5&client=192.0.2.1', problems: [] });
  const next = { ts: '2026-12-30T12:00:00.500000Z', id: '9223372036854775807' };
  assert.equal(buildQuery({ from: '2026-12-30T00:00:00Z' }, next).query, 'from=2026-12-30T00%3A00%3A00Z&after_ts=2026-12-30T12%3A00%3A00.500000Z&after_id=9223372036854775807');
  // A filter that is not of its form is named and the query is not to be sent; one that is blank is left out.
  assert.deepEqual(buildQuery({ status: '1000', client: 'example.test', id: 'A', rule: '1; DROP' }).problems, ['status', 'rule', 'id', 'client']);
  assert.deepEqual(buildQuery({ type: 'nothing', engine: 'Coraza', generation: 'abc' }).problems, ['type', 'engine', 'generation']);
  assert.equal(buildQuery({}).query, '');
  // The fields are the filters of the records and the range, and no other: a value of another key is never sent.
  assert.deepEqual(FIELDS, ['from', 'to', 'type', 'class', 'status', 'rule', 'id', 'client', 'engine', 'generation']);
  assert.equal(buildQuery({ after_ts: 'x', sql: '1' }).query, '');
  assert.deepEqual(Object.keys(CHECKS), FIELDS);
});

test('the range is needed unless the search is by the request ID alone, is not backwards and is at most 31 days', () => {
  const at = (ms) => new Date(Date.parse('2026-12-01T00:00:00Z') + ms).toISOString();
  assert.deepEqual(rangeProblem({}), ['from', 'missing']);
  assert.deepEqual(rangeProblem({ to: at(DAY) }), ['from', 'missing']);
  assert.equal(rangeProblem({ id: '0186af5443bddbd9-1' }), null);
  assert.equal(rangeProblem({ from: at(0), to: at(DAY) }), null);
  // 31 days to the millisecond, and one more.
  assert.equal(RANGE_MAX, 31 * DAY);
  assert.equal(rangeProblem({ from: at(0), to: at(RANGE_MAX) }), null);
  assert.deepEqual(rangeProblem({ from: at(0), to: at(RANGE_MAX + 1) }), ['to', 'long']);
  assert.deepEqual(rangeProblem({ from: at(DAY), to: at(0) }), ['to', 'backwards']);
  assert.equal(rangeProblem({ from: at(0), to: at(0) }), null);
  // A range that has a start and no end runs to the time now.
  assert.equal(rangeProblem({ from: new Date(Date.now() - DAY).toISOString() }), null);
  assert.deepEqual(rangeProblem({ from: new Date(Date.now() - 40 * DAY).toISOString() }), ['to', 'long']);
});

test('the screen is for an operator, has an address of its own, and the address holds filters only', () => {
  assert.equal(screens.length, 1);
  const [screen] = screens;
  assert.deepEqual([screen.id, screen.least], ['search', 'operator']);
  const known = { search: screen.route };
  const route = parseRoute('#/search?from=2026-12-30T00:00:00Z&client=192.0.2.1&status=403', known);
  assert.deepEqual([route.screen, route.id, route.query, route.invalid], ['search', null, { from: '2026-12-30T00:00:00Z', client: '192.0.2.1', status: '403' }, []]);
  // The place to go on from is not in the address, and a value that is not of its form is dropped.
  const dropped = parseRoute('#/search?after_ts=x&status=1000&engine=coraza', known);
  assert.deepEqual([dropped.query, dropped.invalid], [{ engine: 'coraza' }, ['key', 'status']]);
});

test('every sentence that the API gives for the search has its words in both languages, spelled as the API gives them', () => {
  const sentences = [
    'records search is not configured',
    'from is needed unless the search is by id alone',
    'to is before from',
    'the range of the search is longer than 31 days',
    'from and to of the query go together',
    'after_ts and after_id of the query go together',
    'the position to continue from is not in the range of the search',
    'a search is under way',
    'the search process cannot be reached',
    'the answer of the search process is not valid',
    'the search process cannot connect to the database',
    'the database refused the login of the search process',
    'the database did not answer in time',
    'the schema of the database is newer than this program',
    'the tables of the records are not in the database, or the user of the search cannot see them',
    'the database refused or failed the search',
  ];
  for (const text of sentences) {
    for (const code of ['ja', 'en']) {
      assert.equal(Object.hasOwn(dictionaries[code], text), true, `${code}: ${text}`);
    }
    setLanguage('ja');
    assert.notEqual(t(text), text, text);
  }
  setLanguage('en');
});
