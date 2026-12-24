// The candidates of a false positive: the records of requests that a rule judged, counted by what they have in common.
// A page of `GET /api/records?ruled=true` (at most 500 records) goes in, and out come the rows of a table: for each engine,
// generation, mode, host, path, method and rule number that the records name, how many requests there were, from how
// many clients, when the first and the last were, and the number of the latest request, so that its record can be opened.
// The requests that had an `Upgrade` header are counted in rows of their own.
// A rule that decided the verdict is told apart from the rules that matched, as the record does (`rule` and `rules`), and
// both are candidates, except the numbers that no exclusion is made of (see `ruleProblem`). What is counted is the page that
// was read, and a page is never added to another. Every value is checked here, and not trusted because the API filtered the
// records. Nothing runs when the module is loaded.

import { CHECKS } from '../records.js';

/** The most numbers of `rules` that are read from one record (the proxy keeps at most 16). */
export const RULES_MOST = 16;

const plain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const text = (value) => (typeof value === 'string' ? value : '');

/** Whether `rule` is the number of a rule: a whole number of at least 1 that JavaScript holds exactly. */
export const isRuleNumber = (rule) => Number.isSafeInteger(rule) && rule > 0;

/** The numbers that a rule of the CRS has when it adds to the score or decides on the verdict, and those that the proxy keeps for itself: no exclusion is made of them. */
const REFUSED = [
  [4000001, 4000011, 'reserved'],
  [949000, 949999, 'evaluation'],
  [959000, 959999, 'evaluation'],
  [980000, 980999, 'evaluation'],
];

/** Why no exclusion is made for the rule `rule`: `invalid` (not the number of a rule), `reserved` or `evaluation`; null when one can be. */
export function ruleProblem(rule) {
  if (!isRuleNumber(rule)) return 'invalid';
  for (const [from, to, why] of REFUSED) if (rule >= from && rule <= to) return why;
  return null;
}

/** The time of `ts` (milliseconds since 1970) when it has the form that the records give, else null. */
function timeOf(ts) {
  if (typeof ts !== 'string' || !CHECKS.from(ts)) return null;
  const at = Date.parse(ts);
  return Number.isFinite(at) ? at : null;
}

/** The request number of a record when it has the form of one, else null. */
const requestOf = (id) => (typeof id === 'string' && CHECKS.id(id) ? id : null);

/** What the records of one row have in common that changes with each record: the times, the clients and the latest request. */
class Tally {
  constructor() {
    this.count = 0;
    this.clients = new Set();
    this.first = null;
    this.last = null;
    this.latestId = null;
    this.more = false;
    this.cut = new Set();
    this.decided = new Set();
  }

  /** `record` is one of the requests of the row, in the order that the API gives them (the newest first); `at` is its time. */
  add(record, at) {
    this.count += 1;
    // The latest request is the one with the latest time; when no record has a time, it is the one that the API gave first.
    if (this.count === 1) this.latestId = requestOf(record.id);
    if (at !== null) {
      if (this.first === null || at < this.first) this.first = at;
      if (this.last === null || at > this.last) {
        this.last = at;
        this.latestId = requestOf(record.id);
      }
    }
    if (typeof record.client === 'string' && record.client !== '') this.clients.add(record.client);
    if (record.rules_more === true) this.more = true;
    this.decided.add(record.rule);
    // A `cut` that is not a list is not known: it is told as a name that no field has.
    if (record.cut === undefined) return;
    if (Array.isArray(record.cut)) for (const name of record.cut) this.cut.add(typeof name === 'string' ? name : '?');
    else this.cut.add('?');
  }

  /** The row: the counts and the marks, with what the key says of the request. */
  row(key, rule) {
    return { ...key, rule, count: this.count, clients: this.clients.size, first: this.first, last: this.last, latestId: this.latestId, more: this.more, cut: [...this.cut].sort(), decided: [...this.decided].sort((a, b) => a - b) };
  }
}

/**
 * The candidates in `records` (the `records` of an answer of `GET /api/records?ruled=true`): `{ candidates, unrecorded,
 * seen, skipped, first, last }`.
 * - `candidates` are rows `{ engine, generation, mode, host, path, method, upgrade, rule, count, clients, first, last,
 *   latestId, more, cut, decided }`, one for each rule number of the key, in the order of the most requests first and, for as
 *   many, the latest first. A value of the key that the record does not have (or has as something that is not text) is '',
 *   but `upgrade`, which is whether the record says that the request had an `Upgrade` header (a proxy before 0.4.1 does not
 *   say it). `first` and `last` are times in milliseconds, from the `ts` of the records and not from their places in the
 *   file, and null when none had one; `latestId` is the number of the latest request (null when there is none that can be
 *   named); `clients` is the number of different `client` values, which is not a number of people; `more` is whether a
 *   record had matched rules that it did not list; `cut` names the fields that a record held in part; `decided` are the
 *   numbers of the rules that decided the verdict for these requests (`rule` of the records, which can be the rule of the row).
 * - `unrecorded` is the number of the requests that a rule judged and whose record names no rule that can be a candidate.
 * - `seen` is the number of records that were counted, `skipped` the number of the others (what is not a request, or
 *   has no `rule` that is the number of a rule), and `first` and `last` are the times of the earliest and the latest of
 *   the records that were counted (null when none has one).
 * The rules of a row are the rule that decided (`rule`) and the rules that matched (`rules`), a number that is in more than
 * one place counting once for the request, and numbers that differ counting each. A rule that no exclusion is made of
 * (see `ruleProblem`) is no candidate, and a record that has no other rule is `unrecorded`.
 */
export function candidatesOf(records) {
  const rows = new Map();
  let unrecorded = 0;
  let seen = 0;
  let skipped = 0;
  let first = null;
  let last = null;
  for (const record of Array.isArray(records) ? records : []) {
    if (!plain(record) || record.type !== 'request' || !isRuleNumber(record.rule)) {
      skipped += 1;
      continue;
    }
    seen += 1;
    const at = timeOf(record.ts);
    if (at !== null) {
      if (first === null || at < first) first = at;
      if (last === null || at > last) last = at;
    }
    const key = { engine: text(record.engine), generation: text(record.generation), mode: text(record.mode), host: text(record.host), path: text(record.path), method: text(record.method), upgrade: record.upgrade === true };
    // The rule that decided is not among the `rules` that matched, so it is a cause as much as they are (a rule of the user that denies, or a CRS that blocks by one match); the rules of an evaluation and the reserved ones are no candidates, as they cannot be excluded.
    const rules = [];
    for (const rule of [record.rule, ...(Array.isArray(record.rules) ? record.rules.slice(0, RULES_MOST) : [])]) if (ruleProblem(rule) === null && !rules.includes(rule)) rules.push(rule);
    if (rules.length === 0) unrecorded += 1;
    for (const rule of rules) {
      // The key is a list, so that no text that a record holds can run two values into one.
      const id = JSON.stringify([key.engine, key.generation, key.mode, key.host, key.path, key.method, key.upgrade, rule]);
      if (!rows.has(id)) rows.set(id, { key, rule, id, tally: new Tally() });
      rows.get(id).tally.add(record, at);
    }
  }
  const candidates = [...rows.values()].map((entry) => ({ ...entry.tally.row(entry.key, entry.rule), id: entry.id }));
  candidates.sort((a, b) => b.count - a.count || (b.last ?? -1) - (a.last ?? -1) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { candidates, unrecorded, seen, skipped, first, last };
}
