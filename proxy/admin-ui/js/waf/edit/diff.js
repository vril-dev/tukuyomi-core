// The difference between two texts, line by line, for the screen that shows what an edit of a rule file changes.
// `diffLines` is a plain function: it takes the line feeds of both texts as one (CRLF is LF), cuts the lines that both
// begin and end with, and finds the shortest set of lines to drop and to add in what is left (Myers, O(ND)), as far as
// `DIFF_D_MAX` lines. A change that needs more is shown as one block, all of the middle dropped and all of it added
// (`coarse`), so that the work and the memory have a limit whatever the files are. A text that ends without a line
// feed has a last line that is not the same as one that ends with it, so that the difference of only that is a change.
// `diffFiles` gives the differences of more than one file within the lines that the screen shows, and `diffView` draws
// them: the lines are text nodes, and a sign tells what a line is, apart from its colour. Nothing runs when the module
// is loaded.

import { badge, el } from '../../dom.js';
import { w } from '../../i18n.js';

/** The most lines (added and dropped) that are told apart line by line; a change that has more is shown as one block. */
export const DIFF_D_MAX = 2000;
/** The most lines of one file that are shown, and of all the files that one panel shows. */
export const DIFF_FILE_LINES = 1000;
export const DIFF_PANEL_LINES = 3000;
/** The lines of the same text that are shown before and after a change. */
export const DIFF_CONTEXT = 3;

/** The lines of `text` with CRLF as LF: `{ lines, bare }`, where `bare` says that the last line has no line feed. */
function linesOf(text) {
  const plain = text.replaceAll('\r\n', '\n');
  if (plain === '') return { lines: [], bare: false };
  const lines = plain.split('\n');
  if (lines[lines.length - 1] === '') {
    lines.pop();
    return { lines, bare: false };
  }
  return { lines, bare: true };
}

/**
 * The lines of `a` and of `b` (arrays of integers) that the shortest script of at most `limit` lines keeps out of the
 * common lines: `{ del, ins }`, a mark for each line of `a` that is dropped and of `b` that is added. Null when the
 * script needs more than `limit` lines.
 */
function shortest(a, b, limit) {
  const n = a.length;
  const m = b.length;
  if (n === 0 || m === 0) return n + m > limit ? null : { del: new Uint8Array(n).fill(1), ins: new Uint8Array(m).fill(1) };
  const top = Math.min(limit, n + m);
  const offset = top + 1;
  // The furthest `x` on each diagonal `k` (`x - y`), kept after each round `d` for the walk back.
  const reach = new Int32Array(2 * top + 3);
  const rounds = [];
  for (let d = 0; d <= top; d += 1) {
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && reach[offset + k - 1] < reach[offset + k + 1]) ? reach[offset + k + 1] : reach[offset + k - 1] + 1;
      let y = x - k;
      while (x < n && y < m && a[x] === b[y]) {
        x += 1;
        y += 1;
      }
      reach[offset + k] = x;
      if (x >= n && y >= m) return walkBack(rounds, d, n, m);
    }
    rounds.push(reach.slice(offset - d, offset + d + 1));
  }
  return null;
}

/** The lines that the script drops and adds, from the rounds of the search that ended at round `d` at the end of both. */
function walkBack(rounds, d, n, m) {
  const del = new Uint8Array(n);
  const ins = new Uint8Array(m);
  let x = n;
  let y = m;
  for (let round = d; round > 0; round -= 1) {
    const before = rounds[round - 1];
    const at = (k) => before[k + round - 1];
    const k = x - y;
    const down = k === -round || (k !== round && at(k - 1) < at(k + 1));
    const from = down ? k + 1 : k - 1;
    const px = at(from);
    const py = px - from;
    if (down) ins[py] = 1;
    else del[px] = 1;
    x = px;
    y = py;
  }
  return { del, ins };
}

/** The blocks of changed lines of the middle, as the places of their first lines (`head` lines come before) and their numbers. */
function blocksOf(del, ins, head) {
  const blocks = [];
  let i = 0;
  let j = 0;
  while (i < del.length || j < ins.length) {
    if ((i < del.length && del[i] === 1) || (j < ins.length && ins[j] === 1)) {
      const first = { old: head + i, new: head + j };
      while ((i < del.length && del[i] === 1) || (j < ins.length && ins[j] === 1)) {
        while (i < del.length && del[i] === 1) i += 1;
        while (j < ins.length && ins[j] === 1) j += 1;
      }
      blocks.push({ ...first, dropped: head + i - first.old, added: head + j - first.new });
    } else if (i < del.length && j < ins.length) {
      i += 1;
      j += 1;
    } else {
      break;
    }
  }
  return blocks;
}

/**
 * What changes from the text `before` to the text `after`: `{ added, removed, hunks, coarse, cut }`. `added` and
 * `removed` count the lines. A hunk is `{ oldStart, newStart, lines }` (the first line of each text that it holds, from
 * 1), and a line is `{ kind: 'context' | 'add' | 'remove', text, bare }` (`bare`: the last line of its text, which
 * has no line feed). No more than `shown` lines are given in the hunks, and `cut` says that there would have been more.
 */
export function diffLines(before, after, { shown = DIFF_FILE_LINES } = {}) {
  const old = linesOf(before);
  const now = linesOf(after);
  const ids = new Map();
  const numbers = (side) =>
    Int32Array.from(side.lines, (line, at) => {
      const key = `${side.bare && at === side.lines.length - 1 ? '1' : '0'}${line}`;
      if (!ids.has(key)) ids.set(key, ids.size);
      return ids.get(key);
    });
  const a = numbers(old);
  const b = numbers(now);
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head += 1;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail += 1;
  const middleA = a.subarray(head, a.length - tail);
  const middleB = b.subarray(head, b.length - tail);
  let script = shortest(middleA, middleB, DIFF_D_MAX);
  const coarse = script === null;
  if (coarse) script = { del: new Uint8Array(middleA.length).fill(1), ins: new Uint8Array(middleB.length).fill(1) };
  const blocks = blocksOf(script.del, script.ins, head);
  const count = (marks) => marks.reduce((sum, mark) => sum + mark, 0);
  const result = { added: count(script.ins), removed: count(script.del), hunks: [], coarse, cut: false };
  // The blocks that are not more than twice the context apart are one hunk.
  const groups = [];
  for (const block of blocks) {
    const last = groups.at(-1)?.at(-1);
    if (last !== undefined && block.old - (last.old + last.dropped) <= 2 * DIFF_CONTEXT) groups.at(-1).push(block);
    else groups.push([block]);
  }
  /** The lines of a hunk, in order, each as the text that it shows; the lines of the same text are the lines of `old`. */
  function* linesOfHunk(group, lead) {
    let position = group[0].old - lead;
    for (const block of group) {
      for (; position < block.old; position += 1) yield { kind: 'context', text: old.lines[position], bare: false };
      for (let at = block.old; at < block.old + block.dropped; at += 1) yield { kind: 'remove', text: old.lines[at], bare: old.bare && at === old.lines.length - 1 };
      for (let at = block.new; at < block.new + block.added; at += 1) yield { kind: 'add', text: now.lines[at], bare: now.bare && at === now.lines.length - 1 };
      position = block.old + block.dropped;
    }
    for (const end = Math.min(old.lines.length, position + DIFF_CONTEXT); position < end; position += 1) yield { kind: 'context', text: old.lines[position], bare: false };
  }
  let room = shown;
  for (const group of groups) {
    // No hunk is more than the context from the start of the text, and two hunks are more than twice the context apart.
    const lead = Math.min(DIFF_CONTEXT, group[0].old);
    const hunk = { oldStart: group[0].old - lead + 1, newStart: group[0].new - lead + 1, lines: [] };
    for (const line of linesOfHunk(group, lead)) {
      if (room === 0) {
        result.cut = true;
        break;
      }
      room -= 1;
      hunk.lines.push(line);
    }
    if (hunk.lines.length > 0) result.hunks.push(hunk);
    if (result.cut) break;
  }
  return result;
}

/**
 * The differences of `files` (`{ path, before, after }`, texts) within the lines that a panel shows: each gets at
 * most `DIFF_FILE_LINES` of what is left of `DIFF_PANEL_LINES`. Gives `{ path, ...diffLines }` for each, in order.
 */
export function diffFiles(files, { panel = DIFF_PANEL_LINES, each = DIFF_FILE_LINES } = {}) {
  let room = panel;
  return files.map((file) => {
    const diff = diffLines(file.before, file.after, { shown: Math.min(each, room) });
    room -= diff.hunks.reduce((sum, hunk) => sum + hunk.lines.length, 0);
    return { path: file.path, ...diff };
  });
}

const SIGNS = { context: ' ', add: '+', remove: '−' };

/** The notes that say that the difference of one file is shown only in part, or as one block. */
function limitNotes(diff, shownLines) {
  return [
    diff.coarse ? el('p', { class: 'tc-muted tc-small' }, w('redit.changes.coarse', { added: diff.added, removed: diff.removed })) : null,
    diff.cut ? el('p', { class: 'tc-muted tc-small' }, w('redit.changes.cut', { n: shownLines, added: diff.added, removed: diff.removed })) : null,
  ];
}

/** One file of `diffFiles`: its lines, with the numbers of the line in each text and a sign for what the line is. */
function patchView(diff) {
  const lines = diff.hunks.reduce((sum, hunk) => sum + hunk.lines.length, 0);
  const rows = [];
  diff.hunks.forEach((hunk, at) => {
    if (at > 0) rows.push(el('div', { class: 'tc-patch__skip', 'aria-hidden': 'true' }, '…'));
    let old = hunk.oldStart;
    let now = hunk.newStart;
    for (const line of hunk.lines) {
      const numbers = [line.kind === 'add' ? '' : String(old), line.kind === 'remove' ? '' : String(now)];
      if (line.kind !== 'add') old += 1;
      if (line.kind !== 'remove') now += 1;
      rows.push(
        el(
          'div',
          { class: `tc-patch__line tc-patch__line--${line.kind}` },
          el('span', { class: 'tc-patch__no', 'aria-hidden': 'true' }, numbers[0]),
          el('span', { class: 'tc-patch__no', 'aria-hidden': 'true' }, numbers[1]),
          el('span', { class: 'tc-patch__sign' }, SIGNS[line.kind]),
          el('span', { class: 'tc-patch__text' }, line.text, line.bare ? [' ', el('span', { class: 'tc-muted' }, w('redit.line.eol'))] : null),
        ),
      );
    }
  });
  return el('div', { class: 'tc-stack' }, limitNotes(diff, lines), el('div', { class: 'tc-patch', tabindex: '0', role: 'region', 'aria-label': w('redit.changes.of', { path: diff.path }) }, rows));
}

/** The files of `diffFiles` as one `<details>` each, the first of them open. */
export function diffView(diffs) {
  return el(
    'div',
    { class: 'tc-stack' },
    diffs.map((diff, at) => {
      return el(
        'details',
        { class: 'tc-details', open: at === 0 },
        el('summary', {}, el('span', { class: 'tc-mono' }, diff.path), ' ', badge('muted', w('redit.changes.lines', { added: diff.added, removed: diff.removed }))),
        patchView(diff),
      );
    }),
  );
}
