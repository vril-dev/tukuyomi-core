// The table of the routes that are not inspected, which the import of rules and the edit of a generation both have: a
// line is a host (which may be left empty) and a path, and the user adds and drops lines. The lines hold what was
// typed, and `routesOfRows` makes the routes of them, as the API takes them. Nothing runs when the module is loaded.

import { button, el, mount } from '../dom.js';
import { w } from '../i18n.js';
import { Field, textInput } from '../parts.js';

/**
 * The routes of the lines of the table of routes (`{ host, path }` as typed): a line with neither is left out, a line
 * with a host and no path is a problem (`missing`, the places of such lines), and the others are routes.
 */
export function routesOfRows(lines) {
  const routes = [];
  const missing = [];
  lines.forEach((line, at) => {
    const host = line.host.trim();
    const path = line.path.trim();
    if (host === '' && path === '') return;
    if (path === '') missing.push(at);
    else routes.push(host === '' ? { path, action: 'bypass' } : { host, path, action: 'bypass' });
  });
  return { routes, missing };
}

export class RouteRows {
  /** `box` is the element that holds the lines, and `changed` is called when a line is typed in, added or dropped. */
  constructor(box, changed) {
    this.box = box;
    this.changed = changed;
    /** The lines: `{ host, path, node }`, the fields of the typed text and the row that holds them. */
    this.lines = [];
  }

  /** Adds a line, with the text `host` and `path` in it; `focus` puts the focus on its host. */
  add(focus, { host = '', path = '' } = {}) {
    const hostField = new Field(w('import.r.host'), textInput({ name: 'route-host', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', placeholder: 'admin.example.com' }));
    const pathField = new Field(w('import.r.path_label'), textInput({ name: 'route-path', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', placeholder: '/api/generations' }));
    hostField.control.value = host;
    pathField.control.value = path;
    const line = { host: hostField, path: pathField };
    for (const field of [hostField, pathField]) field.control.addEventListener('input', () => this.changed());
    const remove = button('small quiet', w('import.remove'), () => {
      this.lines.splice(this.lines.indexOf(line), 1);
      this.draw();
      this.changed();
    });
    line.node = el('div', { class: 'tc-rows__row' }, hostField.node, pathField.node, remove);
    this.lines.push(line);
    this.draw();
    if (focus) hostField.control.focus();
  }

  draw() {
    mount(this.box, this.lines.map((line) => line.node));
  }

  /** What is typed in the lines: `{ host, path }` for each, as `routesOfRows` takes them. */
  values() {
    return this.lines.map((line) => ({ host: line.host.control.value, path: line.path.control.value }));
  }

  /** Puts `rows` (`{ host, path }`) in place of the lines. */
  fill(rows) {
    this.lines = [];
    for (const row of rows) this.add(false, row);
  }
}
