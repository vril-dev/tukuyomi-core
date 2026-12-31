// The forms that a host, a path, a method and the name of an argument have where an exclusion names them (`exclusionText`) and
// where a try of an edit is told what request it is for (`try.js`). They are the one place that says what each is. Nothing runs
// when the module is loaded.

const isText = (value) => typeof value === 'string';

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
