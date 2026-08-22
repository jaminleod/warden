// Map a backend error path onto a line in the authored JSON.
//
// The backend reports failures as { path, message } with paths like
// "watchlist[1].rules[0].args[0]" or "watchlist[2].syscall". To mark those in
// the editor's gutter the UI needs the line each path sits on, which means
// knowing where every value in the text starts — something JSON.parse throws
// away. So this walks the text and records positions.
//
// It is a locator, not a validator. The UI's only check on a policy is that it
// parses; the backend owns every judgement about shape, and this runs on text
// already known to be valid JSON.

/**
 * Index a JSON document by path.
 *
 * @param {string} text valid JSON
 * @returns {Map<string, number>} path -> 1-based line number.
 *          Root-level keys are bare ("name"), nested ones dotted, array
 *          elements bracketed — exactly the form the backend emits.
 */
export function jsonPathLines(text) {
  const out = new Map();
  if (typeof text !== 'string' || !text.length) return out;

  // Line number for any offset, precomputed. Counting newlines per lookup
  // instead would make indexing a large policy quadratic.
  const lineOf = new Int32Array(text.length + 1);
  for (let k = 0, ln = 1; k <= text.length; k++) {
    lineOf[k] = ln;
    if (text[k] === '\n') ln += 1;
  }

  let i = 0;

  const ws = () => { while (i < text.length && /\s/.test(text[i])) i += 1; };

  const string = () => {
    // Opening quote is already confirmed by the caller.
    i += 1;
    let s = '';
    while (i < text.length && text[i] !== '"') {
      if (text[i] === '\\') {
        // Escapes only matter here for not mistaking \" for the end of the
        // string. The decoded value is used solely to build a path segment.
        const c = text[i + 1];
        s += c === 'n' ? '\n' : c === 't' ? '\t' : c ?? '';
        i += 2;
        continue;
      }
      s += text[i];
      i += 1;
    }
    i += 1;
    return s;
  };

  const value = (path) => {
    ws();
    const start = i;
    const c = text[i];

    if (c === '{') {
      i += 1;
      ws();
      if (text[i] === '}') { i += 1; }
      else {
        for (;;) {
          ws();
          if (text[i] !== '"') break;          // malformed; stop rather than spin
          const keyAt = i;
          const key = string();
          ws();
          if (text[i] === ':') i += 1;
          const p = path ? `${path}.${key}` : key;
          value(p);
          // Override the value's own position with the key's. An error about
          // a member names the member, and on a wrapped object the key is the
          // line a reader is looking for.
          out.set(p, lineOf[keyAt]);
          ws();
          if (text[i] === ',') { i += 1; continue; }
          if (text[i] === '}') i += 1;
          break;
        }
      }
    } else if (c === '[') {
      i += 1;
      ws();
      if (text[i] === ']') { i += 1; }
      else {
        for (let n = 0; ; n += 1) {
          value(`${path}[${n}]`);
          ws();
          if (text[i] === ',') { i += 1; continue; }
          if (text[i] === ']') i += 1;
          break;
        }
      }
    } else if (c === '"') {
      string();
    } else {
      // number, true, false, null — anything up to the next structural byte.
      while (i < text.length && !',}] \t\r\n'.includes(text[i])) i += 1;
    }

    if (path) out.set(path, lineOf[start]);
    return start;
  };

  try { value(''); } catch { return out; }
  return out;
}

/**
 * Resolve each error to a line, walking up the path when the exact node is not
 * found. A path can name something the text does not contain — a missing
 * required field is reported at the path it *should* have been at — and
 * pointing at the enclosing entry beats pointing nowhere.
 *
 * @returns {Array<{path: string, message: string, line: number|null}>}
 */
export function locateErrors(errors, text) {
  const index = jsonPathLines(text);
  return (errors ?? []).map((e) => {
    let p = e.path ?? '';
    let line = null;
    while (p) {
      if (index.has(p)) { line = index.get(p); break; }
      const cut = Math.max(p.lastIndexOf('.'), p.lastIndexOf('['));
      if (cut <= 0) break;
      p = p.slice(0, cut);
    }
    return { path: e.path ?? '', message: e.message ?? 'invalid', line };
  });
}
