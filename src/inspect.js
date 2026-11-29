export class Rejection extends Error {
  constructor(status, rule) {
    super(rule);
    this.status = status;
    this.rule = rule;
  }
}
const reject = (status, rule) => {
  throw new Rejection(status, rule);
};
const utf8 = new TextDecoder('utf-8', {
  fatal: true
});
function decoded(s) {
  if (!/%[0-9a-f]{2}/i.test(s)) return s;
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}
function variants(s) {
  const d = decoded(s);
  return d === s ? [s] : [s, d, decoded(d)];
}
export function target(url) {
  if (url.length > 8192) reject(414, 'LIMIT-URI');
  if (!url.startsWith('/') || url.startsWith('//') || /[#\\\x00-\x20\x7f]/.test(url)) reject(400, 'PROTO-TARGET');
  const ix = url.indexOf('?');
  const path = ix < 0 ? url : url.slice(0, ix),
    query = ix < 0 ? '' : url.slice(ix + 1);
  let route;
  try {
    route = decodeURIComponent(path);
    decodeURIComponent(query);
  } catch {
    reject(400, 'PROTO-ENCODING');
  }
  // Reject paths whose segment boundaries change on a second parser pass.
  if (/%(?:2f|5c|25|00|3f|23)/i.test(path) || /[\x00-\x1f\x7f]/.test(route)) reject(400, 'PROTO-PATH');
  return {
    route,
    path: variants(path),
    query: params(query),
    body: [],
    header: []
  };
}
function params(text) {
  const out = [];
  for (const [key, value] of new URLSearchParams(text)) {
    out.push(...variants(key), ...variants(value));
    if (out.length > 2048) reject(400, 'LIMIT-FIELDS');
  }
  return out;
}
export function headerInput(req) {
  const out = [];
  for (const [name, value] of Object.entries(req.headers)) {
    for (const item of Array.isArray(value) ? value : [value]) out.push(...variants(name + ': ' + item));
  }
  return out;
}
// JSON.parse keeps only the last occurrence of an object key. Check validated
// tokens as well, so the firewall and origin cannot select different values.
function checkObjectKeys(text) {
  const containers = [];
  const tokens = /"(?:\\[\s\S]|[^"\\])*"|[{}\[\]]/g;
  for (const match of text.matchAll(tokens)) {
    const token = match[0];
    if (token === '{' || token === '[') {
      containers.push(token === '{' ? new Set() : null);
      if (containers.length > 32) reject(400, 'LIMIT-JSON');
    } else if (token === '}' || token === ']') {
      containers.pop();
    } else {
      let after = match.index + token.length;
      while (after < text.length && /[\t\n\r ]/.test(text[after])) after++;
      if (text[after] !== ':') continue;
      const name = JSON.parse(token),
        keys = containers.at(-1);
      if (keys.has(name)) reject(400, 'PROTO-JSON-KEY');
      keys.add(name);
    }
  }
}
export function bodyInput(buf, type) {
  if (!buf.length) return [];
  const parts = (type || '').toLowerCase().split(';').map(v => v.trim());
  const [media] = parts;
  if (parts.slice(1).some(p => p !== 'charset=utf-8' && p !== 'charset="utf-8"')) reject(415, 'PROTO-CHARSET');
  let text;
  try {
    text = utf8.decode(buf);
  } catch {
    reject(400, 'PROTO-UTF8');
  }
  if (media === 'application/x-www-form-urlencoded') {
    try {
      decodeURIComponent(text.replaceAll('+', ' '));
    } catch {
      reject(400, 'PROTO-ENCODING');
    }
    return params(text);
  }
  if (media === 'application/json' || /^application\/[\w.-]+\+json$/.test(media)) {
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      reject(400, 'PROTO-JSON');
    }
    checkObjectKeys(text);
    const out = [text],
      pending = [[data, 0]];
    let visited = 0;
    while (pending.length) {
      const [value, depth] = pending.pop();
      if (++visited > 4096 || depth > 32) reject(400, 'LIMIT-JSON');
      if (value !== null && typeof value === 'object') {
        const entries = Object.entries(value);
        if (entries.length + pending.length > 4096) reject(400, 'LIMIT-JSON');
        for (const [k, v] of entries) {
          out.push(...variants(k));
          pending.push([v, depth + 1]);
        }
      } else if (typeof value === 'string') out.push(...variants(value));
    }
    return out;
  }
  if (media === 'text/plain') return variants(text);
  reject(415, 'PROTO-MEDIA');
}
export function readBody(req, max, timeout = 10000) {
  return new Promise((resolve, fail) => {
    const chunks = [];
    let size = 0;
    function finish(error) {
      clearTimeout(timer);
      req.off('data', data).off('end', end).off('aborted', abort).off('error', abort);
      if (error) {
        req.pause();
        fail(error);
      } else resolve(Buffer.concat(chunks, size));
    }
    function data(chunk) {
      size += chunk.length;
      if (size > max) return finish(new Rejection(413, 'LIMIT-BODY'));
      chunks.push(chunk);
    }
    const end = () => finish(),
      abort = () => finish(new Rejection(400, 'PROTO-ABORT'));
    const timer = setTimeout(() => finish(new Rejection(408, 'LIMIT-READ-TIME')), timeout);
    req.on('data', data).once('end', end).once('aborted', abort).once('error', abort);
  });
}
