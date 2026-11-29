const $ = id => document.getElementById(id);
function el(tag, cls = '', text = '') {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  n.textContent = text;
  return n;
}
function button(text, fn, cls = 'secondary') {
  const b = el('button', cls, text);
  b.type = 'button';
  b.onclick = fn;
  return b;
}
function choice(values, current, fn, label) {
  const s = el('select');
  s.setAttribute('aria-label', label);
  for (const [value, title] of values) {
    const o = el('option', '', title);
    o.value = value;
    o.selected = current === value;
    s.append(o);
  }
  s.onchange = () => fn(s.value);
  return s;
}
const number = new Intl.NumberFormat(),
  time = new Intl.DateTimeFormat(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false
  });
const names = {
  overview: 'Overview',
  events: 'Event log',
  policy: 'Policy editor',
  history: 'Revision history'
};
const labels = {
  passed: 'Forwarded',
  blocked: 'Blocked',
  flagged: 'Flagged',
  error: 'Error'
};
const heads = {
  overview: ['Traffic overview', 'Requests and decisions across your gateway.'],
  events: ['Event log', 'Inspect individual decisions and export the request record.'],
  policy: ['Policy editor', 'Configure the rules and limits applied to incoming requests.'],
  history: ['Revision history', 'Review policy changes and restore a previous configuration.']
};
let token = '',
  page = 'overview',
  range = '24h',
  filter = '',
  cursor = null,
  back = [],
  generation = 0,
  resizeObserver;
const setNotice = t => {
  $('notice').textContent = t;
};
async function api(path, method = 'GET', data) {
  const session = token;
  const response = await fetch(path, {
    method,
    headers: {
      Authorization: 'Bearer ' + session,
      ...(data ? {
        'content-type': 'application/json'
      } : {})
    },
    body: data ? JSON.stringify(data) : undefined,
    cache: 'no-store',
    credentials: 'omit',
    redirect: 'error'
  });
  if (!response.ok) {
    const err = await response.json().catch(() => ({}));
    if (response.status === 401 && session === token) signout();
    throw new Error(err.error || 'HTTP ' + response.status);
  }
  return path.startsWith('/api/export') ? response.blob() : response.json();
}
function signout() {
  generation++;
  token = '';
  resizeObserver?.disconnect();
  $('detail').close();
  $('shell').hidden = true;
  $('login').hidden = false;
  $('view').replaceChildren();
  $('secret').value = '';
  $('secret').focus();
}
$('signout').onclick = signout;
$('login-form').onsubmit = async e => {
  e.preventDefault();
  $('login-error').textContent = '';
  token = $('secret').value.trim();
  try {
    const s = await api('/api/summary?range=1h');
    $('secret').value = '';
    $('environment').textContent = s.demo ? 'DEMO WORKSPACE · SAMPLE HISTORY' : 'GATEWAY OPERATIONS';
    $('login').hidden = true;
    $('shell').hidden = false;
    navigate('overview');
  } catch (err) {
    token = '';
    $('login-error').textContent = err.message;
  }
};
$('dialog-close').onclick = () => $('detail').close();
function dialog(title, node) {
  $('dialog-title').textContent = title;
  $('dialog-body').replaceChildren(node);
  $('detail').showModal();
}
function card(title, right) {
  const box = el('section', 'card'),
    h = el('div', 'card-head');
  h.append(el('h2', '', title));
  if (right) h.append(right);
  box.append(h);
  return box;
}
function detail(e) {
  const d = el('dl', 'detail-list');
  for (const [k, v] of Object.entries({
    'Request ID': e.id,
    'Received': new Date(e.at).toLocaleString(),
    'Decision': labels[e.outcome],
    'HTTP status': e.status,
    'Method': e.method,
    'Client alias': e.client,
    'Rule IDs': e.rules.join(', ') || 'None',
    'Anomaly score': e.score,
    'Elapsed': e.ms + ' ms',
    'Policy revision': e.rev
  })) {
    d.append(el('dt', '', k), el('dd', '', String(v)));
  }
  dialog('Request details', d);
}
function table(headers, rows) {
  const wrap = el('div', 'table-wrap'),
    t = el('table'),
    head = el('thead'),
    tr = el('tr'),
    body = el('tbody');
  for (const h of headers) {
    const th = el('th', '', h);
    th.scope = 'col';
    tr.append(th);
  }
  head.append(tr);
  for (const row of rows) {
    const r = el('tr');
    for (const cell of row) {
      const td = el('td');
      td.append(cell);
      r.append(td);
    }
    body.append(r);
  }
  t.append(head, body);
  wrap.append(t);
  return wrap;
}
function eventTable(events) {
  if (!events.length) return el('p', 'empty', 'No matching requests. Send a request through the gateway to see its first decision.');
  return table(['Time', 'Decision', 'Method', 'HTTP', 'Rule', 'Request ID'], events.map(e => [el('span', 'mono', time.format(e.at)), el('span', 'pill ' + e.outcome, labels[e.outcome]), e.method, el('span', 'mono', String(e.status)), el('span', 'mono', e.rules[0] || '—'), button(e.id.slice(0, 8), () => detail(e), 'link-button')]));
}
function chart(s) {
  const box = el('section', 'card signal'),
    top = el('div', 'card-head'),
    left = el('div'),
    leg = el('div', 'legend');
  left.append(el('div', 'chart-label', 'REQUEST VOLUME'), el('h2', '', 'Traffic activity'));
  for (const label of ['Total', 'Blocked']) {
    const key = el('span');
    key.append(el('i'), label);
    leg.append(key);
  }
  top.append(left, leg);
  const plot = el('canvas');
  plot.setAttribute('role', 'img');
  plot.setAttribute('aria-label', s.requests + ' total requests and ' + s.totals.blocked + ' gateway blocks in this window.');
  const foot = el('div', 'chart-foot'),
    stamp = range === '1h' ? {
      hour: '2-digit',
      minute: '2-digit'
    } : {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    };
  const label = t => new Date(t).toLocaleString(undefined, stamp);
  foot.append(el('span', '', label(s.start)), el('span', '', 'BUCKET · ' + s.step / 60000 + ' MIN'), el('span', '', label(s.now)));
  box.append(top, plot, foot);
  function draw() {
    const w = plot.clientWidth,
      h = plot.clientHeight;
    if (!w || !h) return;
    const dpr = devicePixelRatio || 1;
    plot.width = Math.round(w * dpr);
    plot.height = Math.round(h * dpr);
    const ctx = plot.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const totals = s.series.map(v => v.blocked + v.passed + v.flagged + v.error),
      max = Math.max(4, Math.ceil(Math.max(...totals) / 4) * 4);
    const top = 12,
      bottom = h - 10,
      left = 35,
      right = w - 3;
    ctx.font = '10px monospace';
    ctx.fillStyle = '#b9cbbb';
    ctx.strokeStyle = '#3c5145';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = bottom - (bottom - top) * i / 4;
      ctx.fillText(String(max * i / 4), 0, y + 3);
      ctx.beginPath();
      ctx.moveTo(left, y);
      ctx.lineTo(right, y);
      ctx.stroke();
    }
    const x = i => left + (right - left) * i / (totals.length - 1),
      y = v => bottom - v / max * (bottom - top);
    function line(data, color, fill) {
      ctx.beginPath();
      data.forEach((v, i) => i ? ctx.lineTo(x(i), y(v)) : ctx.moveTo(x(i), y(v)));
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.stroke();
      if (fill) {
        ctx.lineTo(right, bottom);
        ctx.lineTo(left, bottom);
        ctx.closePath();
        const a = ctx.createLinearGradient(0, top, 0, bottom);
        a.addColorStop(0, 'rgba(180,226,132,.25)');
        a.addColorStop(1, 'rgba(180,226,132,.01)');
        ctx.fillStyle = a;
        ctx.fill();
      }
    }
    line(totals, '#c5f483', true);
    line(s.series.map(v => v.blocked), '#efa989', false);
  }
  resizeObserver?.disconnect();
  resizeObserver = new ResizeObserver(draw);
  resizeObserver.observe(plot);
  return box;
}
function rangeBar() {
  const group = el('div', 'seg');
  group.setAttribute('aria-label', 'Time window');
  for (const r of ['1h', '24h', '7d']) {
    const b = button(r, () => {
      range = r;
      load();
    }, '');
    b.setAttribute('aria-pressed', String(r === range));
    group.append(b);
  }
  return group;
}
async function overview(id) {
  const [s, e] = await Promise.all([api('/api/summary?range=' + range), api('/api/events?limit=6')]);
  if (id !== generation) return;
  const strip = el('div', 'metrics');
  const stats = [['Requests', number.format(s.requests), 'All gateway decisions', ''], ['Blocked', number.format(s.totals.blocked), 'Stopped at the gateway', 'blocked'], ['Flagged', number.format(s.totals.flagged), 'Forwarded with rule hits', 'flagged'], ['Mean latency', s.meanMs.toFixed(1) + ' ms', 'End-to-end elapsed time', 'latency']];
  for (const [name, value, sub, key] of stats) {
    const m = el('div', 'metric'),
      l = el('span', 'metric-label');
    l.append(el('i', 'dot ' + key), name.toUpperCase());
    m.append(l, el('strong', 'big', value), el('small', '', sub));
    strip.append(m);
  }
  const recent = card('Recent decisions', button('View event log →', () => navigate('events'), 'plain'));
  recent.append(eventTable(e.events));
  $('toolbar').replaceChildren(rangeBar());
  $('view').replaceChildren(strip, chart(s), recent);
}
async function exportLog() {
  try {
    const b = await api('/api/export?outcome=' + filter);
    const url = URL.createObjectURL(b),
      a = el('a');
    a.href = url;
    a.download = 'bastion-events.ndjson';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setNotice('Exported up to 1,000 matching events.');
  } catch (err) {
    setNotice(err.message);
  }
}
async function events(id) {
  const e = await api('/api/events?limit=26&outcome=' + filter + (cursor ? '&before=' + cursor : ''));
  if (id !== generation) return;
  const controls = choice([['', 'All decisions'], ...Object.entries(labels)], filter, v => {
    filter = v;
    cursor = null;
    back = [];
    load();
  }, 'Filter decisions');
  $('toolbar').replaceChildren(button('Export NDJSON ↓', exportLog));
  const box = card('Request decisions', controls),
    rows = e.events.slice(0, 25);
  box.append(eventTable(rows));
  const bottom = el('div', 'controls bottom'),
    prev = button('← Newer', () => {
      cursor = back.pop();
      load();
    }),
    next = button('Older →', () => {
      back.push(cursor);
      cursor = rows.at(-1).seq;
      load();
    });
  prev.disabled = !back.length;
  next.disabled = e.events.length <= 25;
  bottom.append(prev, next);
  box.append(bottom);
  $('view').replaceChildren(box);
}
async function policy(id) {
  const {
    rev,
    policy: p,
    catalog
  } = await api('/api/policy');
  if (id !== generation) return;
  const box = card('Gateway policy', el('span', 'mono', 'REV ' + rev)),
    form = el('form', 'form-body'),
    grid = el('div', 'form-grid'),
    inputs = {};
  const l = el('label', '', 'Signature mode'),
    mode = choice([['block', 'Block'], ['monitor', 'Monitor']], p.mode, () => {}, 'Signature mode');
  l.append(mode);
  grid.append(l);
  for (const [key, name, min, max] of [['threshold', 'Anomaly threshold', 1, 100], ['bodyLimit', 'Body limit (bytes)', 1, 1048576], ['ratePerMinute', 'Requests / minute', 1, 60000], ['burst', 'Burst capacity', 1, 1000]]) {
    const l = el('label', '', name),
      n = el('input');
    n.type = 'number';
    n.required = true;
    n.min = min;
    n.max = max;
    n.value = p[key];
    inputs[key] = n;
    l.append(n);
    grid.append(l);
  }
  const rules = el('div');
  rules.append(el('h3', '', 'Signature rules'));
  const toggles = [];
  for (const r of [...catalog, ...p.customRules]) {
    const row = el('div', 'rule-row'),
      l = el('label'),
      n = el('input');
    n.type = 'checkbox';
    n.checked = !p.disabledRules.includes(r.id);
    toggles.push([r.id, n]);
    l.append(n, r.name);
    row.append(l, el('code', '', r.id + ' · ' + r.score + ' pts'));
    rules.append(row);
  }
  const advanced = el('details'),
    json = el('textarea'),
    extraKeys = ['methods', 'allowNetworks', 'denyNetworks', 'customRules', 'exclusions'];
  json.setAttribute('aria-label', 'Advanced policy fields as JSON');
  json.spellcheck = false;
  json.value = JSON.stringify(Object.fromEntries(extraKeys.map(k => [k, p[k]])), null, 2);
  advanced.append(el('summary', '', 'Networks, custom rules and exclusions'), el('p', '', 'Edit these policy fields as JSON. Each change creates a restorable revision.'), json);
  const submit = el('button', 'primary', 'Save policy');
  submit.type = 'submit';
  const actions = el('div', 'controls');
  actions.append(submit, button('Reload saved policy', () => load()));
  form.append(grid, el('p', 'hint', 'Monitor mode forwards signature matches. Network, protocol, size and rate limits still apply. The CRS container has its own mode.'), rules, advanced, actions);
  form.onsubmit = async event => {
    event.preventDefault();
    submit.disabled = true;
    try {
      const extras = JSON.parse(json.value);
      if (!extras || Object.keys(extras).sort().join() !== [...extraKeys].sort().join()) throw new Error('Preserve the five advanced fields shown in the editor.');
      const next = {
        ...p,
        ...extras,
        mode: mode.value,
        ...Object.fromEntries(Object.entries(inputs).map(([k, n]) => [k, Number(n.value)]))
      };
      next.disabledRules = toggles.filter(([rid, n]) => !n.checked && (catalog.some(r => r.id === rid) || next.customRules.some(r => r.id === rid))).map(([rid]) => rid);
      const updated = await api('/api/policy', 'PUT', {
        expectedRevision: rev,
        policy: next
      });
      if (page === 'policy') {
        await load();
        setNotice('Saved revision ' + updated.rev + '. New requests use this policy.');
      }
    } catch (err) {
      setNotice(err.message);
    } finally {
      submit.disabled = false;
    }
  };
  box.append(form);
  $('view').replaceChildren(box);
}
async function history(id) {
  const [{
    revisions
  }, p] = await Promise.all([api('/api/revisions'), api('/api/policy')]);
  if (id !== generation) return;
  const box = card('Saved revisions');
  async function showSnapshot(revision) {
    try {
      const snapshot = await api('/api/revisions/' + revision);
      if (id !== generation) return;
      const contents = el('pre', 'snapshot', JSON.stringify(snapshot.policy, null, 2));
      dialog('Policy revision ' + revision, contents);
    } catch (err) {
      setNotice(err.message);
    }
  }
  const rows = revisions.map(r => [button('REV ' + r.rev, () => showSnapshot(r.rev), 'link-button'), new Date(r.at).toLocaleString(), r.rev === p.rev ? el('span', 'pill', 'Active') : button('Restore…', () => {
    const body = el('div', 'form-body');
    body.append(el('p', '', 'Apply revision ' + r.rev + ' to new requests? This creates a new revision.'));
    body.append(button('Restore revision', async () => {
      try {
        const result = await api('/api/restore', 'POST', {
          expectedRevision: p.rev,
          revision: r.rev
        });
        $('detail').close();
        await load();
        setNotice('Restored as revision ' + result.rev + '.');
      } catch (err) {
        $('detail').close();
        setNotice(err.message);
      }
    }, 'primary'));
    dialog('Restore policy', body);
  })]);
  box.append(table(['Revision', 'Saved', 'Action'], rows));
  $('view').replaceChildren(box);
}
async function load() {
  const id = ++generation;
  setNotice('');
  try {
    await {
      overview,
      events,
      policy,
      history
    }[page](id);
  } catch (err) {
    if (id === generation) setNotice(err.message);
  }
}
function navigate(to) {
  page = to;
  cursor = null;
  back = [];
  resizeObserver?.disconnect();
  for (const b of document.querySelectorAll('[data-page]')) {
    if (b.dataset.page === to) b.setAttribute('aria-current', 'page');else b.removeAttribute('aria-current');
  }
  $('crumb').textContent = names[to];
  $('heading').textContent = heads[to][0];
  $('subtitle').textContent = heads[to][1];
  $('toolbar').replaceChildren();
  $('view').replaceChildren();
  load();
}
for (const b of document.querySelectorAll('[data-page]')) b.onclick = () => navigate(b.dataset.page);
setInterval(() => {
  if (token && !$('shell').hidden && !document.hidden && !$('detail').open && page === 'overview') load();
}, 10000);
