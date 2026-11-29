import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { defaults } from '../src/policy.js';
import { Store } from '../src/store.js';
import { buildGateway } from '../src/gateway.js';
import { buildAdmin } from '../src/admin.js';
import { listen, readToken } from '../src/runtime.js';
const marker = {
  id: 'USR-CANARY',
  name: 'Policy canary',
  field: 'header',
  literal: 'bastion-test-marker',
  score: 5
};
async function service(t, policy = {}, options = {}) {
  const db = new Store(':memory:', {
      ...defaults,
      customRules: [marker],
      ...policy
    }),
    received = [];
  const origin = http.createServer(async (req, res) => {
    const parts = [];
    for await (const chunk of req) parts.push(chunk);
    received.push({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body: Buffer.concat(parts).toString()
    });
    if (req.url === '/wait') return;
    res.writeHead(req.url === '/private' ? 403 : 200, {
      'content-type': 'text/plain',
      'x-origin': 'fixture'
    });
    res.end('origin replied');
  });
  const a = await listen(origin, 0),
    url = new URL('http://127.0.0.1:' + a.port),
    key = randomBytes(32).toString('hex');
  const gateway = buildGateway({
      store: db,
      origin: url,
      ...options
    }),
    admin = buildAdmin({
      store: db,
      token: key,
      origin: url
    });
  const g = await listen(gateway, 0),
    m = await listen(admin, 0);
  t.after(async () => {
    await Promise.all([gateway, admin, origin].map(s => new Promise(r => {
      s.close(r);
      s.closeAllConnections();
    })));
    await new Promise(r => setImmediate(r));
    db.close();
  });
  return {
    db,
    received,
    gateway: 'http://127.0.0.1:' + g.port,
    admin: 'http://127.0.0.1:' + m.port,
    auth: {
      authorization: 'Bearer ' + key
    }
  };
}
test('forwards original path, query, body and verified peer identity', async t => {
  const s = await service(t),
    body = '{"text":"hello world"}';
  const r = await fetch(s.gateway + '/submit?x=1&x=2', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-forwarded-for': '192.0.2.4',
      'x-real-ip': '192.0.2.4',
      'x-original-url': '/other',
      'cookie': 'app=session'
    },
    body
  });
  assert.equal(r.status, 200);
  assert.equal(await r.text(), 'origin replied');
  const [o] = s.received;
  assert.equal(o.headers['x-forwarded-for'], '127.0.0.1');
  assert.equal(o.headers['x-real-ip'], undefined);
  assert.equal(o.headers['x-original-url'], undefined);
  assert.equal(o.headers.cookie, 'app=session');
  assert.equal(o.body, body);
  assert.equal(o.url, '/submit?x=1&x=2');
  assert.equal(r.headers.get('x-request-id'), o.headers['x-request-id']);
  assert.ok(!JSON.stringify(s.db.events()).includes('session'));
});
test('blocking, monitoring, subthreshold detection and administrative isolation', async t => {
  const s = await service(t),
    h = {
      'x-demo': 'bastion-test-marker'
    };
  assert.equal((await fetch(s.gateway + '/ok', {
    headers: h
  })).status, 403);
  assert.equal(s.received.length, 0);
  s.db.save({
    ...s.db.engine.policy,
    mode: 'monitor'
  }, 1);
  assert.equal((await fetch(s.gateway + '/ok', {
    headers: h
  })).status, 200);
  s.db.save({
    ...s.db.engine.policy,
    mode: 'block',
    threshold: 8
  }, 2);
  assert.equal((await fetch(s.gateway + '/ok', {
    headers: h
  })).status, 200);
  assert.equal(await (await fetch(s.gateway + '/api/policy')).text(), 'origin replied');
  assert.equal(s.db.events().filter(e => e.outcome === 'flagged').length, 2);
});
test('monitor mode still enforces body, encoding, network and method constraints', async t => {
  const s = await service(t, {
    mode: 'monitor',
    bodyLimit: 8,
    methods: ['POST', 'GET']
  });
  for (const [opts, code] of [[{
    method: 'POST',
    body: '123456789'
  }, 413], [{
    method: 'POST',
    headers: {
      'content-encoding': 'gzip'
    },
    body: 'xyz'
  }, 415], [{
    method: 'PUT'
  }, 405], [{
    method: 'POST',
    headers: {
      'content-type': 'application/json'
    },
    body: '{'
  }, 400]]) {
    assert.equal((await fetch(s.gateway, opts)).status, code);
  }
  s.db.save({
    ...s.db.engine.policy,
    denyNetworks: ['127.0.0.1']
  }, 1);
  assert.equal((await fetch(s.gateway)).status, 403);
  assert.equal(s.received.length, 0);
});
test('streamed bodies are bounded without a Content-Length header', async t => {
  const s = await service(t, {
    bodyLimit: 8
  });
  const req = http.request(s.gateway, {
    method: 'POST',
    headers: {
      'content-type': 'text/plain'
    }
  });
  const result = once(req, 'response');
  req.write('12345');
  req.end('6789');
  const [r] = await result;
  r.resume();
  assert.equal(r.statusCode, 413);
  assert.equal(s.received.length, 0);
});
test('rate limit uses peer address and emits retry information', async t => {
  const s = await service(t, {
    ratePerMinute: 1,
    burst: 1
  });
  assert.equal((await fetch(s.gateway)).status, 200);
  const denied = await fetch(s.gateway, {
    headers: {
      'x-forwarded-for': '192.0.2.50'
    }
  });
  assert.equal(denied.status, 429);
  assert.equal(denied.headers.get('retry-after'), '60');
});
test('upstream deadline returns a recorded 504, downstream 403 remains attributable', async t => {
  const s = await service(t, {}, {
    upstreamTimeout: 120
  });
  assert.equal((await fetch(s.gateway + '/wait')).status, 504);
  assert.equal((await fetch(s.gateway + '/private')).status, 403);
  assert.equal(s.db.events().find(e => e.status === 504).outcome, 'error');
  assert.equal(s.db.events().find(e => e.status === 403).outcome, 'passed');
});
test('admin authentication, validated writes, stale revisions, rollback and exports', async t => {
  const s = await service(t),
    a = s.admin;
  for (const path of ['/api/summary', '/api/events', '/api/export', '/api/policy', '/api/revisions', '/metrics']) assert.equal((await fetch(a + path)).status, 401);
  const auth = s.auth,
    headers = {
      ...auth,
      'content-type': 'application/json'
    };
  const p = await (await fetch(a + '/api/policy', {
    headers: auth
  })).json();
  const update = {
    expectedRevision: p.rev,
    policy: {
      ...p.policy,
      threshold: 7
    }
  };
  const change = obj => fetch(a + '/api/policy', {
    method: 'PUT',
    headers,
    body: JSON.stringify(obj)
  });
  assert.equal((await change(update)).status, 200);
  assert.equal((await change(update)).status, 409);
  assert.equal((await change({
    expectedRevision: 2,
    policy: {
      ...p.policy,
      threshold: -1
    }
  })).status, 400);
  assert.equal((await fetch(a + '/api/restore', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      expectedRevision: 2,
      revision: 1
    })
  })).status, 200);
  assert.equal(s.db.rev, 3);
  const retained = await (await fetch(a + '/api/revisions/2', {headers: auth})).json();
  assert.equal(retained.policy.threshold, 7);
  assert.equal((await fetch(a + '/api/revisions/999', {headers: auth})).status, 404);
  await fetch(s.gateway + '/?private=secret');
  const log = await (await fetch(a + '/api/export', {
    headers: auth
  })).text();
  assert.equal(JSON.parse(log).status, 200);
  assert.ok(!log.includes('private'));
  assert.ok(!log.includes('127.0.0.1'));
  assert.equal((await fetch(a + '/api/events?before=invalid', {
    headers: auth
  })).status, 400);
  assert.match(await (await fetch(a + '/metrics', {
    headers: auth
  })).text(), /bastion_requests_total/);
});
test('operator token, policy and client aliases survive a restart', () => {
  const dir = mkdtempSync(join(tmpdir(), 'bastion-test-'));
  try {
    assert.equal(readToken(dir, {}), readToken(dir, {}));
    assert.equal(statSync(join(dir, 'operator.token')).mode & 0o777, 0o600);
    const file = join(dir, 'db.sqlite'),
      a = new Store(file);
    a.save({
      ...defaults,
      threshold: 9
    }, 1);
    const alias = a.client('192.0.2.15');
    a.close();
    const b = new Store(file);
    assert.equal(b.rev, 2);
    assert.equal(b.engine.policy.threshold, 9);
    assert.equal(b.client('192.0.2.15'), alias);
    b.close();
  } finally {
    rmSync(dir, {
      recursive: true,
      force: true
    });
  }
});
test('an in-flight cap rejects a second request and releases the slot', async t => {
  const s = await service(t, {}, {
    maxActive: 1,
    upstreamTimeout: 600
  });
  const hanging = fetch(s.gateway + '/wait');
  for (let i = 0; i < 100 && !s.received.length; i++) await new Promise(r => setTimeout(r, 3));
  assert.equal(s.received.length, 1);
  assert.equal((await fetch(s.gateway + '/shop')).status, 503);
  assert.equal((await hanging).status, 504);
  assert.equal((await fetch(s.gateway + '/shop')).status, 200);
});
test('TLS listener serves a verified client and refuses an untrusted HTTPS origin', async t => {
  const {
    execFileSync
  } = await import('node:child_process');
  const {
    readFileSync
  } = await import('node:fs');
  const https = await import('node:https');
  const dir = mkdtempSync(join(tmpdir(), 'bastion-tls-'));
  t.after(() => rmSync(dir, {
    recursive: true,
    force: true
  }));
  const certPath = join(dir, 'cert.pem'),
    keyPath = join(dir, 'key.pem');
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', keyPath, '-out', certPath], {
      stdio: 'ignore'
    });
  } catch (err) {
    if (err.code === 'ENOENT') {
      t.skip('OpenSSL unavailable');
      return;
    }
    throw err;
  }
  const tls = {
    cert: readFileSync(certPath),
    key: readFileSync(keyPath)
  };
  const upstream = https.createServer(tls, (_req, res) => res.end('private origin'));
  const a = await listen(upstream, 0);
  const store = new Store();
  const gateway = buildGateway({
    store,
    origin: new URL('https://127.0.0.1:' + a.port),
    tls
  });
  const g = await listen(gateway, 0);
  t.after(async () => {
    await Promise.all([upstream, gateway].map(s => new Promise(r => {
      s.close(r);
      s.closeAllConnections();
    })));
    store.close();
  });
  const response = await new Promise((resolve, reject) => https.get({
    hostname: '127.0.0.1',
    port: g.port,
    path: '/shop',
    ca: tls.cert
  }, resolve).on('error', reject));
  assert.equal(response.statusCode, 502);
  response.resume();
  assert.equal(store.events()[0].outcome, 'error');
});
