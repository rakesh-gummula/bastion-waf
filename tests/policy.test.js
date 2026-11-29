import test from 'node:test';
import assert from 'node:assert/strict';
import { defaults, compile } from '../src/policy.js';
import { target, bodyInput } from '../src/inspect.js';
import { Buckets } from '../src/limits.js';
import { Store } from '../src/store.js';
import { originURL } from '../src/runtime.js';
const marker = {
  id: 'USR-TEST',
  name: 'Exercise policy',
  field: 'body',
  literal: 'paper-lantern',
  score: 4
};
test('custom scores count once per rule across nested values', () => {
  const p = compile({
    ...defaults,
    customRules: [marker]
  });
  const req = target('/submit');
  req.body = bodyInput(Buffer.from('{"tag":["paper-lantern","paper-lantern"]}'), 'application/json');
  assert.deepEqual(p.inspect(req), {
    hits: ['USR-TEST'],
    score: 4
  });
});
test('exclusions apply only to the exact rule, field and path', () => {
  const p = compile({
    ...defaults,
    customRules: [marker],
    exclusions: [{
      ruleId: marker.id,
      field: 'body',
      path: '/allowed'
    }]
  });
  for (const route of ['/allowed', '/allowed/nested']) {
    const x = target(route);
    x.body = ['paper-lantern'];
    assert.equal(p.inspect(x).score, route === '/allowed' ? 0 : 4);
  }
});
test('built-in path signature and benign near-match', () => {
  const p = compile(defaults);
  assert.deepEqual(p.inspect(target('/.git/config')).hits, ['FILE-302']);
  assert.deepEqual(p.inspect(target('/assets/git-guide')).hits, []);
});
test('network allowlist and deny precedence cover IPv4 and IPv6', () => {
  const p = compile({
    ...defaults,
    allowNetworks: ['192.0.2.0/24', '2001:db8::/32'],
    denyNetworks: ['192.0.2.5']
  });
  assert.ok(p.networkOK('192.0.2.1'));
  assert.ok(!p.networkOK('192.0.2.5'));
  assert.ok(!p.networkOK('198.51.100.4'));
  assert.ok(p.networkOK('2001:db8::1'));
});
test('invalid or unknown policy keys, values and rule IDs are rejected', () => {
  for (const change of [{
    mode: 'off'
  }, {
    threshold: 0
  }, {
    exclusions: [{}]
  }, {
    allowNetworks: ['192.0.2.0/99']
  }, {
    disabledRules: ['missing']
  }, {
    extra: true
  }, {
    customRules: [marker, marker]
  }, {
    methods: ['CONNECT']
  }]) {
    assert.throws(() => compile({
      ...defaults,
      ...change
    }));
  }
});
test('parser handles form encoding and JSON escapes while rejecting unsupported bodies', () => {
  assert.ok(bodyInput(Buffer.from('q=a+b'), 'application/x-www-form-urlencoded').includes('a b'));
  assert.ok(bodyInput(Buffer.from('{"k":"paper\\u002dlantern"}'), 'application/json; charset=utf-8').includes('paper-lantern'));
  for (const [bytes, type] of [[Buffer.from('{'), 'application/json'], [Buffer.from('x'), 'multipart/form-data'], [Buffer.from([255]), 'text/plain'], [Buffer.from('x'), 'text/plain; charset=utf-16']]) assert.throws(() => bodyInput(bytes, type));
  assert.throws(() => bodyInput(Buffer.from('['.repeat(40) + '0' + ']'.repeat(40)), 'application/json'));
});
test('target and fixed origin validators reject ambiguous addresses', () => {
  for (const uri of ['//host', '/bad%2fpath', '/x?y=%zz', '/a#b']) assert.throws(() => target(uri));
  for (const u of ['file:///tmp', 'https://user@origin', 'https://origin/app']) assert.throws(() => originURL(u));
});
test('rate buckets refill by elapsed time and bound new identities at capacity', () => {
  const b = new Buckets(1);
  assert.ok(b.take('a', 60, 2, 0));
  assert.ok(b.take('a', 60, 2, 0));
  assert.ok(!b.take('a', 60, 2, 0));
  assert.ok(!b.take('b', 60, 2, 0));
  assert.ok(b.take('a', 60, 2, 1000));
  b.prune(3000);
  assert.ok(b.take('b', 60, 2, 3000));
});
test('revision transactions and metric buckets persist independently of event retention', () => {
  const db = new Store();
  try {
    assert.equal(db.save({
      ...defaults,
      mode: 'monitor'
    }, 1), 2);
    assert.throws(() => db.save(defaults, 1), /changed/);
    assert.equal(db.engine.policy.mode, 'monitor');
    const now = Date.now(),
      e = {
        at: now,
        id: 'id',
        method: 'GET',
        client: 'alias',
        outcome: 'passed',
        status: 200,
        score: 0,
        rules: [],
        ms: 3,
        rev: 2
      };
    db.record(e);
    assert.equal(db.summary('1h', now).requests, 1);
    assert.equal(db.summary('1h', now).meanMs, 3);
    db.prune(now + 8 * 86400000);
    assert.equal(db.events().length, 0);
    assert.match(db.metrics(), /outcome="passed"} 1/);
  } finally {
    db.close();
  }
});
test('JSON object keys have a single meaning after escape decoding', () => {
  const json = String.raw`{"outer":{"label":1,"lab\u0065l":2}}`;
  assert.throws(() => bodyInput(Buffer.from(json), 'application/json'), /PROTO-JSON-KEY/);
  assert.doesNotThrow(() => bodyInput(Buffer.from('[{"label":1},{"label":2}]'), 'application/json'));
});
