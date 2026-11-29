import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { Store } from './store.js';
import { defaults } from './policy.js';
import { buildAdmin } from './admin.js';
import { buildGateway } from './gateway.js';
export function originURL(value) {
  const u = new URL(value);
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.pathname !== '/' || u.search || u.hash) throw new Error('UPSTREAM must be an http(s) origin with no credentials, path, query, or fragment');
  return u;
}
export function readToken(dir, env = process.env) {
  if (env.ADMIN_TOKEN_FILE || env.ADMIN_TOKEN) {
    const token = env.ADMIN_TOKEN_FILE ? readFileSync(env.ADMIN_TOKEN_FILE, 'utf8').trim() : env.ADMIN_TOKEN;
    if (!/^[A-Za-z0-9_~+./=-]{32,256}$/.test(token)) throw new Error('Use an operator token of 32–256 URL-safe or base64 characters');
    return token;
  }
  mkdirSync(dir, {
    recursive: true,
    mode: 0o700
  });
  const file = join(dir, 'operator.token');
  try {
    writeFileSync(file, randomBytes(32).toString('base64url') + '\n', {
      flag: 'wx',
      mode: 0o600
    });
  } catch (err) {
    if (err.code !== 'EEXIST') throw err;
  }
  const token = readFileSync(file, 'utf8').trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw new Error('Invalid operator.token');
  return token;
}
export function listen(server, port, host = '127.0.0.1') {
  return new Promise((ok, fail) => {
    function failed(err) {
      server.off('listening', ready);
      fail(err);
    }
    function ready() {
      server.off('error', failed);
      ok(server.address());
    }
    server.once('error', failed).once('listening', ready).listen(port, host);
  });
}
export function port(env, key, fallback) {
  const value = env[key] ?? String(fallback);
  if (!/^\d+$/.test(value) || Number(value) > 65535 || Number(value) < 1) throw new Error('Invalid ' + key);
  return Number(value);
}
export async function start({
  env = process.env,
  demo = false,
  seed = defaults
} = {}) {
  const dir = resolve(env.STATE_DIR || 'state');
  mkdirSync(dir, {
    recursive: true,
    mode: 0o700
  });
  const token = readToken(dir, env),
    origin = originURL(env.UPSTREAM || 'http://127.0.0.1:9000');
  if (!!env.TLS_CERT !== !!env.TLS_KEY) throw new Error('TLS_CERT and TLS_KEY must be provided together');
  const tls = env.TLS_CERT ? {
    cert: readFileSync(env.TLS_CERT),
    key: readFileSync(env.TLS_KEY)
  } : null;
  const store = new Store(join(dir, 'bastion.sqlite'), env.POLICY_FILE ? JSON.parse(readFileSync(env.POLICY_FILE, 'utf8')) : seed);
  const gateway = buildGateway({
    store,
    origin,
    tls
  });
  const admin = buildAdmin({
    store,
    token,
    origin,
    demo
  });
  let closed = false;
  async function close() {
    if (closed) return;
    closed = true;
    await Promise.all([gateway, admin].map(s => new Promise(r => {
      s.close(r);
      s.closeAllConnections();
    })));
    // Finish queued stream callbacks before releasing SQLite.
    await new Promise(r => setImmediate(r));
    store.close();
  }
  try {
    const front = await listen(gateway, port(env, 'PORT', 8080), env.BIND || '127.0.0.1');
    const control = await listen(admin, port(env, 'ADMIN_PORT', 9090), env.ADMIN_BIND || '127.0.0.1');
    return {
      store,
      token,
      gateway,
      admin,
      front,
      control,
      close
    };
  } catch (err) {
    await close();
    throw err;
  }
}
export function onStop(close) {
  let stopping = false;
  for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, async () => {
    if (!stopping) {
      stopping = true;
      await close();
    }
  });
}
