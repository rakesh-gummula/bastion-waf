import http from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { catalog } from './policy.js';
import { readBody } from './inspect.js';
import { outcomes } from './store.js';
import { Buckets } from './limits.js';
const files = new Map(Object.entries({
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.css': ['app.css', 'text/css; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8']
}).map(([path, [name, type]]) => [path, {
  type,
  body: readFileSync(new URL('../public/' + name, import.meta.url))
}]));
const digest = value => createHash('sha256').update(value).digest();
function number(param, fallback, max) {
  if (param === null) return fallback;
  const n = Number(param);
  if (!/^\d+$/.test(param) || !Number.isSafeInteger(n) || n < 1 || n > max) throw Object.assign(new Error('Invalid pagination parameter'), {
    status: 400
  });
  return n;
}
export function buildAdmin({
  store,
  token,
  origin,
  demo = false
}) {
  const secret = digest(token),
    attempts = new Buckets(2048);
  const gc = setInterval(() => attempts.prune(), 30000).unref();
  const server = http.createServer({
    maxHeaderSize: 8192,
    headersTimeout: 10000,
    requestTimeout: 12000,
    connectionsCheckingInterval: 1000
  }, async (req, res) => {
    res.setHeader('cache-control', 'no-store');
    res.setHeader('content-security-policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    res.setHeader('referrer-policy', 'no-referrer');
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('x-frame-options', 'DENY');
    const json = (s, obj) => {
      res.writeHead(s, {
        'content-type': 'application/json'
      });
      res.end(JSON.stringify(obj));
    };
    try {
      const {
        pathname: path,
        searchParams: q
      } = new URL(req.url, 'http://admin.invalid');
      if (req.method === 'GET' && files.has(path)) {
        const f = files.get(path);
        res.writeHead(200, {
          'content-type': f.type
        });
        res.end(f.body);
        return;
      }
      if (req.method === 'GET' && path === '/healthz') return json(200, {
        status: 'ok'
      });
      if (!path.startsWith('/api/') && path !== '/metrics') return json(404, {
        error: 'Unknown endpoint'
      });
      const supplied = req.headers.authorization || '';
      if (!supplied.startsWith('Bearer ') || !timingSafeEqual(secret, digest(supplied.slice(7)))) {
        const allowed = attempts.take(req.socket.remoteAddress, 6, 10);
        res.shouldKeepAlive = false;
        if (!allowed) res.setHeader('retry-after', '10');
        return json(allowed ? 401 : 429, {
          error: allowed ? 'Operator token required' : 'Too many unsuccessful sign-ins'
        });
      }
      if (req.method === 'GET') {
        if (path === '/api/summary') {
          const range = q.get('range') || '24h';
          if (!['1h', '24h', '7d'].includes(range)) return json(400, {
            error: 'Unknown time range'
          });
          return json(200, {
            ...store.summary(range),
            rev: store.rev,
            mode: store.engine.policy.mode,
            demo
          });
        }
        if (path === '/api/events' || path === '/api/export') {
          const filter = q.get('outcome') || '';
          if (filter && !outcomes.includes(filter)) return json(400, {
            error: 'Unknown outcome'
          });
          const rows = store.events({
            outcome: filter,
            before: number(q.get('before'), Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER),
            limit: number(q.get('limit'), path === '/api/export' ? 1000 : 50, path === '/api/export' ? 1000 : 100)
          });
          if (path === '/api/events') return json(200, {
            events: rows,
            nextBefore: rows.at(-1)?.seq ?? null
          });
          res.writeHead(200, {
            'content-type': 'application/x-ndjson',
            'content-disposition': 'attachment; filename="bastion-events.ndjson"'
          });
          res.end(rows.map(r => JSON.stringify(r) + '\n').join(''));
          return;
        }
        if (path === '/api/policy') return json(200, {
          rev: store.rev,
          policy: store.engine.policy,
          catalog
        });
        if (path === '/api/revisions') return json(200, {
          revisions: store.history()
        });
        if (path.startsWith('/api/revisions/')) {
          const revision = number(path.slice('/api/revisions/'.length), 0, Number.MAX_SAFE_INTEGER);
          const snapshot = store.policy(revision);
          return snapshot
            ? json(200, {rev: revision, policy: snapshot})
            : json(404, {error: 'Revision unavailable'});
        }
        if (path === '/api/status') return json(200, {
          version: '1.0.0',
          origin: origin.origin,
          demo,
          uptimeSeconds: Math.floor(process.uptime())
        });
        if (path === '/metrics') {
          res.writeHead(200, {
            'content-type': 'text/plain; version=0.0.4'
          });
          res.end(store.metrics());
          return;
        }
      }
      if (req.method === 'PUT' && path === '/api/policy' || req.method === 'POST' && path === '/api/restore') {
        if ((req.headers['content-type'] || '').split(';')[0] !== 'application/json') return json(415, {
          error: 'Use application/json'
        });
        let obj;
        try {
          obj = JSON.parse((await readBody(req, 65536)).toString());
        } catch (err) {
          res.shouldKeepAlive = false;
          return json(err.status || 400, {
            error: 'Invalid or oversized JSON document'
          });
        }
        if (!obj || !Number.isSafeInteger(obj.expectedRevision)) return json(400, {
          error: 'An expectedRevision integer is required'
        });
        let policy = obj.policy;
        if (path === '/api/restore') {
          if (!Number.isSafeInteger(obj.revision)) return json(400, {
            error: 'A revision integer is required'
          });
          policy = store.policy(obj.revision);
          if (!policy) return json(404, {
            error: 'Revision unavailable'
          });
        }
        try {
          return json(200, {
            rev: store.save(policy, obj.expectedRevision)
          });
        } catch (err) {
          if (err.code) throw err;
          return json(err.status || 400, {
            error: err.message
          });
        }
      }
      json(404, {
        error: 'Unknown endpoint or method'
      });
    } catch (err) {
      if (!res.headersSent && !res.destroyed) json(err.status || 500, {
        error: err.status ? err.message : 'Administrative request failed'
      });
    }
  });
  server.maxConnections = 64;
  server.on('close', () => clearInterval(gc));
  return server;
}
