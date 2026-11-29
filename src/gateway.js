import http from 'node:http';
import https from 'node:https';
import { randomUUID } from 'node:crypto';
import { pipeline } from 'node:stream';
import { Rejection, target, bodyInput, headerInput, readBody } from './inspect.js';
import { Buckets } from './limits.js';
const hop = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']);
const identity = new Set(['forwarded', 'via', 'x-real-ip', 'true-client-ip', 'cf-connecting-ip', 'x-client-ip', 'client-ip', 'fastly-client-ip', 'x-original-url', 'x-rewrite-url', 'x-original-uri', 'x-http-method-override', 'x-method-override', 'x-request-id']);
export function clean(headers, outbound = false) {
  const omit = new Set([...hop, ...String(headers.connection || '').toLowerCase().split(',').map(s => s.trim())]);
  const result = Object.create(null);
  for (const [key, value] of Object.entries(headers)) {
    if (omit.has(key) || outbound && (identity.has(key) || key.startsWith('x-forwarded-') || ['host', 'content-length', 'expect'].includes(key))) continue;
    result[key] = value;
  }
  return result;
}
function forward(req, res, origin, body, ip, id, deadline, done) {
  const agent = origin.protocol === 'https:' ? https : http;
  const headers = clean(req.headers, true);
  Object.assign(headers, {
    host: origin.host,
    'x-forwarded-for': ip,
    'x-forwarded-proto': req.socket.encrypted ? 'https' : 'http',
    'x-request-id': id
  });
  if (body.length || req.headers['content-length'] !== undefined || req.headers['transfer-encoding']) headers['content-length'] = String(body.length);
  const upstream = agent.request(origin, {
    method: req.method,
    path: req.url,
    headers,
    maxHeaderSize: 32768
  }, reply => {
    const h = clean(reply.headers);
    h['x-request-id'] = id;
    res.writeHead(reply.statusCode, h);
    pipeline(reply, res, err => {
      if (err) done('error', reply.statusCode, 'UPSTREAM-STREAM');else done(null, reply.statusCode);
    });
  });
  let expired = false;
  const timer = setTimeout(() => {
    expired = true;
    upstream.destroy(new Error('upstream timeout'));
  }, deadline);
  const cancel = () => {
    clearTimeout(timer);
    upstream.destroy();
  };
  res.once('close', cancel);
  upstream.once('close', () => {
    if (res.writableEnded || res.destroyed) clearTimeout(timer);
  });
  upstream.on('error', () => {
    const status = expired ? 504 : 502;
    // Preserve the delivered status once downstream headers have been committed.
    done('error', res.headersSent ? res.statusCode : status, expired ? 'UPSTREAM-TIME' : 'UPSTREAM-ERROR');
    if (!res.headersSent && !res.destroyed) send(res, status, id);else if (!res.writableEnded) res.destroy();
  });
  upstream.end(body);
}
function send(res, status, id) {
  res.shouldKeepAlive = false;
  res.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
    'x-request-id': id
  });
  res.end(JSON.stringify({
    status,
    requestId: id
  }) + '\n');
}
export function buildGateway({
  store,
  origin,
  tls,
  upstreamTimeout = 15000,
  maxActive = 64
}) {
  const limiter = new Buckets();
  let active = 0;
  const tick = setInterval(() => limiter.prune(), 15000).unref();
  const listener = async (req, res) => {
    const id = randomUUID(),
      ip = (req.socket.remoteAddress || '').replace(/^::ffff:(?=\d+\.)/, '');
    const started = performance.now(),
      at = Date.now(),
      engine = store.engine,
      rev = store.rev;
    let outcome = 'passed',
      hits = [],
      score = 0,
      recorded = false;
    function done(override, status, rule) {
      if (recorded) return;
      recorded = true;
      if (rule) hits = [...hits, rule];
      try {
        store.record({
          id,
          at,
          method: req.method,
          client: store.client(ip),
          outcome: override || outcome,
          status,
          score,
          rules: hits,
          ms: Math.round((performance.now() - started) * 100) / 100,
          rev
        });
      } catch {
        console.error('Could not persist a gateway event');
      }
    }
    function block(status, rule) {
      done('blocked', status, rule);
      if (!res.headersSent && !res.destroyed) send(res, status, id);
    }
    if (active >= maxActive) return block(503, 'LIMIT-INFLIGHT');
    active++;
    let released = false;
    const release = () => {
      if (!released) {
        active--;
        released = true;
      }
    };
    res.once('finish', release).once('close', () => {
      release();
      if (!res.writableFinished) done('error', 499, 'CLIENT-CLOSED');
    });
    try {
      const p = engine.policy;
      if (!engine.networkOK(ip)) return block(403, 'ACCESS-NETWORK');
      if (!limiter.take(ip, p.ratePerMinute, p.burst)) {
        res.setHeader('retry-after', String(Math.max(1, Math.ceil(60 / p.ratePerMinute))));
        return block(429, 'LIMIT-RATE');
      }
      if (!p.methods.includes(req.method)) {
        res.setHeader('allow', p.methods.join(', '));
        return block(405, 'ACCESS-METHOD');
      }
      if (['host', 'content-type', 'content-encoding', 'authorization', 'transfer-encoding'].some(k => (req.headersDistinct[k]?.length || 0) > 1) ||
          !req.headers.host || req.headers.trailer ||
          req.headers.connection && req.headers.connection.toLowerCase().split(',').some(k => !['keep-alive', 'close'].includes(k.trim())) ||
          req.headers['transfer-encoding'] && req.headers['transfer-encoding'].toLowerCase() !== 'chunked') return block(400, 'PROTO-HEADERS');
      if (req.headers['content-encoding'] && req.headers['content-encoding'].toLowerCase() !== 'identity') return block(415, 'PROTO-CODING');
      if (Number(req.headers['content-length']) > p.bodyLimit) return block(413, 'LIMIT-BODY');
      const input = target(req.url);
      input.header = headerInput({
        headers: clean(req.headers, true)
      });
      const body = await readBody(req, p.bodyLimit);
      if (res.destroyed) return;
      if (Object.keys(req.trailers).length) return block(400, 'PROTO-TRAILER');
      if (body.length && ['GET', 'HEAD'].includes(req.method)) return block(400, 'PROTO-METHOD-BODY');
      if (body.length) input.body = bodyInput(body, req.headers['content-type']);
      const result = engine.inspect(input);
      hits = result.hits;
      score = result.score;
      if (score >= p.threshold && p.mode === 'block') return block(403);
      if (score) outcome = 'flagged';
      forward(req, res, origin, body, ip, id, upstreamTimeout, done);
    } catch (err) {
      if (err instanceof Rejection) block(err.status, err.rule);else {
        done('error', 500, 'GATEWAY-ERROR');
        if (!res.headersSent && !res.destroyed) send(res, 500, id);
      }
    }
  };
  const options = {
    maxHeaderSize: 16384,
    headersTimeout: 10000,
    requestTimeout: 15000,
    keepAliveTimeout: 5000,
    connectionsCheckingInterval: 1000
  };
  const server = tls ? https.createServer({
    ...options,
    ...tls,
    minVersion: 'TLSv1.2'
  }, listener) : http.createServer(options, listener);
  server.maxHeadersCount = 0; // Byte limit rejects oversized header blocks without silently truncating fields.
  server.maxConnections = 512;
  server.maxRequestsPerSocket = 100;
  server.on('checkContinue', (req, res) => send(res, 417, randomUUID()));
  server.on('checkExpectation', (req, res) => send(res, 417, randomUUID()));
  for (const event of ['upgrade', 'connect']) server.on(event, (_req, socket) => socket.end('HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'));
  server.on('close', () => clearInterval(tick));
  return server;
}
