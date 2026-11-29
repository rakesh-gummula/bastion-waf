import { DatabaseSync } from 'node:sqlite';
import { randomBytes, createHmac } from 'node:crypto';
import { compile, defaults } from './policy.js';
const FIVE = 300000,
  WEEK = 7 * 86400000;
export const outcomes = ['passed', 'blocked', 'flagged', 'error'];
export class Store {
  constructor(file = ':memory:', seed = defaults) {
    this.db = new DatabaseSync(file);
    this.db.exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000; PRAGMA secure_delete=ON;');
    this.db.exec(
      'CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS policies(rev INTEGER PRIMARY KEY, at INTEGER NOT NULL, doc TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, at INTEGER, id TEXT, method TEXT, client TEXT, outcome TEXT, status INTEGER, score INTEGER, rules TEXT, ms REAL, rev INTEGER);' +
      'CREATE INDEX IF NOT EXISTS events_time ON events(at);' +
      'CREATE TABLE IF NOT EXISTS buckets(at INTEGER, outcome TEXT, n INTEGER, ms REAL, PRIMARY KEY(at,outcome));' +
      'CREATE TABLE IF NOT EXISTS totals(outcome TEXT PRIMARY KEY,n INTEGER);');
    this.db.prepare("INSERT OR IGNORE INTO settings VALUES ('salt',?)").run(randomBytes(32).toString('hex'));
    this.salt = Buffer.from(this.db.prepare("SELECT v FROM settings WHERE k='salt'").get().v, 'hex');
    const latest = this.db.prepare('SELECT * FROM policies ORDER BY rev DESC LIMIT 1').get();
    if (latest) {
      this.engine = compile(JSON.parse(latest.doc));
      this.rev = latest.rev;
    } else {
      this.engine = compile(seed);
      this.rev = 1;
      this.db.prepare('INSERT INTO policies VALUES (1,?,?)').run(Date.now(), JSON.stringify(seed));
    }
    this.eventStmt = this.db.prepare('INSERT INTO events(at,id,method,client,outcome,status,score,rules,ms,rev) VALUES(?,?,?,?,?,?,?,?,?,?)');
    this.bucketStmt = this.db.prepare('INSERT INTO buckets VALUES (?,?,1,?) ON CONFLICT(at,outcome) DO UPDATE SET n=n+1, ms=ms+excluded.ms');
    this.totalStmt = this.db.prepare('INSERT INTO totals VALUES (?,1) ON CONFLICT(outcome) DO UPDATE SET n=n+1');
    this.trimCount = 0;
    this.prune();
    this.retentionTimer = setInterval(() => {
      try {
        this.prune();
      } catch {
        console.error('Audit retention cleanup failed');
      }
    }, 300000).unref();
  }
  transaction(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const value = fn();
      this.db.exec('COMMIT');
      return value;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }
  save(policy, expected) {
    const engine = compile(policy);
    if (expected !== this.rev) throw Object.assign(new Error('Policy changed. Reload before saving.'), {
      status: 409
    });
    this.transaction(() => {
      this.db.prepare('INSERT INTO policies VALUES (?,?,?)').run(this.rev + 1, Date.now(), JSON.stringify(policy));
      this.db.prepare('DELETE FROM policies WHERE rev <= ?').run(this.rev + 1 - 100);
    });
    this.engine = engine;
    this.rev++;
    return this.rev;
  }
  history() {
    return this.db.prepare('SELECT rev,at FROM policies ORDER BY rev DESC LIMIT 100').all();
  }
  policy(rev) {
    const r = this.db.prepare('SELECT doc FROM policies WHERE rev=?').get(rev);
    return r ? JSON.parse(r.doc) : null;
  }
  client(ip) {
    return createHmac('sha256', this.salt).update(ip).digest('hex').slice(0, 12);
  }
  record(e) {
    this.transaction(() => {
      this.eventStmt.run(e.at, e.id, e.method, e.client, e.outcome, e.status, e.score, JSON.stringify(e.rules), e.ms, e.rev);
      this.bucketStmt.run(Math.floor(e.at / FIVE) * FIVE, e.outcome, e.ms);
      this.totalStmt.run(e.outcome);
      if (++this.trimCount % 128 === 0) this.prune();
    });
  }
  prune(now = Date.now()) {
    this.db.prepare('DELETE FROM events WHERE at < ? OR seq <= (SELECT max(seq)-10000 FROM events)').run(now - WEEK);
    this.db.prepare('DELETE FROM buckets WHERE at < ?').run(Math.floor((now - WEEK) / FIVE) * FIVE);
  }
  events({
    outcome = '',
    before = Number.MAX_SAFE_INTEGER,
    limit = 50,
    since = Date.now() - WEEK
  } = {}) {
    return this.db.prepare("SELECT * FROM events WHERE seq < ? AND at >= ? AND (?='' OR outcome=?) ORDER BY seq DESC LIMIT ?").all(before, since, outcome, outcome, limit).map(e => ({
      ...e,
      rules: JSON.parse(e.rules)
    }));
  }
  summary(range = '24h', now = Date.now()) {
    const [count, step] = {
      '1h': [12, FIVE],
      '24h': [48, 30 * 60000],
      '7d': [56, 3 * 3600000]
    }[range];
    const end = Math.floor(now / step) * step,
      start = end - (count - 1) * step;
    const empty = () => ({
      passed: 0,
      blocked: 0,
      flagged: 0,
      error: 0
    });
    const series = Array.from({
      length: count
    }, (_, i) => ({
      at: start + i * step,
      ...empty()
    }));
    const totals = empty();
    let sumMs = 0,
      requests = 0;
    for (const row of this.db.prepare('SELECT * FROM buckets WHERE at>=? AND at<?').all(start, end + step)) {
      series[Math.floor((row.at - start) / step)][row.outcome] += row.n;
      totals[row.outcome] += row.n;
      sumMs += row.ms;
      requests += row.n;
    }
    return {
      range,
      step,
      start,
      now,
      series,
      totals,
      requests,
      meanMs: requests ? sumMs / requests : 0
    };
  }
  metrics() {
    const rows = this.db.prepare('SELECT * FROM totals').all();
    return '# HELP bastion_requests_total Completed gateway decisions by outcome.\n# TYPE bastion_requests_total counter\n' + outcomes.map(o => 'bastion_requests_total{outcome="' + o + '"} ' + (rows.find(r => r.outcome === o)?.n ?? 0)).join('\n') + '\n# TYPE bastion_policy_revision gauge\nbastion_policy_revision ' + this.rev + '\n';
  }
  close() {
    clearInterval(this.retentionTimer);
    this.db.close();
  }
}
