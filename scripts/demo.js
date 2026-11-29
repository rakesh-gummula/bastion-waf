import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { sampleOrigin } from './sample-origin.js';
import { start, listen, onStop } from '../src/runtime.js';
import { defaults } from '../src/policy.js';
const dir = mkdtempSync(join(tmpdir(), 'bastion-demo-')),
  origin = sampleOrigin();
let app;
async function close() {
  if (app) await app.close();
  await new Promise(r => {
    origin.close(r);
    origin.closeAllConnections();
  });
  rmSync(dir, {
    recursive: true,
    force: true
  });
}
try {
  const a = await listen(origin, 0);
  const seed = {
    ...defaults,
    customRules: [{
      id: 'USR-DEMO',
      name: 'Demo marker',
      field: 'header',
      literal: 'bastion-demo-block',
      score: 5
    }]
  };
  app = await start({
    demo: true,
    seed,
    env: {
      STATE_DIR: dir,
      UPSTREAM: 'http://127.0.0.1:' + a.port,
      PORT: process.env.PORT,
      ADMIN_PORT: process.env.ADMIN_PORT
    }
  });
  // Fictional history exists only inside this temporary demo; new requests are real.
  const now = Date.now();
  let state = 71;
  const rand = () => (state = state * 48271 % 2147483647) / 2147483647;
  for (let slot = 0; slot < 288; slot++) {
    const count = Math.max(1, Math.round(8 + 6 * Math.sin(slot / 15) + 4 * Math.cos(slot / 7) + rand() * 9));
    for (let i = 0; i < count; i++) {
      const at = now - (288 - slot) * 300000 + i / count * 300000,
        choice = rand();
      const outcome = choice < 0.077 ? 'blocked' : choice < 0.106 ? 'flagged' : 'passed';
      const rules = outcome === 'blocked' ? ['USR-DEMO'] : outcome === 'flagged' ? ['SCAN-601'] : [];
      app.store.record({
        at: Math.floor(at),
        id: randomUUID(),
        method: rand() < 0.77 ? 'GET' : 'POST',
        client: app.store.client('sample-' + Math.floor(rand() * 30)),
        outcome,
        status: outcome === 'blocked' ? 403 : 200,
        score: outcome === 'blocked' ? 5 : outcome === 'flagged' ? 3 : 0,
        rules,
        ms: Math.round((2 + rand() * 18) * 100) / 100,
        rev: 1
      });
    }
  }
  console.log('Disposable demo with labeled sample history. Ctrl+C removes it.');
  console.log('Console: http://127.0.0.1:%d', app.control.port);
  console.log('Demo operator token: %s', app.token);
  console.log('Gateway: http://127.0.0.1:%d', app.front.port);
  onStop(close);
} catch (err) {
  console.error(err.message);
  await close();
  process.exitCode = 1;
}
