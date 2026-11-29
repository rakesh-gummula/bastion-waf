// Optional browser integration test. CI installs Playwright under this directory.
const {
  chromium
} = require('playwright');
const {
  randomBytes,
  randomUUID
} = require('node:crypto');
const assert = require('node:assert/strict');
async function main() {
  const {
    Store
  } = await import('../../src/store.js');
  const {
    buildAdmin
  } = await import('../../src/admin.js');
  const {
    listen
  } = await import('../../src/runtime.js');
  const store = new Store();
  const token = randomBytes(32).toString('hex');
  const server = buildAdmin({
    store,
    token,
    origin: new URL('http://fixture.invalid'),
    demo: true
  });
  const {
    port
  } = await listen(server, 0);
  const id = randomUUID();
  store.record({
    at: Date.now(),
    id,
    method: 'GET',
    client: 'fixture',
    outcome: 'passed',
    status: 200,
    score: 0,
    rules: [],
    ms: 4,
    rev: 1
  });
  let browser;
  try {
    browser = await chromium.launch();
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', err => errors.push(err.message));
    await page.goto('http://127.0.0.1:' + port);
    await page.getByLabel('Operator token').fill(token);
    await page.getByRole('button', {
      name: 'Open console'
    }).click();
    await page.getByRole('heading', {
      name: 'Traffic activity'
    }).waitFor();
    await page.getByRole('button', {
      name: '1h',
      exact: true
    }).click();
    await page.getByRole('button', {
      name: 'View event log'
    }).click();
    await page.getByRole('button', {
      name: id.slice(0, 8)
    }).click();
    await page.getByText(id, {
      exact: true
    }).waitFor();
    await page.getByRole('button', {
      name: 'Close dialog'
    }).click();
    const download = page.waitForEvent('download');
    await page.getByRole('button', {
      name: 'Export NDJSON'
    }).click();
    assert.equal((await download).suggestedFilename(), 'bastion-events.ndjson');
    await page.getByRole('button', {
      name: 'Policy editor'
    }).click();
    await page.getByLabel('Anomaly threshold').fill('7');
    await page.getByRole('button', {
      name: 'Save policy'
    }).click();
    await page.getByText(/Saved revision 2/).waitFor();
    assert.equal(store.engine.policy.threshold, 7);
    await page.getByRole('button', {
      name: 'Revision history'
    }).click();
    await page.getByRole('button', {
      name: 'Restore…',
      exact: true
    }).click();
    await page.getByRole('button', {
      name: 'Restore revision',
      exact: true
    }).click();
    await page.getByText('Restored as revision 3.').waitFor();
    assert.equal(store.engine.policy.threshold, 5);
    await page.setViewportSize({
      width: 390,
      height: 844
    });
    await page.getByRole('button', {
      name: 'Overview',
      exact: true
    }).click();
    await page.getByRole('heading', {
      name: 'Traffic activity'
    }).waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await page.getByRole('button', {
      name: 'Sign out'
    }).click();
    await page.getByRole('heading', {
      name: 'Sign in to Bastion'
    }).waitFor();
    assert.deepEqual(errors, []);
    console.log('Browser operator workflows passed.');
  } finally {
    await browser?.close();
    await new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    });
    store.close();
  }
}
main().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
