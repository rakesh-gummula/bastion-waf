import { start, onStop } from './runtime.js';
process.umask(0o077);
try {
  const app = await start();
  console.log('Gateway listening on %s:%d', app.front.address, app.front.port);
  console.log('Operator console listening on %s:%d', app.control.address, app.control.port);
  console.log('Use npm run token --silent in a private terminal to retrieve the operator token.');
  onStop(app.close);
} catch (err) {
  console.error('Startup failed:', err.message);
  process.exitCode = 1;
}
