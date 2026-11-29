import { readFileSync } from 'node:fs';
import { compile, defaults } from '../src/policy.js';
try {
  const config = process.argv[2] ? JSON.parse(readFileSync(process.argv[2], 'utf8')) : defaults;
  compile(config);
  console.log('Policy valid.');
} catch (err) {
  console.error(err.message);
  process.exitCode = 1;
}
