import { resolve } from 'node:path';
import { readToken } from '../src/runtime.js';
console.log(readToken(resolve(process.env.STATE_DIR || 'state')));
