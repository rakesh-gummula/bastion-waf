import { sampleOrigin } from './sample-origin.js';
import { listen, port, onStop } from '../src/runtime.js';
const server = sampleOrigin();
const addr = await listen(server, port(process.env, 'ORIGIN_PORT', 9000), process.env.ORIGIN_BIND || '127.0.0.1');
console.log('Sample origin listening on %s:%d', addr.address, addr.port);
onStop(() => new Promise(r => server.close(r)));
