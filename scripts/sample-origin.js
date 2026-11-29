import http from 'node:http';
export function sampleOrigin() {
  return http.createServer((req, res) => {
    req.resume();
    res.writeHead(200, {
      'content-type': 'application/json',
      'cache-control': 'no-store'
    });
    res.end(JSON.stringify({
      service: 'Bastion sample origin',
      message: 'Request reached the protected application.',
      requestId: req.headers['x-request-id'] || null
    }) + '\n');
  });
}
