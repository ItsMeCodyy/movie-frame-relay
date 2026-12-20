'use strict';
const http = require('node:http');
const crypto = require('node:crypto');
const SIZE = 160 * 90 * 4;
const key = process.env.FRAME_KEY;
if (!key || key.length < 32) throw new Error('Set a strong FRAME_KEY of at least 32 characters');
const digest = value => crypto.createHash('sha256').update(value).digest();
const expected = digest(key);
let latest = null, updatedAt = 0;
const server = http.createServer((req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'GET' && req.url === '/health') { res.writeHead(204); return res.end(); }
  if (req.url !== '/frame' || (req.method !== 'GET' && req.method !== 'POST')) { res.writeHead(404); return res.end(); }
  const supplied = req.headers['x-frame-key'];
  if (typeof supplied !== 'string' || !crypto.timingSafeEqual(expected, digest(supplied))) { res.writeHead(401); return res.end(); }
  if (req.method === 'GET') {
    if (!latest || Date.now() - updatedAt > 5000) { latest = null; res.writeHead(503); return res.end(); }
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': SIZE });
    return res.end(latest);
  }
  if (Number(req.headers['content-length']) !== SIZE) { res.writeHead(413); return res.end(); }
  const chunks = []; let length = 0;
  req.on('data', chunk => {
    length += chunk.length;
    if (length > SIZE) { req.destroy(); return; }
    chunks.push(chunk);
  });
  req.on('end', () => {
    if (length !== SIZE) { res.writeHead(400); return res.end(); }
    latest = Buffer.concat(chunks, SIZE);
    updatedAt = Date.now();
    res.writeHead(204); res.end();
  });
  req.on('error', () => {});
});
server.requestTimeout = 10000;
server.headersTimeout = 12000;
server.listen(process.env.PORT || 3000, process.env.HOST || '127.0.0.1');
setInterval(() => { if (latest && Date.now() - updatedAt > 5000) latest = null; }, 1000).unref();
