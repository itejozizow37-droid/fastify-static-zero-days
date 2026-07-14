const Fastify = require('fastify');
const path = require('path');
const fs = require('fs');

const ROOT = path.join(__dirname, 'public');

// Create test fixtures
fs.mkdirSync(ROOT, { recursive: true });
fs.mkdirSync(path.join(ROOT, '.hidden'), { recursive: true });
fs.writeFileSync(path.join(ROOT, 'index.html'), '<h1>public</h1>');
fs.writeFileSync(path.join(ROOT, 'secret.json'), '{"key":"exposed"}');
fs.writeFileSync(path.join(ROOT, 'secret.json.br'), Buffer.from('compressed-secret'));
fs.writeFileSync(path.join(ROOT, '.hidden', 'config.json'), '{"db":"prod"}');

// Symlink outside root
const envPath = path.join(ROOT, '..', '.env');
fs.writeFileSync(envPath, 'SESSION_SECRET=test123\nPG_URL=postgres://localhost/db');
try { fs.symlinkSync(envPath, path.join(ROOT, 'link_to_env')); } catch(e) {}

async function start() {
  const app = Fastify({ logger: false });

  await app.register(require('@fastify/static'), {
    root: ROOT,
    dotfiles: 'deny',
    list: true,
    preCompressed: true,
    extensions: ['.html'],
  });

  await app.listen({ port: 3456 });
  console.log('Vulnerable @fastify/static lab on http://localhost:3456');
  console.log('');
  console.log('Test endpoints:');
  console.log('  GET /                     FSV-003: dotfile listing leak');
  console.log('  GET /secret.json          FSV-004: preCompressed bypass');
  console.log('  GET /secret.json%00.html  FSV-001: extension bypass');
  console.log('  GET /link_to_env          FSV-002: symlink traversal');
  console.log('');
  console.log('Run: node poc/poc.js');
}

start().catch(console.error);
