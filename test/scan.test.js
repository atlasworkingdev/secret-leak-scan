import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { scanProject, scanText, isIgnored, isClientFile } from '../src/scan.js';
import { mask } from '../src/detectors.js';

// Fake credentials are assembled at runtime so this repository never contains
// anything that looks like a real key (and push protection stays happy).
const chars = (n, set = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789') =>
  Array.from({ length: n }, (_, i) => set[(i * 7 + 3) % set.length]).join('');
const jwt = (role) =>
  ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', Buffer.from(JSON.stringify({ iss: 'supabase', role })).toString('base64url'), chars(43)].join('.');

const FAKE = {
  stripeLive: 'sk_' + 'live_' + chars(40),
  stripeTest: 'sk_' + 'test_' + chars(40),
  serviceRole: jwt('service_role'),
  anon: jwt('anon'),
  openai: 'sk-' + 'proj-' + chars(48),
  aws: 'AK' + 'IA' + chars(16, 'ABCDEFGHJKLMNPQRSTUVWXYZ234567'),
  github: 'gh' + 'p_' + chars(36),
  dbUrl: 'postgresql://postgres.abcd:' + chars(20) + '@aws-0-eu-west-3.pooler.supabase.com:6543/postgres',
};

const here = dirname(fileURLToPath(import.meta.url));
const cli = join(here, '..', 'bin', 'secret-leak-scan.js');
let project;

const write = (rel, content) => {
  const full = join(project, rel);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content);
};
const git = (...args) => spawnSync('git', ['-C', project, ...args], { encoding: 'utf8' });

before(() => {
  project = mkdtempSync(join(tmpdir(), 'secret-leak-scan-'));
  git('init', '-q');
  git('config', 'user.email', 'test@example.com');
  git('config', 'user.name', 'test');

  // 1. A key that was committed, then deleted (still in history).
  write('scripts/seed.js', `const stripe = require('stripe')('${FAKE.stripeLive}');\n`);
  git('add', '.');
  git('commit', '-qm', 'seed script');
  unlinkSync(join(project, 'scripts/seed.js'));
  git('add', '-A');
  git('commit', '-qm', 'remove seed script');

  // 2. Current working tree.
  write('.gitignore', 'node_modules\n.env.local\n');
  write('.env', `STRIPE_SECRET_KEY=${FAKE.stripeTest}\nNEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${FAKE.serviceRole}\n`);
  write('.env.local', `OPENAI_API_KEY=${FAKE.openai}\n`);
  write('.env.example', 'STRIPE_SECRET_KEY=sk_test_your_key_here\n');
  write(
    'src/lib/supabase.ts',
    [
      "import { createClient } from '@supabase/supabase-js';",
      `export const supabase = createClient('https://abcd.supabase.co', '${FAKE.anon}');`,
      `export const admin = createClient('https://abcd.supabase.co', '${FAKE.serviceRole}');`,
    ].join('\n'),
  );
  write('src/components/Chat.tsx', `'use client';\nconst openai = new OpenAI({ apiKey: '${FAKE.openai}', dangerouslyAllowBrowser: true });\n`);
  write('server/db.js', `export const url = '${FAKE.dbUrl}';\nexport const local = 'postgres://postgres:postgres@localhost:5432/dev';\n`);
  write('deploy/aws.txt', `aws_access_key_id = ${FAKE.aws} # secret-leak-scan:ignore\n`);
  write('README.md', `Set GITHUB_TOKEN=${FAKE.github} in CI.\n`);
  write('public/logo.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]));
  write('node_modules/pkg/index.js', `const k = '${FAKE.stripeLive}';\n`);
  git('add', 'README.md', 'src', 'server', '.gitignore');
  git('commit', '-qm', 'app');
});

after(() => rmSync(project, { recursive: true, force: true }));

const key = (f) => `${f.id}@${f.file}${f.line ? ':' + f.line : ''}`;

test('finds secrets in the working tree with file, line and exposure', () => {
  const result = scanProject(project);
  assert.deepEqual(result.findings.map(key).sort(), [
    'env-not-ignored@.env',
    'github-token@README.md:1',
    'openai@.env.local:1',
    'openai@src/components/Chat.tsx:2',
    'public-env-secret@.env:2',
    'stripe-test-secret@.env:1',
    'supabase-service-role@.env:2',
    'supabase-service-role@src/lib/supabase.ts:3',
    'database-url@server/db.js:1',
  ].sort());

  const chat = result.findings.find((f) => f.file === 'src/components/Chat.tsx');
  assert.equal(chat.exposure, 'client');
  assert.equal(result.summary.high, 7);
});

test('ignores the anon key, local database URLs, examples, node_modules, binaries and marked lines', () => {
  const files = scanProject(project).findings.map((f) => f.file);
  for (const skipped of ['.env.example', 'node_modules/pkg/index.js', 'deploy/aws.txt', 'public/logo.png']) {
    assert.ok(!files.includes(skipped), skipped);
  }
  assert.equal(scanText(`const k = '${FAKE.anon}'`).length, 0);
  assert.equal(scanText("postgres://postgres:postgres@localhost:5432/dev").length, 0);
});

test('never prints a full secret', () => {
  const result = scanProject(project);
  const output = JSON.stringify(result);
  for (const secret of Object.values(FAKE)) assert.ok(!output.includes(secret), 'leaked ' + secret.slice(0, 8));
  const db = result.findings.find((f) => f.id === 'database-url');
  assert.match(db.secret, /^postgresql:\/\/postgres\.abcd:\*\*\*\*@/);
});

test('--history finds keys deleted from the code but still in a commit', () => {
  const result = scanProject(project, { history: true });
  const old = result.findings.filter((f) => f.exposure === 'history');
  assert.equal(old.length, 1);
  assert.equal(old[0].id, 'stripe-live-secret');
  assert.equal(old[0].file, 'scripts/seed.js');
  assert.match(old[0].commit, /^[0-9a-f]{12}$/);
  // Keys still present in files are reported once, not twice.
  assert.equal(result.findings.filter((f) => f.id === 'supabase-service-role' && f.file === 'src/lib/supabase.ts').length, 1);
});

test('reports a committed .env file as high', () => {
  git('add', '-f', '.env.local');
  try {
    const env = scanProject(project).findings.find((f) => f.file === '.env.local' && f.id.startsWith('env-'));
    assert.equal(env.id, 'env-committed');
    assert.equal(env.severity, 'high');
  } finally {
    git('rm', '-q', '--cached', '.env.local');
  }
});

test('.gitignore matching handles globs, folders and negation', () => {
  const gi = '.env*\n!.env.example\nsecrets/\n*.pem\n';
  assert.equal(isIgnored('.env', gi), true);
  assert.equal(isIgnored('apps/web/.env.production', gi), true);
  assert.equal(isIgnored('.env.example', gi), false);
  assert.equal(isIgnored('secrets/key.json', gi), true);
  assert.equal(isIgnored('certs/server.pem', gi), true);
  assert.equal(isIgnored('src/env.ts', gi), false);
});

test('flags secrets read through browser-exposed env variables, not look-alike names', () => {
  const code = [
    'const sk = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;', // secret-leak-scan:ignore
    'const admin = createClient(url, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY);', // secret-leak-scan:ignore
    'const url = import.meta.env.VITE_SUPABASE_URL;',
    'export const PUBLIC_SECRET_PATTERN = /x/;',
  ].join('\n');
  assert.deepEqual(
    scanText(code).map((m) => `${m.secret}:${m.line}`),
    ['NEXT_PUBLIC_STRIPE_SECRET_KEY:1', 'VITE_SUPABASE_SERVICE_ROLE_KEY:2'],
  );
});

test('client file heuristics', () => {
  assert.equal(isClientFile('public/config.js', ''), true);
  assert.equal(isClientFile('app/page.tsx', "'use client';\n"), true);
  assert.equal(isClientFile('app/api/route.ts', 'export async function POST() {}'), false);
});

test('mask keeps a recognizable prefix only', () => {
  const m = mask(FAKE.stripeLive);
  assert.ok(m.startsWith('sk_live_'));
  assert.ok(!m.includes(FAKE.stripeLive.slice(12)));
});

test('CLI exit codes, JSON output and clean folder', () => {
  const bad = spawnSync(process.execPath, [cli, project], { encoding: 'utf8' });
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /Supabase service_role key/);

  const json = spawnSync(process.execPath, [cli, project, '--json', '--fail-on', 'none'], { encoding: 'utf8' });
  assert.equal(json.status, 0);
  assert.equal(JSON.parse(json.stdout).summary.high, 7);

  const clean = mkdtempSync(join(tmpdir(), 'secret-leak-scan-clean-'));
  writeFileSync(join(clean, 'index.js'), 'console.log(process.env.STRIPE_SECRET_KEY);\n');
  const ok = spawnSync(process.execPath, [cli, clean], { encoding: 'utf8' });
  rmSync(clean, { recursive: true, force: true });
  assert.equal(ok.status, 0);
  assert.match(ok.stdout, /No exposed secrets found/);
});

test('CLI --history outside a git repo is a clear error', () => {
  const dir = mkdtempSync(join(tmpdir(), 'secret-leak-scan-nogit-'));
  const run = spawnSync(process.execPath, [cli, dir, '--history'], { encoding: 'utf8', env: { ...process.env, GIT_CEILING_DIRECTORIES: tmpdir() } });
  rmSync(dir, { recursive: true, force: true });
  assert.equal(run.status, 2);
  assert.match(run.stderr, /git history unavailable/);
});
