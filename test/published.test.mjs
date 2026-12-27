// Проверяет то, что реально лежит в репозитории и видно всем.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { FORMAT } from '../js/crypto.js';

const root = new URL('..', import.meta.url);
const read = (name) => readFile(new URL(name, root), 'utf8');

const ALLOWED = [
  '.gitignore', '.nojekyll', 'README.md', 'index.html', 'js/crypto.js', 'js/unlock.js', 'package.json',
  'payload.json', 'test/crypto.test.mjs', 'test/encrypt.test.mjs', 'test/published.test.mjs',
  'tools/encrypt.mjs', 'unlock.css',
];

test('payload.json содержит только шифр и параметры', async () => {
  const payload = JSON.parse(await read('payload.json'));
  assert.deepEqual(Object.keys(payload).sort(), ['data', 'format', 'iterations', 'iv', 'salt']);
  assert.equal(payload.format, FORMAT);
  assert.ok(payload.iterations >= 600_000);
  assert.equal(Buffer.from(payload.salt, 'base64').length, 16);
  assert.equal(Buffer.from(payload.iv, 'base64').length, 12);
});

test('шифр выглядит как случайные байты', async () => {
  const bytes = Buffer.from(JSON.parse(await read('payload.json')).data, 'base64');
  const counts = new Array(256).fill(0);
  for (const b of bytes) counts[b]++;
  const entropy = -counts.reduce((sum, n) => (n ? sum + (n / bytes.length) * Math.log2(n / bytes.length) : sum), 0);
  assert.ok(entropy > 7.99, `энтропия ${entropy}`);
});

test('в репозитории нет лишних файлов, в том числе открытого текста', () => {
  const tracked = execFileSync('git', ['ls-files'], { cwd: root, encoding: 'utf8' }).trim().split('\n');
  assert.deepEqual(tracked.filter((f) => !ALLOWED.includes(f)), []);
});

test('страница входа закрыта от поисковиков и не грузит чужие ресурсы', async () => {
  const html = await read('index.html');
  assert.match(html, /name="robots" content="noindex/);
  assert.match(html, /default-src 'none'/);
  assert.doesNotMatch(html, /(src|href)="https?:/);
});
