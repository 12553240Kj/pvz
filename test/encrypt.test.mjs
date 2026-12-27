import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { decrypt } from '../js/crypto.js';
import { buildPayload } from '../tools/encrypt.mjs';

const PASSWORD = 'test-only-abcd-efgh-2345';
const PAGE = '<!DOCTYPE html><title>тест</title>';
let dir, repo, page;

before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'pvz-src-'));
  repo = await mkdtemp(join(tmpdir(), 'pvz-repo-'));
  page = join(dir, 'content.html');
  await writeFile(page, PAGE);
});
after(() => Promise.all([dir, repo].map((d) => rm(d, { recursive: true }))));

test('страница вне репозитория шифруется и открывается', async () => {
  assert.equal(await decrypt(await buildPayload(page, PASSWORD, repo), PASSWORD), PAGE);
});

test('открытый текст внутри репозитория отклоняется', async () => {
  const inside = join(repo, 'content.html');
  await writeFile(inside, PAGE);
  await assert.rejects(buildPayload(inside, PASSWORD, repo), /внутри репозитория/);
});

test('без пароля и с коротким паролем файл не создаётся', async () => {
  await assert.rejects(buildPayload(page, undefined, repo), /PAGE_PASSWORD/);
  await assert.rejects(buildPayload(page, 'короткий', repo), /короче/);
  await assert.rejects(buildPayload(page, 'a - - - - - - - - - - - b', repo), /короче/, 'дефисы не считаются');
});

test('не HTML отклоняется', async () => {
  const other = join(dir, 'notes.txt');
  await writeFile(other, 'заметки');
  await assert.rejects(buildPayload(other, PASSWORD, repo), /HTML/);
});
