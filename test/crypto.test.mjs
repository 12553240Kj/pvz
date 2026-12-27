import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decrypt, encrypt, ITERATIONS, normalizePassword, WrongPasswordError } from '../js/crypto.js';

const PASSWORD = 'test-only-abcd-efgh-2345';
const TEXT = 'Проверка: кириллица, ₽, м² и <b>разметка</b>';

test('текст возвращается без изменений', async () => {
  assert.equal(await decrypt(await encrypt(TEXT, PASSWORD), PASSWORD), TEXT);
});

test('большая страница шифруется целиком', async () => {
  const page = 'я'.repeat(300_000);
  assert.equal(await decrypt(await encrypt(page, PASSWORD), PASSWORD), page);
});

test('неверный пароль не открывает страницу', async () => {
  const payload = await encrypt(TEXT, PASSWORD);
  for (const wrong of ['', 'test-only-abcd-efgh-2346', PASSWORD.slice(0, -1), PASSWORD + '1']) {
    await assert.rejects(decrypt(payload, wrong), WrongPasswordError, `открылось с паролем «${wrong}»`);
  }
});

test('изменённый шифр не открывается', async () => {
  const payload = await encrypt(TEXT, PASSWORD);
  const flip = (s) => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
  for (const field of ['data', 'iv', 'salt']) {
    await assert.rejects(decrypt({ ...payload, [field]: flip(payload[field]) }, PASSWORD), WrongPasswordError, field);
  }
});

test('неизвестный формат даёт понятную ошибку, а не «неверный пароль»', async () => {
  const payload = await encrypt(TEXT, PASSWORD);
  await assert.rejects(decrypt({ ...payload, format: 99 }, PASSWORD), /Неизвестный формат/);
});

test('регистр, пробелы и дефисы в пароле не важны', async () => {
  const payload = await encrypt(TEXT, PASSWORD);
  for (const typed of ['TEST-ONLY-ABCD-EFGH-2345', ' test only abcd efgh 2345 ', 'testonlyabcdefgh2345', 'test–only—abcd-efgh-2345']) {
    assert.equal(await decrypt(payload, typed), TEXT, typed);
  }
  assert.equal(normalizePassword('Ab-C d'), 'abcd');
});

test('соль и вектор каждый раз новые', async () => {
  const [a, b] = await Promise.all([encrypt(TEXT, PASSWORD), encrypt(TEXT, PASSWORD)]);
  for (const field of ['salt', 'iv', 'data']) assert.notEqual(a[field], b[field], field);
  assert.equal(a.iterations, ITERATIONS);
});
