#!/usr/bin/env node
// Шифрует готовую HTML-страницу в payload.json.
// Запуск: PAGE_PASSWORD='…' node tools/encrypt.mjs /путь/вне/репозитория/content.html
import { readFile, realpath, writeFile } from 'node:fs/promises';
import { dirname, join, relative, isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encrypt, normalizePassword } from '../js/crypto.js';

export const MIN_PASSWORD_LENGTH = 16;
const REPO = join(dirname(fileURLToPath(import.meta.url)), '..');

export async function buildPayload(sourcePath, password, repo = REPO) {
  if (!password) throw new Error('Задайте пароль в переменной PAGE_PASSWORD.');
  if (normalizePassword(password).length < MIN_PASSWORD_LENGTH) {
    throw new Error(`Пароль короче ${MIN_PASSWORD_LENGTH} знаков. Файл с шифром виден всем, короткий пароль подберут перебором.`);
  }
  const inside = relative(await realpath(repo), await realpath(sourcePath));
  if (!inside.startsWith('..') && !isAbsolute(inside)) {
    throw new Error('Открытый текст лежит внутри репозитория. Перенесите его в другую папку, чтобы он не попал в коммит.');
  }
  const page = await readFile(sourcePath, 'utf8');
  if (!/^<!doctype html>/i.test(page)) throw new Error('Ожидается готовая HTML-страница, которая начинается с <!DOCTYPE html>.');
  return encrypt(page, password);
}

if (process.argv[1] && await realpath(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [source, target = join(REPO, 'payload.json')] = process.argv.slice(2);
  try {
    if (!source) throw new Error('Укажите путь к HTML-странице.');
    await writeFile(target, JSON.stringify(await buildPayload(source, process.env.PAGE_PASSWORD)) + '\n');
    console.log(`Готово: ${target}`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
