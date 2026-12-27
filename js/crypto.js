// Общий модуль: им шифрует tools/encrypt.mjs и расшифровывает страница в браузере.
// Работает на WebCrypto, поэтому одинаков в Node 20+ и во всех современных браузерах.

export const FORMAT = 1;
export const ITERATIONS = 600_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;

export class WrongPasswordError extends Error {
  constructor() {
    super('Пароль не подошёл или файл повреждён');
    this.name = 'WrongPasswordError';
  }
}

/** Регистр, пробелы и дефисы не важны: на телефоне их легко набрать не так. */
export function normalizePassword(password) {
  return password.normalize('NFKC').toLowerCase().replace(/[\s\-\u2010-\u2015]+/g, '');
}

function toBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function fromBase64(text) {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

async function deriveKey(password, salt, iterations, usage) {
  const material = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(normalizePassword(password)), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    material, { name: 'AES-GCM', length: 256 }, false, [usage]);
}

export async function encrypt(plaintext, password) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await deriveKey(password, salt, ITERATIONS, 'encrypt');
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext));
  return {
    format: FORMAT,
    iterations: ITERATIONS,
    salt: toBase64(salt),
    iv: toBase64(iv),
    data: toBase64(new Uint8Array(data)),
  };
}

export async function decrypt(payload, password) {
  if (payload.format !== FORMAT) throw new Error(`Неизвестный формат файла: ${payload.format}`);
  const key = await deriveKey(password, fromBase64(payload.salt), payload.iterations, 'decrypt');
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(payload.iv) }, key, fromBase64(payload.data));
  } catch (error) {
    if (error.name === 'OperationError') throw new WrongPasswordError();
    throw error;
  }
  return new TextDecoder().decode(plain);
}
