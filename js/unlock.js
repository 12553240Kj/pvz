import { decrypt, WrongPasswordError } from './crypto.js';

const form = document.getElementById('unlock');
const input = document.getElementById('password');
const button = document.getElementById('open');
const reveal = document.getElementById('reveal');
const message = document.getElementById('message');

const TEXT = {
  empty: 'Введите пароль.',
  wrong: 'Пароль не подошёл. Проверьте буквы и попробуйте ещё раз.',
  network: 'Страница не загрузилась. Проверьте интернет и попробуйте ещё раз.',
  insecure: 'Браузер не может расшифровать страницу. Откройте её по адресу, который начинается с https.',
  unknown: 'Не получилось открыть страницу. Обновите браузер и попробуйте ещё раз.',
};

class NetworkError extends Error {}

let payload = null;
async function loadPayload() {
  if (payload) return payload;
  let response;
  try {
    response = await fetch('payload.json', { cache: 'no-cache' });
  } catch {
    throw new NetworkError();
  }
  if (!response.ok) throw new NetworkError();
  payload = await response.json();
  return payload;
}

function show(text) {
  message.textContent = text;
  input.setAttribute('aria-invalid', String(Boolean(text)));
}

function explain(error) {
  if (error instanceof WrongPasswordError) return TEXT.wrong;
  if (error instanceof NetworkError) return TEXT.network;
  return TEXT.unknown;
}

reveal.addEventListener('click', () => {
  const visible = input.type === 'text';
  input.type = visible ? 'password' : 'text';
  reveal.textContent = visible ? 'Показать' : 'Скрыть';
  reveal.setAttribute('aria-pressed', String(!visible));
  input.focus();
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!globalThis.crypto?.subtle) return show(TEXT.insecure);
  if (!input.value.trim()) return show(TEXT.empty);

  show('');
  button.disabled = true;
  button.textContent = 'Открываю…';
  try {
    const page = await decrypt(await loadPayload(), input.value);
    document.open();
    document.write(page);
    document.close();
  } catch (error) {
    show(explain(error));
    button.disabled = false;
    button.textContent = 'Открыть';
    input.focus();
  }
});
