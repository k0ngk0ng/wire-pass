import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildFillRequest,
  buildOriginQuery,
  buildTotpRequest,
  createEphemeralKeyMaterial,
  extractSafeOrigin,
  findLoginInputs,
  resolveLocale
} from '../dist/lib/core.js';

test('extractSafeOrigin accepts only http/https origins and strips path/query', () => {
  assert.equal(extractSafeOrigin('https://github.com/login?return_to=%2F'), 'https://github.com');
  assert.equal(extractSafeOrigin('http://127.0.0.1:8080/signin'), 'http://127.0.0.1:8080');
  assert.equal(extractSafeOrigin('chrome://settings'), null);
  assert.equal(extractSafeOrigin('javascript:alert(1)'), null);
  assert.equal(extractSafeOrigin('file:///etc/passwd'), null);
});

test('buildFillRequest requires non-empty user gesture token and exact origin', () => {
  assert.throws(() => buildFillRequest('https://github.com', 'id-1', ''));
  const req = buildFillRequest('https://github.com/login', 'id-1', 'gesture-xyz');
  assert.deepEqual(req, {
    op: 'fill_entry',
    origin: 'https://github.com',
    entry_id: 'id-1',
    user_gesture_token: 'gesture-xyz'
  });

  const q = buildOriginQuery('https://github.com/settings');
  assert.deepEqual(q, { op: 'query_origin', origin: 'https://github.com' });

  const totp = buildTotpRequest('https://github.com/login', 'id-1');
  assert.deepEqual(totp, {
    op: 'get_totp',
    origin: 'https://github.com',
    entry_id: 'id-1'
  });
});

test('createEphemeralKeyMaterial generates unique 32-byte base64 client keys in memory', async () => {
  const k1 = await createEphemeralKeyMaterial();
  const k2 = await createEphemeralKeyMaterial();
  assert.notEqual(k1.publicKeyB64, k2.publicKeyB64);
  assert.equal(Buffer.from(k1.publicKeyB64, 'base64').length, 32);
});

test('findLoginInputs identifies visible username, password, and totp inputs without hidden traps', () => {
  const mockInputs = [
    { type: 'hidden', name: 'csrf', autocomplete: '', visible: false },
    { type: 'email', name: 'login', autocomplete: 'username', visible: true },
    { type: 'password', name: 'password', autocomplete: 'current-password', visible: true },
    { type: 'text', name: 'otp', autocomplete: 'one-time-code', visible: true }
  ];
  const matched = findLoginInputs(mockInputs);
  assert.equal(matched.username?.name, 'login');
  assert.equal(matched.password?.name, 'password');
  assert.equal(matched.totp?.name, 'otp');
});

test('resolveLocale follows system Chinese and defaults unsupported languages to English', () => {
  assert.equal(resolveLocale(['zh-CN']), 'zh');
  assert.equal(resolveLocale(['zh-Hans-CN', 'en-US']), 'zh');
  assert.equal(resolveLocale(['zh-TW']), 'zh');
  assert.equal(resolveLocale(['zh_HK']), 'zh');
  assert.equal(resolveLocale(['en-US']), 'en');
  assert.equal(resolveLocale(['ja-JP']), 'en');
  assert.equal(resolveLocale(['ja-JP', 'zh-CN']), 'en');
  assert.equal(resolveLocale(['fr-FR']), 'en');
  assert.equal(resolveLocale(['']), 'en');
  assert.equal(resolveLocale([]), 'en');
});
