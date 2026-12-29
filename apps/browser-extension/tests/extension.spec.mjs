import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  buildFillRequest,
  buildOriginQuery,
  buildTotpRequest,
  buildUnlockRequest,
  computeChromeExtensionIdFromPublicKey,
  computePopoverPosition,
  createEphemeralKeyMaterial,
  detectAutofillTargets,
  extractSafeOrigin,
  findLoginInputs,
  isClickInsideOverlayHost,
  pickPostUnlockFillEntryId,
  resolveLocale
} from '../dist/lib/core.js';

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));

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

test('detectAutofillTargets supports preceding generic username, multi-form isolation, and skips search/disabled inputs', () => {
  const inputs = [
    { type: 'search', name: 'q', autocomplete: '', visible: true, formKey: 'header', disabled: false, readOnly: false },
    { type: 'text', name: 'acct_id', autocomplete: '', visible: true, formKey: 'login-form', disabled: false, readOnly: false },
    { type: 'password', name: 'secret', autocomplete: 'current-password', visible: true, formKey: 'login-form', disabled: false, readOnly: false },
    { type: 'text', name: 'email', autocomplete: 'email', visible: true, formKey: 'signup-form', disabled: true, readOnly: false },
    { type: 'text', name: 'otp_code', autocomplete: 'one-time-code', visible: true, formKey: 'login-form', disabled: false, readOnly: false }
  ];
  const targets = detectAutofillTargets(inputs);
  assert.equal(targets.length, 3);
  assert.deepEqual(
    targets.map((t) => [t.input.name, t.role]),
    [
      ['acct_id', 'username'],
      ['secret', 'password'],
      ['otp_code', 'totp']
    ]
  );

  const scoped = findLoginInputs(inputs, 'login-form');
  assert.equal(scoped.username?.name, 'acct_id');
  assert.equal(scoped.password?.name, 'secret');
  assert.equal(scoped.totp?.name, 'otp_code');
});

test('computePopoverPosition flips above input near bottom edge and clamps horizontally', () => {
  const below = computePopoverPosition(
    { left: 20, top: 100, right: 260, bottom: 136, width: 240, height: 36 },
    { width: 280, height: 180 },
    { width: 1200, height: 800 }
  );
  assert.equal(below.top, 142);
  assert.equal(below.left, 20);

  const flipped = computePopoverPosition(
    { left: 1020, top: 720, right: 1180, bottom: 756, width: 160, height: 36 },
    { width: 280, height: 180 },
    { width: 1200, height: 800 }
  );
  assert.equal(flipped.top, 534);
  assert.equal(flipped.left, 912);
});

test('chrome manifest pins deterministic extension public key and icons', async () => {
  const manifestPath = path.join(TESTS_DIR, '..', 'manifests', 'manifest.chrome.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  assert.equal(typeof manifest.key, 'string');
  assert.ok(manifest.key.length > 100);
  const extId = await computeChromeExtensionIdFromPublicKey(manifest.key);
  assert.equal(extId, 'ebfhgagjkfgagmlbeljhnemameiddeof');
  assert.equal(manifest.icons['128'], 'icon-128.png');
  assert.equal(manifest.action.default_icon['32'], 'icon-32.png');
});

test('store package artifacts exist for Chrome Web Store, Edge Add-ons, and Firefox AMO', () => {
  const storeDir = path.join(TESTS_DIR, '..', 'dist', 'store-packages');
  for (const file of [
    'wirepass-chrome-web-store.zip',
    'wirepass-edge-addons.zip',
    'wirepass-firefox-amo.xpi'
  ]) {
    const full = path.join(storeDir, file);
    assert.ok(fs.existsSync(full), `missing store package ${file}`);
    assert.ok(fs.statSync(full).size > 4000, `store package ${file} unexpectedly small`);
  }
  const storeChromeManifest = JSON.parse(
    fs.readFileSync(path.join(storeDir, 'chrome-manifest.store.json'), 'utf8')
  );
  assert.equal(storeChromeManifest.key, undefined);
  assert.equal(storeChromeManifest.manifest_version, 3);
  assert.equal(storeChromeManifest.icons['128'], 'icon-128.png');
});

test('isClickInsideOverlayHost handles Closed Shadow DOM retargeting to host', () => {
  const overlayHost = { id: 'wirepass-autofill-host' };
  const pageInput = { id: 'email-input' };
  const docEl = { id: 'html' };
  const doc = { id: 'document' };

  assert.equal(
    isClickInsideOverlayHost(overlayHost, overlayHost, [overlayHost, docEl, doc]),
    true
  );
  assert.equal(
    isClickInsideOverlayHost(overlayHost, pageInput, [overlayHost, docEl, doc]),
    true
  );
  assert.equal(
    isClickInsideOverlayHost(overlayHost, pageInput, [pageInput, docEl, doc]),
    false
  );
  assert.equal(isClickInsideOverlayHost(null, overlayHost, [overlayHost]), false);
});

test('buildUnlockRequest builds desktop unlock summon payload', () => {
  assert.deepEqual(buildUnlockRequest(), { op: 'request_unlock' });
});

test('detectAutofillTargets and findLoginInputs handle Chinese SPA email/password inputs without form element', () => {
  const inputs = [
    {
      type: 'text',
      name: '',
      autocomplete: '',
      visible: true,
      formKey: '__doc__',
      disabled: false,
      readOnly: false,
      placeholder: '输入邮箱',
      ariaLabel: ''
    },
    {
      type: 'password',
      name: '',
      autocomplete: '',
      visible: true,
      formKey: '__doc__',
      disabled: false,
      readOnly: false,
      placeholder: '输入密码',
      ariaLabel: ''
    }
  ];
  const targets = detectAutofillTargets(inputs);
  assert.deepEqual(
    targets.map((t) => [t.input.placeholder, t.role]),
    [
      ['输入邮箱', 'username'],
      ['输入密码', 'password']
    ]
  );
  const matched = findLoginInputs(inputs, '__doc__');
  assert.equal(matched.username?.placeholder, '输入邮箱');
  assert.equal(matched.password?.placeholder, '输入密码');
});

test('pickPostUnlockFillEntryId auto-fills single or preferred non-biometric match and leaves ambiguous lists open', () => {
  assert.equal(
    pickPostUnlockFillEntryId([{ entry_id: 'e1', requires_biometric: false }]),
    'e1'
  );
  assert.equal(
    pickPostUnlockFillEntryId([{ entry_id: 'e1', requires_biometric: true }]),
    null
  );
  assert.equal(
    pickPostUnlockFillEntryId([
      { entry_id: 'e1', requires_biometric: false },
      { entry_id: 'e2', requires_biometric: false }
    ]),
    null
  );
  assert.equal(
    pickPostUnlockFillEntryId(
      [
        { entry_id: 'e1', requires_biometric: false },
        { entry_id: 'e2', requires_biometric: false }
      ],
      'e2'
    ),
    'e2'
  );
  assert.equal(
    pickPostUnlockFillEntryId(
      [
        { entry_id: 'e1', requires_biometric: false },
        { entry_id: 'e2', requires_biometric: true }
      ],
      'e2'
    ),
    null
  );
  assert.equal(pickPostUnlockFillEntryId([]), null);
});
