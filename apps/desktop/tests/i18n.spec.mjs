import assert from 'node:assert/strict';
import test from 'node:test';
import { normalizeLanguagePref, resolveLocale } from '../src/locale.ts';

test('normalizeLanguagePref accepts system, zh, en and falls back to system', () => {
  assert.equal(normalizeLanguagePref('system'), 'system');
  assert.equal(normalizeLanguagePref('zh'), 'zh');
  assert.equal(normalizeLanguagePref('ZH'), 'zh');
  assert.equal(normalizeLanguagePref('en'), 'en');
  assert.equal(normalizeLanguagePref('EN'), 'en');
  assert.equal(normalizeLanguagePref('ja'), 'system');
  assert.equal(normalizeLanguagePref(''), 'system');
  assert.equal(normalizeLanguagePref(undefined), 'system');
});

test('resolveLocale follows system language and defaults unsupported languages to English', () => {
  assert.equal(resolveLocale('system', ['zh-CN']), 'zh');
  assert.equal(resolveLocale('system', ['zh-Hans-CN', 'en-US']), 'zh');
  assert.equal(resolveLocale('system', ['zh-Hant-TW']), 'zh');
  assert.equal(resolveLocale('system', ['zh_CN']), 'zh');
  assert.equal(resolveLocale('system', ['en-US']), 'en');
  assert.equal(resolveLocale('system', ['ja-JP']), 'en');
  assert.equal(resolveLocale('system', ['ja-JP', 'zh-CN']), 'en');
  assert.equal(resolveLocale('system', ['de-DE']), 'en');
  assert.equal(resolveLocale('system', ['ko-KR']), 'en');
  assert.equal(resolveLocale('system', []), 'en');
  assert.equal(resolveLocale('en', ['zh-CN']), 'en');
  assert.equal(resolveLocale('zh', ['en-US']), 'zh');
  assert.equal(resolveLocale('zh', ['ja-JP']), 'zh');
});
