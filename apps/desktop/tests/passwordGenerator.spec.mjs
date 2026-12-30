import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_GENERATOR_OPTIONS,
  evaluatePasswordStrength,
  generateClientPassword,
  generateClientPassphrase,
  normalizeGeneratorOptions,
  shouldInitializeGeneratorSession
} from '../src/passwordGenerator.ts';

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DESKTOP_DIR = path.resolve(TESTS_DIR, '..');

test('generateClientPassword respects length and includes all enabled character classes', () => {
  const pw = generateClientPassword({
    ...DEFAULT_GENERATOR_OPTIONS,
    length: 24,
    uppercase: true,
    lowercase: true,
    digits: true,
    symbols: true,
    excludeAmbiguous: false
  });
  assert.equal(pw.length, 24);
  assert.ok(/[A-Z]/.test(pw));
  assert.ok(/[a-z]/.test(pw));
  assert.ok(/[0-9]/.test(pw));
  assert.ok(/[^A-Za-z0-9]/.test(pw));
});

test('generateClientPassword respects single charset and excludeAmbiguous', () => {
  const digitsOnly = generateClientPassword({
    ...DEFAULT_GENERATOR_OPTIONS,
    length: 16,
    uppercase: false,
    lowercase: false,
    digits: true,
    symbols: false,
    excludeAmbiguous: false
  });
  assert.equal(digitsOnly.length, 16);
  assert.ok(/^[0-9]+$/.test(digitsOnly));

  for (let i = 0; i < 15; i += 1) {
    const clean = generateClientPassword({
      ...DEFAULT_GENERATOR_OPTIONS,
      length: 32,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: false,
      excludeAmbiguous: true
    });
    assert.equal(clean.length, 32);
    assert.ok(!/[0Oo1lI]/.test(clean));
  }
});

test('normalizeGeneratorOptions clamps bounds and guarantees at least one character class', () => {
  const normalized = normalizeGeneratorOptions({
    ...DEFAULT_GENERATOR_OPTIONS,
    length: 2,
    uppercase: false,
    lowercase: false,
    digits: false,
    symbols: false,
    words: 99
  });
  assert.equal(normalized.length, 4);
  assert.equal(normalized.lowercase, true);
  assert.equal(normalized.words, 12);
});

test('generateClientPassphrase supports word count, separator, capitalize, and number', () => {
  const phrase = generateClientPassphrase({
    ...DEFAULT_GENERATOR_OPTIONS,
    words: 5,
    separator: '-',
    capitalize: true,
    includeNumber: true
  });
  const parts = phrase.split('-');
  assert.equal(parts.length, 5);
  assert.ok(parts.every((p) => /^[A-Z]/.test(p)));
  assert.ok(/\d/.test(phrase));
});

test('evaluatePasswordStrength scores empty, weak, fair, strong, and very strong passwords', () => {
  const empty = evaluatePasswordStrength('');
  assert.equal(empty.score, 0);
  assert.equal(empty.entropyBits, 0);

  const weak = evaluatePasswordStrength('123456');
  assert.equal(weak.score, 1);
  assert.ok(weak.entropyBits < 30);

  const fair = evaluatePasswordStrength('appletree9');
  assert.ok(fair.score >= 2 && fair.score <= 3);

  const veryStrong = evaluatePasswordStrength('Tr9!kQ2#vN8@pL4$zW7%xM3^');
  assert.equal(veryStrong.score, 4);
  assert.ok(veryStrong.entropyBits >= 100);
});

test('shouldInitializeGeneratorSession only fires on false-to-true open transitions', () => {
  assert.equal(shouldInitializeGeneratorSession(false, true), true);
  assert.equal(shouldInitializeGeneratorSession(true, true), false);
  assert.equal(shouldInitializeGeneratorSession(true, false), false);
  assert.equal(shouldInitializeGeneratorSession(false, false), false);
});

test('PasswordGeneratorModal does not re-roll password on parent re-renders while open', () => {
  const modalSrc = fs.readFileSync(
    path.join(DESKTOP_DIR, 'src', 'PasswordGeneratorModal.tsx'),
    'utf8'
  );
  assert.ok(
    modalSrc.includes('shouldInitializeGeneratorSession'),
    'PasswordGeneratorModal must guard initialization with shouldInitializeGeneratorSession'
  );
  assert.ok(
    !modalSrc.includes('[open, initialMode, defaultOptions]'),
    'PasswordGeneratorModal useEffect must not depend on defaultOptions reference'
  );
});
