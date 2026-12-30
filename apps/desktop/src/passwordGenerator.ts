export type GeneratorMode = 'password' | 'passphrase';

export interface PasswordGeneratorOptions {
  mode: GeneratorMode;
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
  words: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

export interface PasswordStrengthResult {
  score: 0 | 1 | 2 | 3 | 4;
  entropyBits: number;
  length: number;
  hasUpper: boolean;
  hasLower: boolean;
  hasDigits: boolean;
  hasSymbols: boolean;
  labelZh: string;
  labelEn: string;
}

export const DEFAULT_GENERATOR_OPTIONS: PasswordGeneratorOptions = {
  mode: 'password',
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
  words: 5,
  separator: '-',
  capitalize: true,
  includeNumber: true
};

const UPPER_ALL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER_ALL = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS_ALL = '0123456789';
const SYMBOLS_ALL = '!@#$%^&*()-_=+[]{};:,.<>?~';
const AMBIGUOUS_SET = new Set(['0', 'O', 'o', '1', 'l', 'I']);

const WORD_LIST = [
  'amber', 'anchor', 'apple', 'apron', 'arbor', 'arrow', 'aspen', 'atlas',
  'badge', 'baker', 'bamboo', 'banjo', 'basin', 'beacon', 'berry', 'birch',
  'blade', 'blaze', 'bloom', 'breeze', 'bridge', 'brook', 'cabin', 'cactus',
  'cairn', 'camel', 'candle', 'canyon', 'canvas', 'carve', 'castle', 'cedar',
  'chalk', 'charm', 'cherry', 'cider', 'cliff', 'cloud', 'clover', 'cobalt',
  'comet', 'compass', 'copper', 'coral', 'crane', 'creek', 'crest', 'crown',
  'crystal', 'cypress', 'daisy', 'delta', 'desert', 'dolphin', 'dragon', 'drift',
  'dune', 'eagle', 'echo', 'ember', 'emerald', 'falcon', 'feather', 'fennel',
  'ferry', 'field', 'finch', 'fjord', 'flame', 'flint', 'flora', 'forest',
  'fossil', 'fountain', 'frost', 'galaxy', 'garden', 'garnet', 'geyser', 'glacier',
  'glade', 'globe', 'granite', 'grove', 'harbor', 'harvest', 'haven', 'hazel',
  'hearth', 'heron', 'hollow', 'honey', 'horizon', 'indigo', 'island', 'ivory',
  'jade', 'jasper', 'juniper', 'kayak', 'kettle', 'kindle', 'lagoon', 'lantern',
  'larch', 'laurel', 'lemon', 'lichen', 'linden', 'lotus', 'lunar', 'magnet',
  'maple', 'marble', 'meadow', 'melon', 'mesa', 'meteor', 'mint', 'mirror',
  'misty', 'monarch', 'moose', 'mossy', 'nebula', 'nectar', 'nickel', 'nimbus',
  'north', 'nutmeg', 'oasis', 'obsidian', 'ocean', 'olive', 'onyx', 'opal',
  'orbit', 'orchid', 'osprey', 'otter', 'paddle', 'palm', 'panther', 'paper',
  'pebble', 'pelican', 'pepper', 'petal', 'phoenix', 'pine', 'planet', 'plaza',
  'plume', 'polar', 'poplar', 'prairie', 'prism', 'puffin', 'quartz', 'quiver',
  'radish', 'rain', 'ranger', 'raven', 'reef', 'ridge', 'ripple', 'river',
  'robin', 'rocket', 'saffron', 'salmon', 'sandal', 'sapphire', 'saturn', 'scarlet',
  'schooner', 'sequoia', 'shadow', 'shell', 'sierra', 'silver', 'slate', 'snow',
  'solar', 'sorrel', 'spark', 'sparrow', 'spruce', 'starlight', 'stone', 'storm',
  'stream', 'summit', 'sunbeam', 'swallow', 'sycamore', 'tangerine', 'teacup', 'temple',
  'thistle', 'thunder', 'timber', 'topaz', 'torrent', 'trail', 'trident', 'tulip',
  'tundra', 'turtle', 'twilight', 'umber', 'valley', 'velvet', 'verbena', 'vesper',
  'violet', 'voyage', 'walnut', 'water', 'whisper', 'willow', 'winter', 'wisteria',
  'wren', 'yarrow', 'zenith', 'zephyr'
];

const COMMON_WEAK_PASSWORDS = new Set([
  '123456',
  '12345678',
  '123456789',
  '1234567890',
  'password',
  'qwerty',
  'abc123',
  'admin',
  'letmein',
  'welcome',
  'iloveyou',
  'passw0rd'
]);

const STORAGE_KEY = 'wirepass.generator.options';

function randomInt(maxExclusive: number): number {
  if (maxExclusive <= 1) {
    return 0;
  }
  const maxUint32 = 0x100000000;
  const limit = Math.floor(maxUint32 / maxExclusive) * maxExclusive;
  const buf = new Uint32Array(1);
  let value = 0;
  do {
    globalThis.crypto.getRandomValues(buf);
    value = buf[0] ?? 0;
  } while (value >= limit);
  return value % maxExclusive;
}

function filterAmbiguous(chars: string, excludeAmbiguous: boolean): string {
  if (!excludeAmbiguous) {
    return chars;
  }
  let out = '';
  for (const ch of chars) {
    if (!AMBIGUOUS_SET.has(ch)) {
      out += ch;
    }
  }
  return out;
}

export function shouldInitializeGeneratorSession(wasOpen: boolean, isOpen: boolean): boolean {
  return !wasOpen && isOpen;
}

export function normalizeGeneratorOptions(
  input: Partial<PasswordGeneratorOptions>
): PasswordGeneratorOptions {
  const mode: GeneratorMode = input.mode === 'passphrase' ? 'passphrase' : 'password';
  const rawLen = Number.isFinite(input.length) ? Math.round(Number(input.length)) : DEFAULT_GENERATOR_OPTIONS.length;
  const length = Math.max(4, Math.min(128, rawLen));
  const rawWords = Number.isFinite(input.words) ? Math.round(Number(input.words)) : DEFAULT_GENERATOR_OPTIONS.words;
  const words = Math.max(3, Math.min(12, rawWords));
  const uppercase = input.uppercase ?? DEFAULT_GENERATOR_OPTIONS.uppercase;
  let lowercase = input.lowercase ?? DEFAULT_GENERATOR_OPTIONS.lowercase;
  const digits = input.digits ?? DEFAULT_GENERATOR_OPTIONS.digits;
  const symbols = input.symbols ?? DEFAULT_GENERATOR_OPTIONS.symbols;
  if (!uppercase && !lowercase && !digits && !symbols) {
    lowercase = true;
  }
  const separator = typeof input.separator === 'string' ? input.separator : DEFAULT_GENERATOR_OPTIONS.separator;
  return {
    mode,
    length,
    uppercase,
    lowercase,
    digits,
    symbols,
    excludeAmbiguous: input.excludeAmbiguous ?? DEFAULT_GENERATOR_OPTIONS.excludeAmbiguous,
    words,
    separator,
    capitalize: input.capitalize ?? DEFAULT_GENERATOR_OPTIONS.capitalize,
    includeNumber: input.includeNumber ?? DEFAULT_GENERATOR_OPTIONS.includeNumber
  };
}

export function loadSavedGeneratorOptions(
  fallback?: Partial<PasswordGeneratorOptions>
): PasswordGeneratorOptions {
  const base = normalizeGeneratorOptions({ ...DEFAULT_GENERATOR_OPTIONS, ...fallback });
  if (typeof window === 'undefined' || !window.localStorage) {
    return base;
  }
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return base;
    }
    const parsed = JSON.parse(raw) as Partial<PasswordGeneratorOptions>;
    return normalizeGeneratorOptions({ ...base, ...parsed });
  } catch {
    return base;
  }
}

export function saveGeneratorOptions(options: PasswordGeneratorOptions): void {
  if (typeof window === 'undefined' || !window.localStorage) {
    return;
  }
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(normalizeGeneratorOptions(options)));
  } catch {
    return;
  }
}

export function generateClientPassword(rawOptions: Partial<PasswordGeneratorOptions>): string {
  const opts = normalizeGeneratorOptions(rawOptions);
  const pools: string[] = [];
  if (opts.uppercase) {
    pools.push(filterAmbiguous(UPPER_ALL, opts.excludeAmbiguous));
  }
  if (opts.lowercase) {
    pools.push(filterAmbiguous(LOWER_ALL, opts.excludeAmbiguous));
  }
  if (opts.digits) {
    pools.push(filterAmbiguous(DIGITS_ALL, opts.excludeAmbiguous));
  }
  if (opts.symbols) {
    pools.push(filterAmbiguous(SYMBOLS_ALL, opts.excludeAmbiguous));
  }
  const activePools = pools.filter((p) => p.length > 0);
  const combined = activePools.join('');
  if (!combined) {
    return '';
  }

  const chars: string[] = [];
  for (const pool of activePools) {
    if (chars.length < opts.length) {
      chars.push(pool[randomInt(pool.length)] ?? '');
    }
  }
  while (chars.length < opts.length) {
    chars.push(combined[randomInt(combined.length)] ?? '');
  }

  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomInt(i + 1);
    const tmp = chars[i] ?? '';
    chars[i] = chars[j] ?? '';
    chars[j] = tmp;
  }
  return chars.join('');
}

export function generateClientPassphrase(rawOptions: Partial<PasswordGeneratorOptions>): string {
  const opts = normalizeGeneratorOptions(rawOptions);
  const picked: string[] = [];
  for (let i = 0; i < opts.words; i += 1) {
    const rawWord = WORD_LIST[randomInt(WORD_LIST.length)] ?? 'wirepass';
    const word = opts.capitalize
      ? rawWord.charAt(0).toUpperCase() + rawWord.slice(1)
      : rawWord;
    picked.push(word);
  }
  if (opts.includeNumber && picked.length > 0) {
    const idx = randomInt(picked.length);
    const num = randomInt(100);
    picked[idx] = `${picked[idx]}${num}`;
  }
  return picked.join(opts.separator);
}

export function generateByOptions(rawOptions: Partial<PasswordGeneratorOptions>): string {
  const opts = normalizeGeneratorOptions(rawOptions);
  return opts.mode === 'passphrase'
    ? generateClientPassphrase(opts)
    : generateClientPassword(opts);
}

export function evaluatePasswordStrength(password: string): PasswordStrengthResult {
  const chars = Array.from(password);
  const length = chars.length;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigits = /[0-9]/.test(password);
  const hasSymbols = /[^A-Za-z0-9]/.test(password);

  if (length === 0) {
    return {
      score: 0,
      entropyBits: 0,
      length: 0,
      hasUpper,
      hasLower,
      hasDigits,
      hasSymbols,
      labelZh: '空',
      labelEn: 'Empty'
    };
  }

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigits) poolSize += 10;
  if (hasSymbols) poolSize += 32;
  if (poolSize === 0) {
    poolSize = 26;
  }

  const uniqueRatio = new Set(chars).size / length;
  let entropyBits = Math.round(length * Math.log2(poolSize) * Math.min(1, uniqueRatio + 0.35));

  const lower = password.toLowerCase();
  if (COMMON_WEAK_PASSWORDS.has(lower)) {
    entropyBits = Math.min(entropyBits, 12);
  }
  if (/^(.)\1+$/.test(password)) {
    entropyBits = Math.min(entropyBits, 8);
  }

  let score: 1 | 2 | 3 | 4;
  if (entropyBits < 36 || length < 8) {
    score = 1;
  } else if (entropyBits < 56) {
    score = 2;
  } else if (entropyBits < 84) {
    score = 3;
  } else {
    score = 4;
  }

  const labels: Record<1 | 2 | 3 | 4, [string, string]> = {
    1: ['较弱', 'Weak'],
    2: ['中等', 'Fair'],
    3: ['强', 'Strong'],
    4: ['极强', 'Very Strong']
  };

  return {
    score,
    entropyBits,
    length,
    hasUpper,
    hasLower,
    hasDigits,
    hasSymbols,
    labelZh: labels[score][0],
    labelEn: labels[score][1]
  };
}
