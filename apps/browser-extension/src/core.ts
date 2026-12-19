export type ExtensionLocale = 'en' | 'zh';

export interface OriginQueryPayload {
  op: 'query_origin';
  origin: string;
}

export interface FillEntryPayload {
  op: 'fill_entry';
  origin: string;
  entry_id: string;
  user_gesture_token: string;
}

export interface TotpRequestPayload {
  op: 'get_totp';
  origin: string;
  entry_id: string;
}

export interface LoginInputDescriptor {
  type: string;
  name: string;
  autocomplete: string;
  visible: boolean;
}

export interface MatchedLoginFields<T extends LoginInputDescriptor> {
  username: T | null;
  password: T | null;
  totp: T | null;
}

export interface EphemeralKeyMaterial {
  publicKeyB64: string;
  nonceHex: string;
}

export function resolveLocale(languages: readonly string[]): ExtensionLocale {
  const primary = languages[0]?.trim().toLowerCase() ?? '';
  if (primary === 'zh' || primary.startsWith('zh-') || primary.startsWith('zh_')) {
    return 'zh';
  }
  return 'en';
}

export function extractSafeOrigin(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

export function buildOriginQuery(rawUrl: string): OriginQueryPayload {
  const origin = extractSafeOrigin(rawUrl);
  if (!origin) {
    throw new Error('Unsafe or unsupported origin');
  }
  return {
    op: 'query_origin',
    origin
  };
}

export function buildFillRequest(
  rawUrl: string,
  entryId: string,
  userGestureToken: string
): FillEntryPayload {
  const origin = extractSafeOrigin(rawUrl);
  if (!origin) {
    throw new Error('Unsafe or unsupported origin');
  }
  const token = userGestureToken.trim();
  if (token.length === 0) {
    throw new Error('Explicit user gesture token is required');
  }
  return {
    op: 'fill_entry',
    origin,
    entry_id: entryId,
    user_gesture_token: token
  };
}

export function buildTotpRequest(rawUrl: string, entryId: string): TotpRequestPayload {
  const origin = extractSafeOrigin(rawUrl);
  if (!origin) {
    throw new Error('Unsafe or unsupported origin');
  }
  return {
    op: 'get_totp',
    origin,
    entry_id: entryId
  };
}

export async function createEphemeralKeyMaterial(): Promise<EphemeralKeyMaterial> {
  const raw = new Uint8Array(32);
  const nonce = new Uint8Array(16);
  crypto.getRandomValues(raw);
  crypto.getRandomValues(nonce);
  let binary = '';
  for (const byte of raw) {
    binary += String.fromCharCode(byte);
  }
  const publicKeyB64 = btoa(binary);
  const nonceHex = Array.from(nonce, (b) => b.toString(16).padStart(2, '0')).join('');
  return { publicKeyB64, nonceHex };
}

export function findLoginInputs<T extends LoginInputDescriptor>(
  inputs: readonly T[]
): MatchedLoginFields<T> {
  let username: T | null = null;
  let password: T | null = null;
  let totp: T | null = null;

  for (const input of inputs) {
    if (!input.visible) {
      continue;
    }
    const type = input.type.toLowerCase();
    const ac = input.autocomplete.toLowerCase();
    const name = input.name.toLowerCase();

    if (type === 'password' && !password) {
      password = input;
      continue;
    }
    if ((ac === 'one-time-code' || name.includes('otp') || name.includes('totp')) && !totp) {
      totp = input;
      continue;
    }
    if (
      !username &&
      (type === 'email' ||
        ac === 'username' ||
        ac === 'email' ||
        (type === 'text' && (name.includes('user') || name.includes('login') || name.includes('mail'))))
    ) {
      username = input;
    }
  }
  return { username, password, totp };
}
