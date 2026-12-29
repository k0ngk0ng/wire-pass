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

export interface UnlockRequestPayload {
  op: 'request_unlock';
}

export interface LoginInputDescriptor {
  type: string;
  name: string;
  autocomplete: string;
  visible: boolean;
  formKey?: string;
  disabled?: boolean;
  readOnly?: boolean;
  placeholder?: string;
  ariaLabel?: string;
}

export type AutofillFieldRole = 'username' | 'password' | 'totp';

export interface AutofillTarget<T extends LoginInputDescriptor> {
  input: T;
  role: AutofillFieldRole;
  formKey: string;
}

export interface MatchedLoginFields<T extends LoginInputDescriptor> {
  username: T | null;
  password: T | null;
  totp: T | null;
}

export interface RectLike {
  left: number;
  top: number;
  right: number;
  bottom: number;
  width: number;
  height: number;
}

export interface SizeLike {
  width: number;
  height: number;
}

export interface PopoverPlacement {
  left: number;
  top: number;
  placedAbove: boolean;
}

export interface EphemeralKeyMaterial {
  publicKeyB64: string;
  nonceHex: string;
}

const SKIPPED_INPUT_TYPES = new Set([
  'hidden',
  'search',
  'submit',
  'button',
  'reset',
  'checkbox',
  'radio',
  'file',
  'image',
  'range',
  'color',
  'date',
  'datetime-local',
  'month',
  'week',
  'time'
]);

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

export function buildUnlockRequest(): UnlockRequestPayload {
  return {
    op: 'request_unlock'
  };
}

export function isClickInsideOverlayHost(
  host: EventTarget | null,
  target: EventTarget | null,
  composedPath: readonly EventTarget[]
): boolean {
  if (!host) {
    return false;
  }
  return target === host || composedPath.includes(host);
}

export interface AutoFillCandidateLike {
  entry_id: string;
  requires_biometric: boolean;
}

export function pickPostUnlockFillEntryId(
  candidates: readonly AutoFillCandidateLike[],
  preferredEntryId?: string | null
): string | null {
  if (preferredEntryId) {
    const preferred = candidates.find((c) => c.entry_id === preferredEntryId);
    if (preferred && !preferred.requires_biometric) {
      return preferred.entry_id;
    }
    return null;
  }
  if (candidates.length === 1) {
    const only = candidates[0];
    if (only && !only.requires_biometric) {
      return only.entry_id;
    }
  }
  return null;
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

export async function computeChromeExtensionIdFromPublicKey(publicKeyB64: string): Promise<string> {
  const cleaned = publicKeyB64.replace(/\s+/g, '');
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  let id = '';
  for (let i = 0; i < 16; i += 1) {
    const b = digest[i] ?? 0;
    id += String.fromCharCode(97 + (b >> 4));
    id += String.fromCharCode(97 + (b & 0x0f));
  }
  return id;
}

function combinedInputHints(input: LoginInputDescriptor): string {
  return [input.name, input.autocomplete, input.placeholder ?? '', input.ariaLabel ?? '']
    .join(' ')
    .toLowerCase();
}

function isTotpInput(input: LoginInputDescriptor): boolean {
  const type = input.type.toLowerCase();
  if (type !== 'text' && type !== 'tel' && type !== 'number' && type !== '') {
    return false;
  }
  const ac = input.autocomplete.toLowerCase();
  if (ac.includes('one-time-code')) {
    return true;
  }
  const hints = combinedInputHints(input);
  return (
    hints.includes('totp') ||
    hints.includes('otp') ||
    hints.includes('2fa') ||
    hints.includes('mfa') ||
    hints.includes('authcode') ||
    hints.includes('verification code') ||
    hints.includes('验证码')
  );
}

function isExplicitUsernameInput(input: LoginInputDescriptor): boolean {
  const type = input.type.toLowerCase();
  if (type === 'email') {
    return true;
  }
  if (type !== 'text' && type !== 'tel' && type !== '') {
    return false;
  }
  const ac = input.autocomplete.toLowerCase();
  if (ac.includes('username') || ac.includes('email')) {
    return true;
  }
  const hints = combinedInputHints(input);
  return (
    hints.includes('user') ||
    hints.includes('login') ||
    hints.includes('mail') ||
    hints.includes('account') ||
    hints.includes('acct') ||
    hints.includes('identifier') ||
    hints.includes('phone') ||
    hints.includes('mobile') ||
    hints.includes('用户名') ||
    hints.includes('账号') ||
    hints.includes('邮箱')
  );
}

function isGenericUsernameCandidate(input: LoginInputDescriptor): boolean {
  const type = input.type.toLowerCase();
  return type === 'text' || type === 'email' || type === 'tel' || type === '';
}

export function detectAutofillTargets<T extends LoginInputDescriptor>(
  inputs: readonly T[]
): AutofillTarget<T>[] {
  const eligible: Array<{ input: T; formKey: string; index: number }> = [];
  for (let i = 0; i < inputs.length; i += 1) {
    const input = inputs[i];
    if (!input || !input.visible || input.disabled || input.readOnly) {
      continue;
    }
    const type = input.type.toLowerCase();
    if (SKIPPED_INPUT_TYPES.has(type)) {
      continue;
    }
    eligible.push({ input, formKey: input.formKey || '__doc__', index: i });
  }

  const assigned = new Map<number, AutofillTarget<T>>();
  const formHasPassword = new Set<string>();
  const formHasUsername = new Set<string>();

  for (const item of eligible) {
    const type = item.input.type.toLowerCase();
    if (type === 'password') {
      assigned.set(item.index, {
        input: item.input,
        role: 'password',
        formKey: item.formKey
      });
      formHasPassword.add(item.formKey);
      continue;
    }
    if (isTotpInput(item.input)) {
      assigned.set(item.index, {
        input: item.input,
        role: 'totp',
        formKey: item.formKey
      });
      continue;
    }
    if (isExplicitUsernameInput(item.input)) {
      assigned.set(item.index, {
        input: item.input,
        role: 'username',
        formKey: item.formKey
      });
      formHasUsername.add(item.formKey);
    }
  }

  for (const formKey of formHasPassword) {
    if (formHasUsername.has(formKey)) {
      continue;
    }
    const formItems = eligible.filter((e) => e.formKey === formKey);
    const firstPwPos = formItems.findIndex((e) => assigned.get(e.index)?.role === 'password');
    if (firstPwPos > 0) {
      for (let i = firstPwPos - 1; i >= 0; i -= 1) {
        const prev = formItems[i];
        if (prev && !assigned.has(prev.index) && isGenericUsernameCandidate(prev.input)) {
          assigned.set(prev.index, {
            input: prev.input,
            role: 'username',
            formKey
          });
          formHasUsername.add(formKey);
          break;
        }
      }
    }
  }

  return eligible
    .map((e) => assigned.get(e.index))
    .filter((t): t is AutofillTarget<T> => t !== undefined);
}

export function findLoginInputs<T extends LoginInputDescriptor>(
  inputs: readonly T[],
  preferredFormKey?: string
): MatchedLoginFields<T> {
  const allTargets = detectAutofillTargets(inputs);
  const scopedTargets = preferredFormKey
    ? allTargets.filter((t) => t.formKey === preferredFormKey)
    : allTargets;
  const source = scopedTargets.length > 0 ? scopedTargets : allTargets;

  let username: T | null = null;
  let password: T | null = null;
  let totp: T | null = null;

  for (const target of source) {
    if (target.role === 'username' && !username) {
      username = target.input;
    } else if (target.role === 'password' && !password) {
      password = target.input;
    } else if (target.role === 'totp' && !totp) {
      totp = target.input;
    }
  }
  return { username, password, totp };
}

export function computePopoverPosition(
  anchor: RectLike,
  popover: SizeLike,
  viewport: SizeLike,
  gap = 6,
  margin = 8
): PopoverPlacement {
  const spaceBelow = viewport.height - anchor.bottom - margin;
  const spaceAbove = anchor.top - margin;
  const placedAbove = spaceBelow < popover.height + gap && spaceAbove >= popover.height + gap;

  let top = placedAbove ? anchor.top - popover.height - gap : anchor.bottom + gap;
  top = Math.max(margin, Math.min(top, Math.max(margin, viewport.height - popover.height - margin)));

  let left = anchor.left;
  if (left + popover.width + margin > viewport.width) {
    left = viewport.width - popover.width - margin;
  }
  left = Math.max(margin, left);

  return {
    left: Math.round(left),
    top: Math.round(top),
    placedAbove
  };
}
