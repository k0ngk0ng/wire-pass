import {
  AutofillFieldRole,
  computePopoverPosition,
  detectAutofillTargets,
  ExtensionLocale,
  extractSafeOrigin,
  findLoginInputs,
  isClickInsideOverlayHost,
  LoginInputDescriptor,
  pickPostUnlockFillEntryId,
  resolveLocale
} from './core';

interface DomInputDescriptor extends LoginInputDescriptor {
  element: HTMLInputElement;
}

interface FillCommand {
  type: 'wire_pass_apply_fill';
  origin: string;
  username?: string | null;
  password?: string | null;
  totp?: string | null;
}

interface InlineCandidate {
  entry_id: string;
  title: string;
  username?: string;
  has_totp?: boolean;
  requires_biometric: boolean;
}

interface InlineBgResponse {
  status: string;
  vault_state?: string;
  origin?: string;
  candidates?: InlineCandidate[];
  username?: string | null;
  password?: string | null;
  totp?: string | null;
  code?: string;
  message?: string;
}

interface InlineCopy {
  buttonAria: string;
  unlocked: string;
  locked: string;
  loading: string;
  unlockAction: string;
  retry: string;
  fill: string;
  totp: string;
  copied: string;
  noMatches: string;
  lockedHint: string;
  disconnectedHint: string;
  filledToast: string;
}

const INLINE_COPY: Record<ExtensionLocale, InlineCopy> = {
  en: {
    buttonAria: 'Autofill with WirePass',
    unlocked: 'Unlocked',
    locked: 'Locked',
    loading: 'Loading credentials…',
    unlockAction: 'Unlock WirePass',
    retry: 'Retry',
    fill: 'Fill',
    totp: '2FA',
    copied: 'Copied',
    noMatches: 'No saved logins for this site',
    lockedHint: 'Vault is locked. Unlock WirePass desktop to autofill.',
    disconnectedHint: 'WirePass desktop is not connected.',
    filledToast: 'Autofilled'
  },
  zh: {
    buttonAria: '使用 WirePass 自动填充',
    unlocked: '已解锁',
    locked: '已锁定',
    loading: '正在获取匹配账号…',
    unlockAction: '解锁 WirePass',
    retry: '重试',
    fill: '填充',
    totp: '验证码',
    copied: '已复制',
    noMatches: '当前网站暂无已保存账号',
    lockedHint: '保险库已锁定，请先在 WirePass 桌面端解锁',
    disconnectedHint: '未连接到 WirePass 桌面端',
    filledToast: '已填充'
  }
};

function createShieldIcon(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.1');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');

  const shieldPath = document.createElementNS(ns, 'path');
  shieldPath.setAttribute(
    'd',
    'M12 2.5 4.5 5.8v5.7c0 5 3.2 9.4 7.5 10.5 4.3-1.1 7.5-5.5 7.5-10.5V5.8L12 2.5Z'
  );
  const checkPath = document.createElementNS(ns, 'path');
  checkPath.setAttribute('d', 'M9.5 12.2 11.3 14l3.5-3.8');
  svg.append(shieldPath, checkPath);
  return svg;
}

const SHADOW_STYLES = `
:host {
  all: initial;
  position: fixed;
  inset: 0;
  z-index: 2147483647;
  pointer-events: none;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
.wp-trigger {
  position: fixed;
  width: 22px;
  height: 22px;
  padding: 0;
  border: 1px solid rgba(59, 130, 246, 0.45);
  border-radius: 6px;
  background: #131823;
  color: #60a5fa;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  pointer-events: auto;
  box-shadow: 0 2px 8px rgba(0, 0, 0, 0.28);
  transition: transform 120ms ease, background 120ms ease, border-color 120ms ease, color 120ms ease;
}
.wp-trigger:hover,
.wp-trigger.active {
  background: #2563eb;
  border-color: #60a5fa;
  color: #ffffff;
  transform: scale(1.06);
}
.wp-popover {
  position: fixed;
  width: 296px;
  max-height: 310px;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  background: #0f141e;
  color: #e6edf7;
  border: 1px solid #263145;
  border-radius: 12px;
  box-shadow: 0 18px 44px rgba(0, 0, 0, 0.55);
  pointer-events: auto;
  font-size: 13px;
  line-height: 1.35;
}
.wp-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 9px 12px;
  background: #151c29;
  border-bottom: 1px solid #232d40;
}
.wp-brand {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 700;
  font-size: 12.5px;
  color: #f8fafc;
  min-width: 0;
}
.wp-brand svg {
  color: #3b82f6;
  flex-shrink: 0;
}
.wp-host {
  color: #8a96ad;
  font-weight: 500;
  font-size: 11px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.wp-pill {
  font-size: 10.5px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 999px;
  border: 1px solid #2c3850;
  color: #94a3b8;
  flex-shrink: 0;
}
.wp-pill.ok {
  color: #34d399;
  border-color: rgba(16, 185, 129, 0.45);
  background: rgba(16, 185, 129, 0.12);
}
.wp-body {
  padding: 8px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  overflow-y: auto;
}
.wp-row {
  display: flex;
  align-items: stretch;
  gap: 6px;
}
.wp-item {
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid #232d40;
  background: #141b28;
  color: #e6edf7;
  cursor: pointer;
  text-align: left;
}
.wp-item:hover {
  border-color: #3b82f6;
  background: #1a2436;
}
.wp-item-meta {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.wp-item-title {
  font-weight: 600;
  font-size: 13px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.wp-item-sub {
  font-size: 11.5px;
  color: #94a3b8;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.wp-fill-tag {
  font-size: 10.5px;
  font-weight: 700;
  padding: 2px 7px;
  border-radius: 6px;
  background: rgba(59, 130, 246, 0.18);
  color: #93c5fd;
  flex-shrink: 0;
}
.wp-totp-btn {
  padding: 0 9px;
  border-radius: 8px;
  border: 1px solid #263145;
  background: #141b28;
  color: #cbd5e1;
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}
.wp-totp-btn:hover {
  border-color: #3b82f6;
  color: #ffffff;
}
.wp-empty {
  padding: 12px 10px;
  text-align: center;
  color: #94a3b8;
  font-size: 12px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
}
.wp-actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.wp-unlock {
  padding: 5px 12px;
  border-radius: 7px;
  border: 1px solid #3b82f6;
  background: #2563eb;
  color: #ffffff;
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
}
.wp-unlock:hover {
  background: #1d4ed8;
}
.wp-retry {
  padding: 5px 12px;
  border-radius: 7px;
  border: 1px solid #334155;
  background: #1e293b;
  color: #e2e8f0;
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
}
.wp-retry:hover {
  border-color: #3b82f6;
}
`;

const locale: ExtensionLocale = resolveLocale(
  navigator.languages?.length ? navigator.languages : [navigator.language]
);
const copy: InlineCopy = INLINE_COPY[locale];

const formIdMap = new WeakMap<HTMLFormElement, string>();
let formCounter = 0;

function getFormKey(el: HTMLInputElement): string {
  const form = el.form ?? el.closest('form');
  if (!form) {
    return '__doc__';
  }
  let key = formIdMap.get(form);
  if (!key) {
    formCounter += 1;
    key = `form_${formCounter}`;
    formIdMap.set(form, key);
  }
  return key;
}

function isElementVisible(el: HTMLInputElement): boolean {
  if (!el.isConnected) {
    return false;
  }
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}

function collectDomDescriptors(): DomInputDescriptor[] {
  const allInputs = Array.from(document.querySelectorAll('input'));
  return allInputs.map((el) => ({
    element: el,
    type: el.type || 'text',
    name: el.name || el.id || '',
    autocomplete: el.autocomplete || '',
    visible: isElementVisible(el),
    formKey: getFormKey(el),
    disabled: el.disabled,
    readOnly: el.readOnly,
    placeholder: el.placeholder || '',
    ariaLabel: el.getAttribute('aria-label') || ''
  }));
}

function setReactSafeValue(input: HTMLInputElement, value: string): void {
  try {
    input.focus({ preventScroll: true });
  } catch {
    input.focus();
  }
  const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
  if (descriptor?.set) {
    descriptor.set.call(input, value);
  } else {
    input.value = value;
  }
  try {
    input.dispatchEvent(
      new InputEvent('input', {
        bubbles: true,
        composed: true,
        inputType: 'insertText',
        data: value
      })
    );
  } catch {
    input.dispatchEvent(new Event('input', { bubbles: true }));
  }
  input.dispatchEvent(new Event('change', { bubbles: true }));
  input.dispatchEvent(new Event('blur', { bubbles: true }));
  const prevShadow = input.style.boxShadow;
  input.style.boxShadow = '0 0 0 2px rgba(16, 185, 129, 0.55)';
  window.setTimeout(() => {
    input.style.boxShadow = prevShadow;
  }, 900);
}

function applyFillToPage(
  payload: { username?: string | null; password?: string | null; totp?: string | null },
  preferredFormKey?: string,
  activeInput?: HTMLInputElement,
  activeRole?: AutofillFieldRole
): number {
  const descriptors = collectDomDescriptors();
  const matched = findLoginInputs(descriptors, preferredFormKey);
  let filled = 0;

  if (activeInput && activeRole === 'totp' && typeof payload.totp === 'string' && payload.totp.length > 0) {
    setReactSafeValue(activeInput, payload.totp);
    return 1;
  }

  const userEl =
    activeInput && activeRole === 'username' ? activeInput : matched.username?.element ?? null;
  const passEl =
    activeInput && activeRole === 'password' ? activeInput : matched.password?.element ?? null;
  const totpEl = matched.totp?.element ?? null;

  if (userEl && typeof payload.username === 'string' && payload.username.length > 0) {
    setReactSafeValue(userEl, payload.username);
    filled += 1;
  }
  if (passEl && typeof payload.password === 'string' && payload.password.length > 0) {
    setReactSafeValue(passEl, payload.password);
    filled += 1;
  }
  if (totpEl && typeof payload.totp === 'string' && payload.totp.length > 0) {
    setReactSafeValue(totpEl, payload.totp);
    filled += 1;
  }
  return filled;
}

function sendBg(payload: Record<string, unknown>): Promise<InlineBgResponse> {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(payload, (resp: InlineBgResponse) => {
        if (chrome.runtime.lastError) {
          resolve({ status: 'error', message: copy.disconnectedHint });
          return;
        }
        resolve(resp ?? { status: 'error', message: copy.disconnectedHint });
      });
    } catch {
      resolve({ status: 'error', message: copy.disconnectedHint });
    }
  });
}

interface AttachedTrigger {
  input: HTMLInputElement;
  role: AutofillFieldRole;
  formKey: string;
  button: HTMLButtonElement;
}

let overlayHost: HTMLDivElement | null = null;
let shadowRoot: ShadowRoot | null = null;
let triggersLayer: HTMLDivElement | null = null;
let popoverEl: HTMLDivElement | null = null;
const attached = new Map<HTMLInputElement, AttachedTrigger>();
let activeTarget: AttachedTrigger | null = null;
let scanTimer: number | null = null;
let unlockPollTimer: number | null = null;
let unlockFocusListener: (() => void) | null = null;
let unlockVisibilityListener: (() => void) | null = null;
let popoverSeq = 0;
let repositionScheduled = false;

function stopUnlockPolling(): void {
  if (unlockPollTimer !== null) {
    window.clearInterval(unlockPollTimer);
    unlockPollTimer = null;
  }
  if (unlockFocusListener) {
    window.removeEventListener('focus', unlockFocusListener);
    unlockFocusListener = null;
  }
  if (unlockVisibilityListener) {
    document.removeEventListener('visibilitychange', unlockVisibilityListener);
    unlockVisibilityListener = null;
  }
}

async function tryAutoFillOriginResponse(
  resp: InlineBgResponse,
  target: AttachedTrigger,
  preferredEntryId?: string | null
): Promise<boolean> {
  if (resp.status !== 'origin_matches') {
    return false;
  }
  const autoEntryId = pickPostUnlockFillEntryId(resp.candidates ?? [], preferredEntryId);
  if (!autoEntryId) {
    return false;
  }
  const fillRes = await sendBg({ type: 'inline_fill', entryId: autoEntryId });
  if (fillRes.status === 'fill_credential') {
    applyFillToPage(fillRes, target.formKey, target.input, target.role);
    closePopover();
    return true;
  }
  if (fillRes.status === 'locked' && activeTarget === target) {
    ensurePopoverEl();
    void sendBg({ type: 'inline_unlock' });
    renderPopoverContent(fillRes, target);
    startUnlockPolling(target, autoEntryId);
    return true;
  }
  return false;
}

function ensurePopoverEl(): HTMLDivElement {
  const shadow = ensureOverlay();
  if (!popoverEl) {
    popoverEl = document.createElement('div');
    popoverEl.className = 'wp-popover';
    popoverEl.setAttribute('role', 'dialog');
    popoverEl.setAttribute('aria-label', copy.buttonAria);
    popoverEl.addEventListener('mousedown', (ev) => {
      ev.preventDefault();
    });
    shadow.appendChild(popoverEl);
  }
  return popoverEl;
}

function startUnlockPolling(target: AttachedTrigger, preferredEntryId?: string | null): void {
  stopUnlockPolling();
  let attempts = 0;
  let inFlight = false;

  const pollOnce = () => {
    if (!popoverEl || activeTarget !== target || attempts >= 180) {
      stopUnlockPolling();
      return;
    }
    if (inFlight) {
      return;
    }
    inFlight = true;
    attempts += 1;
    void sendBg({ type: 'inline_query', promptUnlock: false }).then((resp) => {
      inFlight = false;
      if (!popoverEl || activeTarget !== target) {
        stopUnlockPolling();
        return;
      }
      if (resp.status !== 'origin_matches') {
        return;
      }
      stopUnlockPolling();
      void tryAutoFillOriginResponse(resp, target, preferredEntryId).then((handled) => {
        if (!handled && popoverEl && activeTarget === target) {
          renderPopoverContent(resp, target);
        }
      });
    });
  };

  unlockPollTimer = window.setInterval(pollOnce, 350);
  unlockFocusListener = () => pollOnce();
  unlockVisibilityListener = () => {
    if (document.visibilityState === 'visible') {
      pollOnce();
    }
  };
  window.addEventListener('focus', unlockFocusListener);
  document.addEventListener('visibilitychange', unlockVisibilityListener);
}

function ensureOverlay(): ShadowRoot {
  if (shadowRoot) {
    return shadowRoot;
  }
  const host = document.createElement('div');
  host.id = 'wirepass-autofill-host';
  host.setAttribute('data-wirepass-overlay', 'true');
  const shadow = host.attachShadow({ mode: 'closed' });

  const style = document.createElement('style');
  style.textContent = SHADOW_STYLES;
  shadow.appendChild(style);

  const layer = document.createElement('div');
  shadow.appendChild(layer);

  document.documentElement.appendChild(host);
  overlayHost = host;
  shadowRoot = shadow;
  triggersLayer = layer;
  return shadow;
}

function closePopover(): void {
  popoverSeq += 1;
  stopUnlockPolling();
  if (popoverEl) {
    popoverEl.remove();
    popoverEl = null;
  }
  if (activeTarget) {
    activeTarget.button.classList.remove('active');
    activeTarget = null;
  }
}

function positionTrigger(item: AttachedTrigger): void {
  if (!isElementVisible(item.input)) {
    item.button.style.display = 'none';
    return;
  }
  const rect = item.input.getBoundingClientRect();
  const inViewport =
    rect.width >= 90 &&
    rect.height >= 22 &&
    rect.bottom > 0 &&
    rect.top < window.innerHeight &&
    rect.right > 0 &&
    rect.left < window.innerWidth;
  if (!inViewport) {
    item.button.style.display = 'none';
    return;
  }
  const style = window.getComputedStyle(item.input);
  const padRight = Number.parseFloat(style.paddingRight) || 0;
  const rightOffset = item.role === 'password' && padRight >= 30 && rect.width >= 150 ? 30 : 8;
  const left = Math.max(rect.left + 4, rect.right - 22 - rightOffset);
  const top = rect.top + (rect.height - 22) / 2;

  item.button.style.display = 'inline-flex';
  item.button.style.left = `${Math.round(left)}px`;
  item.button.style.top = `${Math.round(top)}px`;
}

function positionPopover(): void {
  if (!popoverEl || !activeTarget) {
    return;
  }
  if (!isElementVisible(activeTarget.input)) {
    closePopover();
    return;
  }
  const rect = activeTarget.input.getBoundingClientRect();
  const popRect = popoverEl.getBoundingClientRect();
  const placement = computePopoverPosition(
    {
      left: rect.left,
      top: rect.top,
      right: rect.right,
      bottom: rect.bottom,
      width: rect.width,
      height: rect.height
    },
    {
      width: popRect.width || 296,
      height: popRect.height || 180
    },
    {
      width: window.innerWidth,
      height: window.innerHeight
    }
  );
  popoverEl.style.left = `${placement.left}px`;
  popoverEl.style.top = `${placement.top}px`;
}

function renderPopoverContent(resp: InlineBgResponse | null, target: AttachedTrigger): void {
  if (!popoverEl) {
    return;
  }
  popoverEl.replaceChildren();

  const head = document.createElement('div');
  head.className = 'wp-head';

  const brand = document.createElement('div');
  brand.className = 'wp-brand';
  brand.appendChild(createShieldIcon());

  const brandLabel = document.createElement('span');
  brandLabel.textContent = 'WirePass';

  const hostSpan = document.createElement('span');
  hostSpan.className = 'wp-host';
  hostSpan.textContent = window.location.hostname;

  brand.append(brandLabel, hostSpan);

  const pill = document.createElement('span');
  const isWarm = resp?.vault_state === 'warm' || resp?.status === 'origin_matches';
  pill.className = `wp-pill ${isWarm ? 'ok' : ''}`;
  pill.textContent = isWarm ? copy.unlocked : copy.locked;

  head.append(brand, pill);

  const body = document.createElement('div');
  body.className = 'wp-body';

  if (resp === null) {
    const loading = document.createElement('div');
    loading.className = 'wp-empty';
    loading.textContent = copy.loading;
    body.appendChild(loading);
  } else if (resp.status === 'origin_matches') {
    const items = resp.candidates ?? [];
    if (items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'wp-empty';
      empty.textContent = copy.noMatches;
      body.appendChild(empty);
    } else {
      for (const item of items) {
        const row = document.createElement('div');
        row.className = 'wp-row';

        const fillBtn = document.createElement('button');
        fillBtn.type = 'button';
        fillBtn.className = 'wp-item';

        const meta = document.createElement('div');
        meta.className = 'wp-item-meta';

        const titleEl = document.createElement('span');
        titleEl.className = 'wp-item-title';
        titleEl.textContent = item.title;
        meta.appendChild(titleEl);

        if (item.username) {
          const userEl = document.createElement('span');
          userEl.className = 'wp-item-sub';
          userEl.textContent = item.username;
          meta.appendChild(userEl);
        }

        const tag = document.createElement('span');
        tag.className = 'wp-fill-tag';
        tag.textContent = copy.fill;

        fillBtn.append(meta, tag);
        let filling = false;
        fillBtn.addEventListener('click', (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          if (!ev.isTrusted || filling) {
            return;
          }
          filling = true;
          void sendBg({ type: 'inline_fill', entryId: item.entry_id }).then((fillRes) => {
            filling = false;
            if (fillRes.status === 'fill_credential') {
              applyFillToPage(fillRes, target.formKey, target.input, target.role);
              closePopover();
            } else if (fillRes.status === 'locked') {
              void sendBg({ type: 'inline_unlock' });
              renderPopoverContent(fillRes, target);
              startUnlockPolling(target, item.entry_id);
            } else {
              renderPopoverContent(fillRes, target);
            }
          });
        });

        row.appendChild(fillBtn);

        if (item.has_totp) {
          const totpBtn = document.createElement('button');
          totpBtn.type = 'button';
          totpBtn.className = 'wp-totp-btn';
          totpBtn.textContent = copy.totp;
          totpBtn.addEventListener('click', (ev) => {
            ev.preventDefault();
            ev.stopPropagation();
            if (!ev.isTrusted) {
              return;
            }
            void sendBg({ type: 'inline_totp', entryId: item.entry_id }).then((totpRes) => {
              if (totpRes.status === 'totp_code' && totpRes.code) {
                if (target.role === 'totp') {
                  setReactSafeValue(target.input, totpRes.code);
                } else {
                  applyFillToPage({ totp: totpRes.code }, target.formKey);
                }
                void navigator.clipboard?.writeText(totpRes.code).catch(() => {});
                totpBtn.textContent = totpRes.code;
                window.setTimeout(() => closePopover(), 650);
              }
            });
          });
          row.appendChild(totpBtn);
        }

        body.appendChild(row);
      }
    }
  } else {
    const empty = document.createElement('div');
    empty.className = 'wp-empty';
    const msg = document.createElement('span');
    msg.textContent =
      resp.status === 'locked'
        ? copy.lockedHint
        : resp.message || copy.disconnectedHint;
    const actions = document.createElement('div');
    actions.className = 'wp-actions';
    if (resp.status === 'locked') {
      const unlockBtn = document.createElement('button');
      unlockBtn.type = 'button';
      unlockBtn.className = 'wp-unlock';
      unlockBtn.textContent = copy.unlockAction;
      unlockBtn.addEventListener('click', (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        if (!ev.isTrusted) {
          return;
        }
        void sendBg({ type: 'inline_unlock' });
        startUnlockPolling(target);
      });
      actions.appendChild(unlockBtn);
    }
    const retryBtn = document.createElement('button');
    retryBtn.type = 'button';
    retryBtn.className = 'wp-retry';
    retryBtn.textContent = copy.retry;
    retryBtn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (!ev.isTrusted) {
        return;
      }
      void openPopoverFor(target, resp.status !== 'locked');
    });
    actions.appendChild(retryBtn);
    empty.append(msg, actions);
    body.appendChild(empty);
  }

  popoverEl.append(head, body);
  positionPopover();
}

async function openPopoverFor(target: AttachedTrigger, promptUnlock = true): Promise<void> {
  ensureOverlay();
  stopUnlockPolling();
  popoverSeq += 1;
  const currentSeq = popoverSeq;
  if (activeTarget && activeTarget !== target) {
    activeTarget.button.classList.remove('active');
  }
  activeTarget = target;
  target.button.classList.add('active');

  const resp = await sendBg({ type: 'inline_query', promptUnlock });
  if (currentSeq !== popoverSeq || activeTarget !== target) {
    return;
  }
  if (await tryAutoFillOriginResponse(resp, target)) {
    return;
  }
  if (currentSeq !== popoverSeq || activeTarget !== target) {
    return;
  }
  ensurePopoverEl();
  renderPopoverContent(resp, target);
  if (resp.status === 'locked') {
    startUnlockPolling(target);
  }
}

function scanAndSyncTriggers(): void {
  if (!extractSafeOrigin(window.location.href)) {
    return;
  }
  const descriptors = collectDomDescriptors();
  const targets = detectAutofillTargets(descriptors);
  const activeInputs = new Set<HTMLInputElement>();

  if (targets.length > 0) {
    ensureOverlay();
  }

  for (const target of targets) {
    const input = target.input.element;
    activeInputs.add(input);
    const existing = attached.get(input);
    if (existing) {
      existing.role = target.role;
      existing.formKey = target.formKey;
      positionTrigger(existing);
      continue;
    }
    if (!triggersLayer) {
      continue;
    }
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'wp-trigger';
    btn.setAttribute('aria-label', copy.buttonAria);
    btn.title = copy.buttonAria;
    btn.appendChild(createShieldIcon());

    const entry: AttachedTrigger = {
      input,
      role: target.role,
      formKey: target.formKey,
      button: btn
    };

    btn.addEventListener('mousedown', (ev) => {
      ev.preventDefault();
    });
    btn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (!ev.isTrusted) {
        return;
      }
      if (activeTarget === entry && popoverEl) {
        closePopover();
      } else {
        void openPopoverFor(entry);
      }
    });

    triggersLayer.appendChild(btn);
    attached.set(input, entry);
    positionTrigger(entry);
  }

  for (const [input, entry] of attached.entries()) {
    if (!activeInputs.has(input)) {
      if (activeTarget === entry) {
        closePopover();
      }
      entry.button.remove();
      attached.delete(input);
    }
  }
  positionPopover();
}

function scheduleScan(): void {
  if (scanTimer !== null) {
    window.clearTimeout(scanTimer);
  }
  scanTimer = window.setTimeout(() => {
    scanTimer = null;
    scanAndSyncTriggers();
  }, 120);
}

function scheduleReposition(): void {
  if (repositionScheduled) {
    return;
  }
  repositionScheduled = true;
  window.requestAnimationFrame(() => {
    repositionScheduled = false;
    for (const entry of attached.values()) {
      positionTrigger(entry);
    }
    positionPopover();
  });
}

if (extractSafeOrigin(window.location.href)) {
  scanAndSyncTriggers();

  const observer = new MutationObserver(() => scheduleScan());
  if (document.documentElement) {
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['type', 'style', 'class', 'hidden', 'disabled', 'readonly']
    });
  }

  window.addEventListener('scroll', scheduleReposition, true);
  window.addEventListener('resize', scheduleReposition, true);
  document.addEventListener('focusin', scheduleScan, true);
  document.addEventListener(
    'pointerdown',
    (ev) => {
      if (!popoverEl) {
        return;
      }
      const clickedOverlay = isClickInsideOverlayHost(
        overlayHost,
        ev.target,
        ev.composedPath()
      );
      if (!clickedOverlay) {
        closePopover();
      }
    },
    true
  );
  document.addEventListener(
    'keydown',
    (ev) => {
      if (ev.key === 'Escape' && popoverEl) {
        closePopover();
      }
    },
    true
  );
}

chrome.runtime.onMessage.addListener((msg: FillCommand, _sender, sendResponse) => {
  if (msg.type !== 'wire_pass_apply_fill') {
    return false;
  }
  if (window.location.origin !== msg.origin) {
    sendResponse({ ok: false, reason: 'origin_mismatch' });
    return false;
  }
  const filled = applyFillToPage(msg);
  closePopover();
  sendResponse({ ok: true, filled });
  return false;
});
