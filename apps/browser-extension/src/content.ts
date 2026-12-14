import { findLoginInputs, LoginInputDescriptor } from './core';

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

function isElementVisible(el: HTMLInputElement): boolean {
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}

function setReactSafeValue(input: HTMLInputElement, value: string): void {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
  if (descriptor?.set) {
    descriptor.set.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
}

chrome.runtime.onMessage.addListener((msg: FillCommand, _sender, sendResponse) => {
  if (msg.type !== 'wire_pass_apply_fill') {
    return false;
  }
  if (window.location.origin !== msg.origin) {
    sendResponse({ ok: false, reason: 'origin_mismatch' });
    return false;
  }

  const allInputs = Array.from(document.querySelectorAll('input'));
  const descriptors: DomInputDescriptor[] = allInputs.map((el) => ({
    element: el,
    type: el.type || 'text',
    name: el.name || el.id || '',
    autocomplete: el.autocomplete || '',
    visible: isElementVisible(el)
  }));

  const matched = findLoginInputs(descriptors);
  let filled = 0;

  if (matched.username && typeof msg.username === 'string' && msg.username.length > 0) {
    setReactSafeValue(matched.username.element, msg.username);
    filled += 1;
  }
  if (matched.password && typeof msg.password === 'string' && msg.password.length > 0) {
    setReactSafeValue(matched.password.element, msg.password);
    filled += 1;
  }
  if (matched.totp && typeof msg.totp === 'string' && msg.totp.length > 0) {
    setReactSafeValue(matched.totp.element, msg.totp);
    filled += 1;
  }

  sendResponse({ ok: true, filled });
  return false;
});
