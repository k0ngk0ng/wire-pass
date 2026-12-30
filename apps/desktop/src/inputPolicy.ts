export interface SpellcheckTarget {
  tagName?: string;
  isContentEditable?: boolean;
  spellcheck?: boolean;
  setAttribute?: (name: string, value: string) => void;
}

export function disableElementSpellcheck(target: EventTarget | SpellcheckTarget | null): void {
  if (!target || typeof target !== 'object') {
    return;
  }
  const el = target as SpellcheckTarget;
  const tag = el.tagName?.toUpperCase();
  if (tag !== 'INPUT' && tag !== 'TEXTAREA' && !el.isContentEditable) {
    return;
  }
  el.spellcheck = false;
  if (typeof el.setAttribute === 'function') {
    el.setAttribute('spellcheck', 'false');
    el.setAttribute('autocorrect', 'off');
    el.setAttribute('autocapitalize', 'off');
  }
}

export function installGlobalNoSpellcheck(): void {
  if (typeof document === 'undefined') {
    return;
  }
  document.documentElement.spellcheck = false;
  if (document.body) {
    document.body.spellcheck = false;
  }
  document.addEventListener(
    'focusin',
    (ev) => {
      disableElementSpellcheck(ev.target);
    },
    true
  );
}
