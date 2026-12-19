import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  type AppLocale,
  type LanguagePref,
  normalizeLanguagePref,
  pickText,
  resolveLocale
} from './locale';

const STORAGE_KEY = 'wirepass.language';

export interface I18nContextValue {
  locale: AppLocale;
  pref: LanguagePref;
  setPref: (next: LanguagePref) => void;
  t: (zh: string, en: string) => string;
}

function detectBrowserLocales(): string[] {
  if (typeof navigator === 'undefined') {
    return [];
  }
  if (Array.isArray(navigator.languages) && navigator.languages.length > 0) {
    return [...navigator.languages];
  }
  return navigator.language ? [navigator.language] : [];
}

function readQueryLanguage(): LanguagePref | null {
  if (typeof window === 'undefined') {
    return null;
  }
  const raw = new URLSearchParams(window.location.search).get('lang');
  if (!raw) {
    return null;
  }
  const normalized = normalizeLanguagePref(raw);
  return normalized === 'system' && raw.trim().toLowerCase() !== 'system' ? null : normalized;
}

function readStoredPref(): LanguagePref {
  if (typeof window === 'undefined') {
    return 'system';
  }
  try {
    return normalizeLanguagePref(window.localStorage.getItem(STORAGE_KEY));
  } catch {
    return 'system';
  }
}

const I18nContext = createContext<I18nContextValue>({
  locale: 'en',
  pref: 'system',
  setPref: () => {},
  t: (_zh, en) => en
});

export function I18nProvider({
  initialPref,
  systemLocale,
  children
}: {
  initialPref?: LanguagePref;
  systemLocale?: string;
  children: React.ReactNode;
}) {
  const queryOverride = useMemo(() => readQueryLanguage(), []);
  const [pref, setPrefState] = useState<LanguagePref>(() => {
    if (queryOverride) {
      return queryOverride;
    }
    if (initialPref) {
      return normalizeLanguagePref(initialPref);
    }
    return readStoredPref();
  });

  useEffect(() => {
    if (!queryOverride && initialPref) {
      setPrefState(normalizeLanguagePref(initialPref));
    }
  }, [initialPref, queryOverride]);

  const locales = useMemo(() => {
    const browserLocales = detectBrowserLocales();
    if (systemLocale && systemLocale.trim().length > 0) {
      return [systemLocale, ...browserLocales];
    }
    return browserLocales;
  }, [systemLocale]);

  const locale = useMemo(() => resolveLocale(pref, locales), [pref, locales]);

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = locale === 'zh' ? 'zh-CN' : 'en';
    }
  }, [locale]);

  const setPref = useCallback((next: LanguagePref) => {
    const clean = normalizeLanguagePref(next);
    setPrefState(clean);
    if (typeof window !== 'undefined') {
      try {
        window.localStorage.setItem(STORAGE_KEY, clean);
      } catch {
        return;
      }
    }
  }, []);

  const t = useCallback((zh: string, en: string) => pickText(locale, zh, en), [locale]);

  const value = useMemo(
    () => ({ locale, pref, setPref, t }),
    [locale, pref, setPref, t]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
