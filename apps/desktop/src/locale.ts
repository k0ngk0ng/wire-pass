export type AppLocale = 'en' | 'zh';
export type LanguagePref = 'system' | 'en' | 'zh';

export function normalizeLanguagePref(raw: string | undefined | null): LanguagePref {
  const value = (raw ?? '').trim().toLowerCase();
  if (value === 'zh' || value === 'zh-cn' || value === 'zh-hans' || value === 'zh-hant') {
    return 'zh';
  }
  if (value === 'en' || value === 'en-us' || value === 'en-gb') {
    return 'en';
  }
  return 'system';
}

function isChineseTag(tag: string | undefined): boolean {
  const value = (tag ?? '').trim().toLowerCase();
  return value === 'zh' || value.startsWith('zh-') || value.startsWith('zh_');
}

export function resolveLocale(
  pref: LanguagePref,
  systemLocales: readonly string[]
): AppLocale {
  if (pref === 'zh') {
    return 'zh';
  }
  if (pref === 'en') {
    return 'en';
  }
  const primary = systemLocales[0];
  return isChineseTag(primary) ? 'zh' : 'en';
}

export function pickText(locale: AppLocale, zh: string, en: string): string {
  return locale === 'zh' ? zh : en;
}
