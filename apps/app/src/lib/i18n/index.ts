import { en, type TranslationKey } from './en';

export type Locale = 'en';

const dictionaries: Record<Locale, Record<TranslationKey, string>> = {
  en,
};

let activeLocale: Locale = 'en';

export function getLocale(): Locale {
  return activeLocale;
}

export function setLocale(locale: Locale): void {
  activeLocale = locale;
}

export function t(
  key: TranslationKey,
  params?: Record<string, string | number>,
): string {
  let text = dictionaries[activeLocale][key] ?? key;
  if (params) {
    for (const [name, value] of Object.entries(params)) {
      text = text.replaceAll(`{${name}}`, String(value));
    }
  }
  return text;
}

export { type TranslationKey };
