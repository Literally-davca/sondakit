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

export function t(key: TranslationKey): string {
  return dictionaries[activeLocale][key] ?? key;
}

export { type TranslationKey };
