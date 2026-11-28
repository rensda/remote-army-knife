import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import en from "../locales/en.json";
import de from "../locales/de.json";
import fr from "../locales/fr.json";
import es from "../locales/es.json";
import it from "../locales/it.json";

export const LANGUAGES = ["en", "de", "fr", "es", "it"] as const;
export type Language = (typeof LANGUAGES)[number];

export const LANGUAGE_NAMES: Record<Language, string> = {
  en: "English",
  de: "Deutsch",
  fr: "Français",
  es: "Español",
  it: "Italiano",
};

function supported(l: string | null | undefined): Language | null {
  const short = (l ?? "").slice(0, 2).toLowerCase();
  return (LANGUAGES as readonly string[]).includes(short) ? (short as Language) : null;
}

/** Saved choice wins, then the OS/browser language, then English. */
export function detectLanguage(navigatorLang: string, saved: string | null): Language {
  return supported(saved) ?? supported(navigatorLang) ?? "en";
}

export function initI18n(language: Language) {
  return i18n.use(initReactI18next).init({
    resources: {
      en: { translation: en },
      de: { translation: de },
      fr: { translation: fr },
      es: { translation: es },
      it: { translation: it },
    },
    lng: language,
    fallbackLng: "en",
    interpolation: { escapeValue: false }, // React escapes already
    returnNull: false,
  });
}

/** Translation key for a core error code. */
export function errorKey(code: string): string {
  return `errors.${code}`;
}

export default i18n;
