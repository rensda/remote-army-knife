# Translations

RAK speaks five languages: English (`en`), German (`de`), French (`fr`), Spanish (`es`) and
Italian (`it`). English is the reference.

## Where the texts are

- UI texts: `src/locales/en.json`, `de.json`, `fr.json`, `es.json`, `it.json`.
- The labels of the native macOS menu that Rust keeps itself (About, Hide, Quit, Edit, …):
  `labels()` in `src-tauri/src/mac_menu.rs`.
- The MSI installer is built in the same five languages (`en-US`, `de-DE`, `fr-FR`, `es-ES`,
  `it-IT`, see `bundle.windows.wix.language` in `src-tauri/tauri.conf.json`).

## Rules

- **Every text in all five languages.** A new or changed key goes into all five locale files in the
  same commit. `src/i18n/locales.test.ts` (part of `npm run check`) fails when a locale misses a
  key of `en.json`, has an empty string, or uses other `{{placeholders}}` than English. Every
  error code the core can return needs a text, too.
- **German uses the formal "Sie".** `src/locales/de.test.ts` refuses "du", "dein" and so on.
- The README, `docs/user/` and `docs/dev/` are in English. Name a UI element there by its English
  label from `en.json`.

## Review table

After changing texts, run

```sh
npm run translations
```

It writes [`docs/translations.html`](../translations.html): every key with its five translations
side by side, for review by native speakers. Commit it together with the locale files.
