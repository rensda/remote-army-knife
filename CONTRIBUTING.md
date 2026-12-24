# Contributing to RAK

Thank you for helping with RAK – Remote Army Knife. RAK is a one-person project; bug reports,
ideas and pull requests are welcome, and answers come on a best-effort basis.

**Security problems are not issues.** Report them privately as described in
[SECURITY.md](SECURITY.md).

## Build and test

Requirements and commands for Windows and macOS: [docs/dev/building.md](docs/dev/building.md).
In short:

```sh
npm install
npm run dev     # run the app
npm run format  # cargo fmt and Prettier, writes the files
npm run lint    # ESLint and prettier --check
npm run check   # everything CI runs, see below
```

`npm run check` first checks the entries of the npm lock files (`scripts/check-lockfiles.mjs`) and that
`Cargo.lock` is complete, then runs `cargo fmt --all --check`, `npm run lint` and clippy with `-D
warnings`, all Rust tests, the fuzz smoke test, the updater tests, `cargo deny`, `cargo audit`, `npm
audit`, the Vitest tests, the TypeScript type check and the script tests (`npm run test:scripts`,
which also checks the workflow files). CI runs it on every pull request on Windows x64, Windows
ARM64, macOS and Linux. Run it before you open a pull request;
a pull request is merged only when it is green.

## Commits

Conventional commits, short and in English, as in `git log`:

```
feat(ping): ICMP/TCP mode state machine
fix(vault): lock file never written through a link, its content checked
docs: plan 19, lock freshness
chore: version 1.7.4, release notes
chore(deps): Bump the minor-and-patch group with 4 updates
test(telnet): wait for the server in quiet_server_still_works
```

- Types: `feat`, `fix`, `docs`, `test`, `chore`; the scope in parentheses is the area (`vault`,
  `ssh`, `rdp`, `ping`, `release`, `deps`, …).
- The subject says what changed, in lower case and without a full stop. Use the body for why.
- One logical change per commit.
- A change users notice gets a line in `CHANGELOG.md` under `## Unreleased` (sections such as
  `### New`, `### Fixes`, `### Security`). The maintainer turns it into the release notes.

## Rules

- **Translations:** every UI text goes into all five locales (`src/locales/en.json`, `de.json`,
  `fr.json`, `es.json`, `it.json`) in the same commit. German uses the formal "Sie". Then run
  `npm run translations`. Details: [docs/dev/translations.md](docs/dev/translations.md).
- **Architecture diagram:** the README shows `docs/architecture/architecture.png`, rendered from
  `docs/architecture/architecture.drawio`. When a change adds, removes or renames a component the
  diagram shows (a protocol module under `src-tauri/src/`, a tab under `src/tabs/`, a crate under
  `crates/` or `tools/`, a service such as update or vault handling, or an external system RAK
  talks to), update the `.drawio` file in the same pull request and render the PNG with
  `node scripts/render-architecture.mjs`. Look at the PNG before committing: no line may cross a
  box.
- **Docs:** user-facing behaviour is described in [`docs/user/`](docs/user/README.md), building
  and releasing in [`docs/dev/`](docs/dev/README.md). Name UI elements by their English label from
  `en.json`.
- **Formatting and lint:** Rust follows `rustfmt.toml`, TypeScript, CSS and the scripts follow
  `.prettierrc.json`; `npm run format` applies both. ESLint (`eslint.config.js`) runs with
  `--max-warnings=0`. Production Rust code has no bare `unwrap()` (clippy denies it outside
  tests): handle the error, or use `expect("why it cannot fail")`. Mass reformatting commits go
  into `.git-blame-ignore-revs`.
- **Secrets:** the vault is the only place where secrets are stored. Never log, print or write a
  password, key or passphrase anywhere else; `src-tauri/tests/secrets_on_disk.rs` checks this.
- **Lock files:** commit them together with the change that needs them. npm packages come only from
  the npm registry, under their own name, and only when a `package.json` leads to them; a new `npm:`
  alias, or an optional peer dependency that npm adds to the file, goes into
  `scripts/check-lockfiles.mjs`. Let npm write the file: CI compares its entries with the installed
  packages.
- **Workflows:** files in `.github/workflows/` pin actions to full commit SHAs, ask for the least
  permissions, run only on `push`, `pull_request`, `workflow_dispatch` and `schedule`, and are
  plain ASCII block YAML (`npm run check:workflows`).
- **Dependencies:** Dependabot's pull requests are merged by hand. Update the `ironrdp-*`
  crates, `sspi` and `picky-krb` together: they share types (see `src-tauri/Cargo.toml`).

## Issues

Use the issue templates for bugs and feature requests. Please leave out real host names,
addresses, user names and anything from your vault.

## Licence

RAK is licensed under either of the Apache License, Version 2.0 or the MIT license, at your option.
Unless you say otherwise, any contribution you submit is licensed the same way, without any
additional terms or conditions.
