# Notes for Claude Code

## Architecture diagram

`README.md` shows `docs/architecture/architecture.png`, rendered from
`docs/architecture/architecture.drawio`. Keep it current: when a change adds, removes or
renames a component the diagram shows (a protocol module under `src-tauri/src/`, a tab under
`src/tabs/`, a crate under `crates/` or `tools/`, a service such as update or vault handling,
or an external system RAK talks to), update the `.drawio` file in the same pull request and
render the PNG with `node scripts/render-architecture.mjs`. Look at the PNG before
committing: no line may cross a box.
