// Must come first: typescript-eslint needs the TypeScript 6 API (see the file).
import "./scripts/eslint-typescript6.mjs";
import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/", "coverage/", "target/", "src-tauri/", "crates/", "tools/", "third_party/", "fuzz/", "e2e/node_modules/"] },
  js.configs.recommended,
  tseslint.configs.recommended,
  {
    rules: {
      // `const { [id]: _, ...rest } = map` drops one key on purpose.
      "@typescript-eslint/no-unused-vars": ["error", { ignoreRestSiblings: true }],
    },
  },
  {
    files: ["src/**/*.{ts,tsx}"],
    extends: [reactHooks.configs.flat.recommended],
    languageOptions: { globals: globals.browser },
    rules: {
      // React Compiler rules. RAK does not use the compiler, and the code relies on what
      // they flag by design: refs that hold the latest callback or value and are read while
      // rendering, effects that reset state when the vault locks or a prop changes, and
      // performance.now() for the RDP/VNC frame statistics.
      "react-hooks/refs": "off",
      "react-hooks/set-state-in-effect": "off",
      "react-hooks/purity": "off",
    },
  },
  {
    files: ["scripts/**/*.mjs", "e2e/**/*.mjs", "vite.config.ts", "eslint.config.js"],
    languageOptions: { globals: globals.node },
  },
);
