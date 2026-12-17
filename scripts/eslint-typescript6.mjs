// typescript-eslint parses with the TypeScript compiler API, which TypeScript 7 (the native
// compiler this project builds with) no longer ships. Its packages (and ts-api-utils) get TypeScript 6
// (@typescript/typescript6, the same API) instead; everything else keeps TypeScript 7.
// Imported first by eslint.config.js, so it holds for every way ESLint is started.
import { registerHooks } from "node:module";

registerHooks({
  resolve(specifier, context, nextResolve) {
    const fromTsEslint = /[\\/]node_modules[\\/](@typescript-eslint|typescript-eslint|ts-api-utils)[\\/]/.test(context.parentURL ?? "");
    if (fromTsEslint && (specifier === "typescript" || specifier.startsWith("typescript/"))) {
      return nextResolve(specifier.replace(/^typescript/, "@typescript/typescript6"), context);
    }
    return nextResolve(specifier, context);
  },
});
