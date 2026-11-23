/**
 * PR-009 A0 test/runtime helper: resolve extensionless relative imports to .ts/.js
 * so existing product modules (honey.ts importing "./native") can load under
 * node --experimental-strip-types. Not a general bundler; not an identity tool.
 */
import { existsSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

function isFile(p) {
  try {
    return existsSync(p) && statSync(p).isFile();
  } catch {
    return false;
  }
}

export async function resolve(specifier, context, nextResolve) {
  if ((specifier.startsWith("./") || specifier.startsWith("../")) && context.parentURL) {
    const parent = fileURLToPath(context.parentURL);
    const raw = join(dirname(parent), specifier);
    if (isFile(raw)) return nextResolve(pathToFileURL(raw).href, context);
    if (!/\.[A-Za-z0-9]+$/.test(specifier)) {
      for (const ext of [".ts", ".js", ".mjs"]) {
        const cand = raw + ext;
        if (isFile(cand)) return nextResolve(pathToFileURL(cand).href, context);
      }
    }
  }
  return nextResolve(specifier, context);
}
