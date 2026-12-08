// Rewrites @1password/sdk-core (Node build) into an ES module that Workers can load.
// Workers cannot compile WASM from bytes at runtime, so the .wasm is imported as a
// pre-compiled WebAssembly.Module instead of fs.readFileSync + new WebAssembly.Module.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const corePath = require.resolve("@1password/sdk-core");
const src = readFileSync(corePath, "utf8");

const loader = /const path = require\('path'\)[\s\S]*?const wasmModule = new WebAssembly\.Module\(bytes\);/;
if (!loader.test(src)) throw new Error("sdk-core loader block not found; SDK layout changed");

const body = src
  .replace("const { TextDecoder, TextEncoder } = require(`util`);", "")
  .replace(loader, "const wasmModule = __wasmModule;");

const names = [...src.matchAll(/^module\.exports\.([A-Za-z0-9_]+) = /gm)].map((m) => m[1]);
const out = `import __wasmModule from "./core_bg.wasm";
const module = { exports: {} };
let imports = {};
imports["__wbindgen_placeholder__"] = module.exports;
${body.replace(/^let imports = \{\};\s*\nimports\['__wbindgen_placeholder__'\] = module\.exports;/m, "")}
export const { ${[...new Set(names)].filter((n) => !n.startsWith("__wbg") && !n.startsWith("__wbindgen")).join(", ")} } = module.exports;
`;
// fileURLToPath, not URL.pathname: the latter yields "/D:/..." on Windows and keeps %20 escapes.
const outDir = fileURLToPath(new URL("../src/onepassword/vendor/", import.meta.url));
mkdirSync(outDir, { recursive: true });
// Write only when the content differs: wrangler watches src/ and re-runs this script on every
// change there, so rewriting identical files would restart the build in a loop.
const same = (file, data) => existsSync(file) && readFileSync(file).equals(Buffer.from(data));
const wasm = readFileSync(join(dirname(corePath), "core_bg.wasm"));
const targets = [
  [join(outDir, "core.mjs"), out],
  [join(outDir, "core_bg.wasm"), wasm],
];
const stale = targets.filter(([file, data]) => !same(file, data));
for (const [file, data] of stale) writeFileSync(file, data);
console.log(stale.length ? `1Password SDK shim written to ${outDir} (${names.length} exports)` : "1Password SDK shim is up to date");
