import { build } from "esbuild";
import { copyFile, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL(".", import.meta.url));
const file = (path) => new URL(path, import.meta.url);
await mkdir(file("dist/"), { recursive: true });
await build({
  absWorkingDir: root,
  entryPoints: ["src/app.js"],
  bundle: true,
  minify: true,
  format: "esm",
  platform: "browser",
  target: ["safari16", "chrome109"],
  outfile: "dist/app.js",
  legalComments: "eof"
});
await Promise.all([
  copyFile(file("src/index.html"), file("dist/index.html")),
  copyFile(file("node_modules/@aurigax-ai/ghostty-web/ghostty-vt.wasm"), file("dist/ghostty-vt.wasm")),
  copyFile(file("node_modules/@aurigax-ai/ghostty-web/LICENSE"), file("dist/LICENSE-ghostty-web.txt")),
  copyFile(file("LICENSE-ghostty.txt"), file("dist/LICENSE-ghostty.txt"))
]);
