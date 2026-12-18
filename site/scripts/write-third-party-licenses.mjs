// postbuild: ship the upstream notices for third-party code that `astro build` copies into dist/
// (Pagefind runtime, Starlight, Astro, Tailwind and Expressive Code output). Copied verbatim from node_modules.
import { copyFileSync, readFileSync, writeFileSync } from "node:fs";

const modules = new URL("../node_modules/", import.meta.url);
const dist = new URL("../dist/", import.meta.url);

// [package, license file inside the package]
const NOTICES = [
  ["pagefind", "LICENSE/LICENSE"],
  ["pagefind", "LICENSE/LICENSE-vscode-ripgrep"],
  ["@astrojs/starlight", "LICENSE"],
  ["astro", "LICENSE"],
  ["tailwindcss", "LICENSE"],
  ["astro-expressive-code", "LICENSE"],
  ["@expressive-code/core", "LICENSE"],
  ["@expressive-code/plugin-frames", "LICENSE"],
  ["@expressive-code/plugin-shiki", "LICENSE"],
  ["@expressive-code/plugin-text-markers", "LICENSE"],
];

// Identical notice texts are printed once, under every package that carries them.
const byText = new Map();
for (const [pkg, file] of NOTICES) {
  const { version } = JSON.parse(readFileSync(new URL(`${pkg}/package.json`, modules), "utf8"));
  const text = readFileSync(new URL(`${pkg}/${file}`, modules), "utf8").trim();
  byText.set(text, [...(byText.get(text) ?? []), `${pkg} ${version} (${file})`]);
}

const rule = "=".repeat(72);
const sections = [...byText].map(([text, labels]) => `${rule}\n${labels.join("\n")}\n${rule}\n\n${text}\n`);
writeFileSync(
  new URL("THIRD_PARTY_LICENSES.txt", dist),
  "Third-party notices for refdesk.dev\n\n" +
    "The built site includes code from the packages below. Each notice is reproduced verbatim.\n\n" +
    sections.join("\n"),
);
copyFileSync(new URL("pagefind/LICENSE/LICENSE", modules), new URL("pagefind/LICENSE", dist));
