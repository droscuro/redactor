import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { bundleEntry } from './bundle.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

export function buildSingleFile() {
  const htmlTemplate = fs.readFileSync(path.join(repoRoot, 'src/ui/index.html'), 'utf8');
  const css = fs.readFileSync(path.join(repoRoot, 'src/ui/styles.css'), 'utf8').replace(/<\/style/gi, '<\\/style');
  const js = bundleEntry('src/ui/app.js').replace(/<\/script/gi, '<\\/script');

  const offlineCsp = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; object-src \'none\'; base-uri \'none\'; form-action \'none\';">';

  // Use callback replacements so JS/CSS containing $$, $', or $& are never corrupted by String.replace
  const finalHtml = htmlTemplate
    .replace('<!-- CSP_META -->', () => offlineCsp)
    .replace('<!-- STYLES_SLOT -->', () => `<style>\n${css.trim()}\n  </style>`)
    .replace('<!-- SCRIPT_SLOT -->', () => `<script>\n${js.trim()}\n  </script>`);

  const distDir = path.join(repoRoot, 'dist');
  fs.mkdirSync(distDir, { recursive: true });
  const outPath = path.join(distDir, 'homelab-redactor.html');
  fs.writeFileSync(outPath, finalHtml, 'utf8');

  const sha256 = crypto.createHash('sha256').update(finalHtml, 'utf8').digest('hex');
  return { outPath, bytes: Buffer.byteLength(finalHtml, 'utf8'), sha256 };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const res = buildSingleFile();
  console.log(`Built ${path.relative(repoRoot, res.outPath)} (${(res.bytes / 1024).toFixed(1)} KB, sha256:${res.sha256.slice(0, 16)}...)`);
}
