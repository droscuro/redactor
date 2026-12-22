import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

import { buildSingleFile } from '../scripts/build-singlefile.mjs';
import { buildPages } from '../scripts/build-pages.mjs';
import { nodeXmlImpl } from './helpers/node-xml-dom.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

describe('Zero-Dependency Single-File & GitHub Pages Builds', () => {
  it('builds dist/homelab-redactor.html with strict offline CSP, zero external refs, and working bundled engine', () => {
    const res = buildSingleFile();
    assert.ok(fs.existsSync(res.outPath));
    assert.ok(res.bytes > 10_000);

    const html = fs.readFileSync(res.outPath, 'utf8');

    // Verify strict offline CSP including object-src, base-uri, and form-action 'none'
    assert.ok(
      html.includes(`content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'none';"`),
      'Single-file HTML must declare strict default-src none CSP with base-uri and form-action restrictions'
    );

    // Verify zero external scripts, stylesheets, or fonts
    assert.ok(!/<script[^>]+src=/i.test(html), 'Single-file HTML must not reference external scripts');
    assert.ok(!/<link[^>]+href=/i.test(html), 'Single-file HTML must not reference external stylesheets');
    assert.ok(!/cdn\.|unpkg\.com|jsdelivr\.net|googleapis\.com|gstatic\.com/i.test(html), 'No CDN domains allowed');

    // Verify zero innerHTML usage and zero leaked personal sample data
    assert.ok(!html.includes('.innerHTML'), 'UI must not use innerHTML');
    assert.ok(!html.includes('2a02:9141:'), 'No real ISP IPv6 prefix in built bundle');
    assert.ok(!html.includes('Atlantic/Canary'), 'No personal timezone in built bundle');

    // Extract bundled script and execute in a clean VM sandbox to verify runtime parity
    const scriptMatch = html.match(/<script>\n([\s\S]*?)\n\s*<\/script>/);
    assert.ok(scriptMatch, 'Bundled <script> block not found');

    const sandbox = {
      window: {},
      DOMParser: nodeXmlImpl.DOMParser,
      XMLSerializer: nodeXmlImpl.XMLSerializer,
      console,
      URL,
      Set,
      Map,
      Int32Array
    };
    sandbox.globalThis = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(scriptMatch[1], sandbox, { filename: 'homelab-redactor.html' });

    assert.ok(sandbox.window.__redactEngine, 'Bundled script must expose window.__redactEngine');
    const engine = sandbox.window.__redactEngine;

    const yamlRes = engine.redactContent('environment: { DB_PASS: "bundleSecret123", PORT: 5432 }');
    assert.ok(!yamlRes.output.includes('bundleSecret123'));
    assert.ok(yamlRes.output.includes('DB_PASS: "<REDACTED>"'));
    assert.ok(yamlRes.output.includes('PORT: 5432'));

    const xmlRes = engine.redactContent('<?xml version="1.0"?><opnsense><!-- smtp_pass=xmlBundled99 --><wan_ipv6>2001:db8:85a3::1</wan_ipv6></opnsense>', { publicIps: true });
    assert.ok(!xmlRes.output.includes('xmlBundled99'));
    assert.ok(!xmlRes.output.includes('2001:db8:85a3::1'));
    assert.ok(xmlRes.output.includes('[REDACTED]'));
    assert.ok(xmlRes.output.includes('[REDACTED_IPV6]'));

    // Ensure String.replace never corrupted $$ sequences (e.g. Traefik $$2y$$ bcrypt regex/sample)
    assert.ok(html.includes('$$2y$$'), 'Double-dollar sequences must survive single-file bundling verbatim');
    const traefikRes = engine.redactContent('label: "admin:$$2y$$10$$abcdefghijklmnopqrstuv1234567890123456789012345678901"');
    assert.ok(traefikRes.output.includes('<REDACTED_HASH>'));

    // Verify shell secret-file redaction with bash -c escaped quotes survives single-file bundling
    const shellRes = engine.redactContent(`printf "%s\\n" '\\''BundledShellSecret99!'\\'' > /etc/restic-b2/b2.pass`);
    assert.ok(!shellRes.output.includes('BundledShellSecret99!'));
    assert.equal(shellRes.output, `printf "%s\\n" '\\''<REDACTED>'\\'' > /etc/restic-b2/b2.pass`);
  });

  it('builds dist/pages/ with strict default-src self CSP and zero unsafe-inline or inline HTML styles', () => {
    const res = buildPages();
    const indexHtml = fs.readFileSync(path.join(res.pagesDir, 'index.html'), 'utf8');
    const appCss = fs.readFileSync(path.join(res.pagesDir, 'app.css'), 'utf8');
    const appJs = fs.readFileSync(path.join(res.pagesDir, 'app.js'), 'utf8');

    assert.ok(fs.existsSync(path.join(res.pagesDir, '.nojekyll')));
    assert.ok(
      indexHtml.includes(`default-src 'self'; script-src 'self'; style-src 'self';`),
      'GitHub Pages build must use strict self-only CSP'
    );
    assert.ok(!indexHtml.includes('unsafe-inline'), 'GitHub Pages HTML must not allow unsafe-inline');
    assert.ok(!/\sstyle\s*=/i.test(indexHtml), 'GitHub Pages HTML must not contain inline style="..." attributes');
    assert.ok(!/\son[a-z]+\s*=/i.test(indexHtml), 'GitHub Pages HTML must not contain inline event handlers');
    assert.ok(indexHtml.includes('<link rel="stylesheet" href="app.css">'));
    assert.ok(indexHtml.includes('<script src="app.js" defer></script>'));
    assert.ok(appCss.length > 1000);
    assert.ok(appJs.length > 5000);

    // Ensure app.js compiles cleanly as valid JS syntax
    assert.doesNotThrow(() => new vm.Script(appJs, { filename: 'dist/pages/app.js' }));
  });

  it('keeps all app.js DOM IDs and EN/ES i18n dictionary keys in sync with index.html', async () => {
    const html = fs.readFileSync(path.join(repoRoot, 'src/ui/index.html'), 'utf8');
    const app = fs.readFileSync(path.join(repoRoot, 'src/ui/app.js'), 'utf8');
    const { DICTIONARY } = await import('../src/ui/i18n.js');

    const htmlIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
    const jsIds = [...new Set([...app.matchAll(/\bel\('([^']+)'\)/g)].map((m) => m[1]))];
    const missingIds = jsIds.filter((id) => !htmlIds.has(id));
    assert.deepEqual(missingIds, [], `Missing DOM IDs in index.html: ${missingIds.join(', ')}`);

    const i18nKeys = [...new Set([...html.matchAll(/data-i18n(?:-placeholder)?="([^"]+)"/g)].map((m) => m[1]))];
    for (const lang of ['en', 'es']) {
      const missingKeys = i18nKeys.filter((k) => typeof DICTIONARY[lang][k] !== 'string');
      assert.deepEqual(missingKeys, [], `Missing "${lang}" i18n keys: ${missingKeys.join(', ')}`);
    }

    // Ensure every key in EN exists in ES and vice versa
    const enKeys = Object.keys(DICTIONARY.en).sort();
    const esKeys = Object.keys(DICTIONARY.es).sort();
    assert.deepEqual(esKeys, enKeys, 'EN and ES dictionaries must have identical key sets');
  });
});
