import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

function toModuleId(absPath) {
  return path.relative(repoRoot, absPath).split(path.sep).join('/');
}

/**
 * Transforms an ES module written with standard relative imports/exports into
 * a scoped factory body compatible with our minimal zero-dependency runtime.
 */
function transformModule(code, absPath, resolveImport) {
  const exportedNames = [];
  let transformed = code;

  // 1. Transform re-exports: export { a, b as c } from './x.js';
  transformed = transformed.replace(
    /^\s*export\s*\{([\s\S]*?)\}\s*from\s*['"]([^'"]+)['"]\s*;?/gm,
    (_full, specifiers, relSpec) => {
      const targetId = resolveImport(absPath, relSpec);
      const assigns = specifiers
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => {
          const asMatch = s.match(/^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/);
          if (asMatch) return `exports.${asMatch[2]} = __reexp.${asMatch[1]};`;
          return `exports.${s} = __reexp.${s};`;
        });
      return `{ const __reexp = __require(${JSON.stringify(targetId)}); ${assigns.join(' ')} }`;
    }
  );

  // 2. Transform namespace imports: import * as ns from './x.js';
  transformed = transformed.replace(
    /^\s*import\s*\*\s*as\s+([A-Za-z_$][\w$]*)\s+from\s*['"]([^'"]+)['"]\s*;?/gm,
    (_full, nsName, relSpec) => {
      const targetId = resolveImport(absPath, relSpec);
      return `const ${nsName} = __require(${JSON.stringify(targetId)});`;
    }
  );

  // 3. Transform static named imports: import { a, b as c } from './x.js';
  transformed = transformed.replace(
    /^\s*import\s*\{([\s\S]*?)\}\s*from\s*['"]([^'"]+)['"]\s*;?/gm,
    (_full, specifiers, relSpec) => {
      const targetId = resolveImport(absPath, relSpec);
      const destructured = specifiers
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => {
          const asMatch = s.match(/^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/);
          return asMatch ? `${asMatch[1]}: ${asMatch[2]}` : s;
        })
        .join(', ');
      return `const { ${destructured} } = __require(${JSON.stringify(targetId)});`;
    }
  );

  // 4. Transform local export list: export { a, b as c };
  transformed = transformed.replace(
    /^\s*export\s*\{([\s\S]*?)\}\s*;?/gm,
    (_full, specifiers) => {
      const assigns = specifiers
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => {
          const asMatch = s.match(/^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/);
          if (asMatch) return `exports.${asMatch[2]} = ${asMatch[1]};`;
          return `exports.${s} = ${s};`;
        });
      return assigns.join('\n');
    }
  );

  // 5. Transform export function / const / let / var / class declarations
  transformed = transformed.replace(
    /^export\s+(async\s+)?function\s+([A-Za-z_$][\w$]*)/gm,
    (_full, asyncKw, name) => {
      exportedNames.push(name);
      return `${asyncKw || ''}function ${name}`;
    }
  );

  transformed = transformed.replace(
    /^export\s+(const|let|var|class)\s+([A-Za-z_$][\w$]*)/gm,
    (_full, decl, name) => {
      exportedNames.push(name);
      return `${decl} ${name}`;
    }
  );

  if (exportedNames.length > 0) {
    const tail = exportedNames.map((n) => `exports.${n} = ${n};`).join('\n');
    transformed = `${transformed.trimEnd()}\n\n${tail}\n`;
  }

  // Guardrail: fail loudly if any unsupported top-level ESM import/export declaration syntax remains
  const withoutBlockComments = transformed.replace(/\/\*[\s\S]*?\*\//g, '');
  const strayMatch = withoutBlockComments.match(
    /^(?:import\s+(?:[\w*{]|['"])|export\s+(?:default\b|const\b|let\b|var\b|function\b|async\s+function\b|class\b|\*|\{))[^\n]*/m
  );
  if (strayMatch) {
    throw new Error(`Unsupported ESM syntax in ${toModuleId(absPath)}: ${strayMatch[0]}`);
  }

  return transformed;
}

/**
 * Bundles an ES module entry point and all its local relative dependencies
 * into a single auditable, zero-dependency browser IIFE script.
 */
export function bundleEntry(entryRelativePath) {
  const entryAbs = path.resolve(repoRoot, entryRelativePath);
  const visited = new Set();
  const visiting = new Set();
  const ordered = [];

  function resolveImport(fromAbs, relSpec) {
    if (!relSpec.startsWith('./') && !relSpec.startsWith('../')) {
      throw new Error(`External import "${relSpec}" in ${toModuleId(fromAbs)} is forbidden (zero-dependency policy).`);
    }
    const targetAbs = path.resolve(path.dirname(fromAbs), relSpec);
    if (!fs.existsSync(targetAbs)) {
      throw new Error(`Cannot resolve "${relSpec}" from ${toModuleId(fromAbs)}.`);
    }
    visit(targetAbs);
    return toModuleId(targetAbs);
  }

  function visit(absPath) {
    const id = toModuleId(absPath);
    if (visited.has(id)) return;
    if (visiting.has(id)) {
      throw new Error(`Circular dependency detected involving ${id}.`);
    }
    visiting.add(id);

    const raw = fs.readFileSync(absPath, 'utf8');
    const body = transformModule(raw, absPath, resolveImport);

    visiting.delete(id);
    visited.add(id);
    ordered.push({ id, body });
  }

  visit(entryAbs);

  const entryId = toModuleId(entryAbs);
  const parts = [
    '/* Homelab Redactor - Bundled offline ES modules (zero external dependencies) */',
    '(() => {',
    "  'use strict';",
    '  const __modules = Object.create(null);',
    '  const __cache = Object.create(null);',
    '  function __require(id) {',
    '    if (__cache[id]) return __cache[id];',
    '    if (!__modules[id]) throw new Error("Missing module: " + id);',
    '    const exports = Object.create(null);',
    '    __cache[id] = exports;',
    '    __modules[id](exports, __require);',
    '    return exports;',
    '  }',
    ''
  ];

  for (const mod of ordered) {
    parts.push(`  // --- ${mod.id} ---`);
    parts.push(`  __modules[${JSON.stringify(mod.id)}] = (exports, __require) => {`);
    const indented = mod.body
      .split('\n')
      .map((l) => (l.length ? `    ${l}` : ''))
      .join('\n');
    parts.push(indented);
    parts.push('  };');
    parts.push('');
  }

  parts.push(`  __require(${JSON.stringify(entryId)});`);
  parts.push('})();');
  parts.push('');

  return parts.join('\n');
}
