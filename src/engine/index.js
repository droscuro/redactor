import {
  buildNormalizedSet,
  compileCustomTerms,
  isGlobalUnicastIPv6,
  isPrivateOrSpecialIPv4,
  isSensitiveKeyName,
  shannonEntropy
} from '../rules/helpers.js';
import { VALUE_SIGNATURE_RULES, SHELL_SECRET_RULES } from '../rules/registry.js';
import { detectFormat } from './detect.js';
import { isRawSecretFilePath } from './shell.js';
import { processJsonNode, sortObjectKeys } from '../parsers/json.js';
import { processYamlText } from '../parsers/yaml.js';
import { processEnvText } from '../parsers/env.js';
import { processXmlText, processXmlFallbackText } from '../parsers/xml.js';
import { processHttpOrPlainText } from '../parsers/text.js';

export function normalizeOptions(rawOpts = {}) {
  const allCustomTerms = Array.isArray(rawOpts.allCustomTerms) ? rawOpts.allCustomTerms : [];
  const protectedSet = rawOpts.protectedSet instanceof Set
    ? rawOpts.protectedSet
    : buildNormalizedSet(Array.isArray(rawOpts.protectedFields) ? rawOpts.protectedFields : []);
  const ignoredSet = rawOpts.ignoredSet instanceof Set
    ? rawOpts.ignoredSet
    : new Set(
      (Array.isArray(rawOpts.ignoredWords) ? rawOpts.ignoredWords : [])
        .map((s) => String(s).trim().toLowerCase())
        .filter(Boolean)
    );

  return {
    formatMode: rawOpts.formatMode || 'auto',
    keys: rawOpts.keys !== false,
    urls: rawOpts.urls !== false,
    tokens: rawOpts.tokens !== false,
    emails: Boolean(rawOpts.emails),
    publicIps: Boolean(rawOpts.publicIps),
    correlated: Boolean(rawOpts.correlated),
    sortJson: Boolean(rawOpts.sortJson),
    allCustomTerms,
    compiledCustomTerms: compileCustomTerms(allCustomTerms),
    protectedSet,
    ignoredSet
  };
}

export function redactContent(rawInput, rawOpts = {}, deps = {}) {
  const opts = normalizeOptions(rawOpts);
  const ctx = {
    audit: [],
    suspicious: [],
    suspiciousSeen: new Set(),
    warnings: [],
    formatCode: 'empty',
    detectedFormat: 'Empty',
    suggestedExt: '.txt',
    placeholderStyle: 'angle',
    corrMap: new Map(),
    corrCounts: Object.create(null),
    jsonDepth: 0,
    processJsonNode
  };

  const cleanInput = typeof rawInput === 'string' ? rawInput.replace(/^\uFEFF+/, '') : '';
  if (!cleanInput.trim()) {
    return { output: '', ...ctx };
  }

  const mode = opts.formatMode === 'auto' ? detectFormat(cleanInput) : opts.formatMode;

  if (mode === 'json') {
    try {
      const parsed = JSON.parse(cleanInput);
      ctx.formatCode = 'json';
      ctx.detectedFormat = 'JSON (Cosmos Cloud)';
      ctx.suggestedExt = '.json';
      let sanitized = processJsonNode(parsed, '', opts, ctx);
      if (opts.sortJson) sanitized = sortObjectKeys(sanitized);
      return { output: JSON.stringify(sanitized, null, 2), ...ctx };
    } catch (err) {
      ctx.formatCode = 'json-fallback';
      ctx.detectedFormat = 'Malformed JSON (text fallback)';
      ctx.suggestedExt = '.json';
      ctx.warnings.push(`Invalid JSON (${err.message}). Applied line-by-line redaction without reformatting.`);
      return { output: processYamlText(cleanInput, opts, ctx), ...ctx };
    }
  }

  if (mode === 'xml') {
    ctx.placeholderStyle = 'brackets';
    try {
      ctx.formatCode = 'xml';
      ctx.detectedFormat = 'XML (OPNsense / Config)';
      ctx.suggestedExt = '.xml';
      return { output: processXmlText(cleanInput, opts, ctx, deps.xmlImpl || globalThis), ...ctx };
    } catch (err) {
      ctx.formatCode = 'xml-fallback';
      ctx.detectedFormat = 'Malformed XML (text fallback)';
      ctx.suggestedExt = '.xml';
      ctx.warnings.push(`Invalid XML (${err.message}). Applied XML-aware fallback redaction without degrading to HTML.`);
      return { output: processXmlFallbackText(cleanInput, opts, ctx), ...ctx };
    }
  }

  if (mode === 'env') {
    ctx.formatCode = 'env';
    ctx.detectedFormat = '.env / INI';
    ctx.suggestedExt = '.env';
    return { output: processEnvText(cleanInput, opts, ctx), ...ctx };
  }

  if (mode === 'yaml') {
    ctx.formatCode = 'yaml';
    ctx.detectedFormat = 'YAML (Docker Compose)';
    ctx.suggestedExt = '.yml';
    return { output: processYamlText(cleanInput, opts, ctx), ...ctx };
  }

  ctx.formatCode = 'text';
  ctx.detectedFormat = 'HTTP / Plain text';
  ctx.suggestedExt = '.txt';
  return { output: processHttpOrPlainText(cleanInput, opts, ctx), ...ctx };
}

export {
  detectFormat,
  buildNormalizedSet,
  compileCustomTerms,
  isGlobalUnicastIPv6,
  isPrivateOrSpecialIPv4,
  isSensitiveKeyName,
  isRawSecretFilePath,
  shannonEntropy,
  VALUE_SIGNATURE_RULES,
  SHELL_SECRET_RULES
};
