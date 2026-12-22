import { CLI_FLAG_RULES, PEM_RULES } from '../rules/registry.js';
import {
  isProtectedKey,
  isSensitiveKeyName,
  shouldSkipSecretValue,
  makePlaceholder,
  checkSuspiciousEntropy
} from '../rules/helpers.js';
import { redactInlineText } from '../engine/inline.js';
import {
  createSecretHeredocTracker,
  processSecretHeredocLine,
  scanInlineSuspiciousTokens,
  isShellPrefixEnvLine
} from '../engine/shell.js';
import { redactKeyValue } from '../engine/keyValue.js';
import {
  wrapQuote,
  stripQuotes,
  findClosingQuote,
  splitValueAndComment,
  redactQuotedKeyValue
} from './quotes.js';
import { createPemTracker, processPemLine, flushPemTracker } from './pem.js';

function splitFlowEntries(inner) {
  const entries = [];
  let start = 0;
  let quote = '';
  let braceDepth = 0;
  let bracketDepth = 0;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i++;
        continue;
      }
      if (quote === "'" && ch === "'" && inner[i + 1] === "'") {
        i++;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '{') {
      braceDepth++;
    } else if (ch === '}') {
      braceDepth = Math.max(0, braceDepth - 1);
    } else if (ch === '[') {
      bracketDepth++;
    } else if (ch === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
    } else if (ch === ',' && braceDepth === 0 && bracketDepth === 0) {
      entries.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  entries.push(inner.slice(start));
  return entries;
}

function findFlowKeySeparator(entry) {
  let quote = '';
  let depth = 0;
  for (let i = 0; i < entry.length; i++) {
    const ch = entry[i];
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i++;
        continue;
      }
      if (quote === "'" && ch === "'" && entry[i + 1] === "'") {
        i++;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '{' || ch === '[') {
      depth++;
    } else if (ch === '}' || ch === ']') {
      depth = Math.max(0, depth - 1);
    } else if (ch === ':' && depth === 0) {
      // Avoid splitting URL schemes (http://)
      if (entry.slice(i, i + 3) === '://') continue;
      return i;
    }
  }
  return -1;
}

export function redactYamlFlowSequence(str, location, opts, ctx) {
  const leadWs = str.match(/^\s*/)[0];
  const trailWs = str.match(/\s*$/)[0];
  const trimmed = str.trim();
  if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) {
    return redactInlineText(str, location, opts, ctx);
  }

  const inner = trimmed.slice(1, -1);
  if (!inner.trim()) return str;

  const items = splitFlowEntries(inner);
  let pendingCliFlag = null;

  const redactedItems = items.map((rawItem, idx) => {
    const itemLead = rawItem.match(/^\s*/)[0];
    const itemTrail = rawItem.match(/\s*$/)[0];
    const core = rawItem.trim();
    if (!core) return rawItem;

    const itemLoc = `${location}[${idx}]`;

    if (core.startsWith('{') && core.endsWith('}')) {
      pendingCliFlag = null;
      return `${itemLead}${redactYamlFlowMapping(core, itemLoc, opts, ctx)}${itemTrail}`;
    }
    if (core.startsWith('[') && core.endsWith(']')) {
      pendingCliFlag = null;
      return `${itemLead}${redactYamlFlowSequence(core, itemLoc, opts, ctx)}${itemTrail}`;
    }

    const { quote, inner: unquoted } = stripQuotes(core);

    if (pendingCliFlag) {
      const flagName = pendingCliFlag;
      pendingCliFlag = null;
      if (opts.tokens && unquoted && !unquoted.startsWith('-') && !shouldSkipSecretValue(unquoted, opts)) {
        const ph = makePlaceholder('SECRET', unquoted, opts, ctx);
        ctx.audit.push({
          location: `${itemLoc} (${flagName})`,
          rule: 'CLI flag argument',
          detail: `${unquoted.length} chars → ${ph}`
        });
        return `${itemLead}${wrapQuote(ph, quote)}${itemTrail}`;
      }
    }

    if (CLI_FLAG_RULES.sensitiveFlagName.test(unquoted)) {
      pendingCliFlag = unquoted;
      return rawItem;
    }

    const eqIdx = unquoted.indexOf('=');
    if (eqIdx > 0 && /^[A-Za-z_][A-Za-z0-9_./-]*$/.test(unquoted.slice(0, eqIdx))) {
      const k = unquoted.slice(0, eqIdx);
      const v = unquoted.slice(eqIdx + 1);
      const newVal = redactKeyValue(k, v, `${location}.${k}`, opts, ctx);
      if (newVal === v) return rawItem;
      return `${itemLead}${wrapQuote(`${k}=${newVal}`, quote)}${itemTrail}`;
    }

    const newVal = redactInlineText(unquoted, itemLoc, opts, ctx);
    if (newVal === unquoted) {
      if (!unquoted.startsWith('-')) {
        checkSuspiciousEntropy(unquoted, itemLoc, opts, ctx);
      }
      return rawItem;
    }
    return `${itemLead}${wrapQuote(newVal, quote)}${itemTrail}`;
  });

  return `${leadWs}[${redactedItems.join(',')}]${trailWs}`;
}

export function redactYamlFlowMapping(str, location, opts, ctx) {
  const leadWs = str.match(/^\s*/)[0];
  const trailWs = str.match(/\s*$/)[0];
  const trimmed = str.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) {
    return redactInlineText(str, location, opts, ctx);
  }

  const inner = trimmed.slice(1, -1);
  if (!inner.trim()) return str;

  const entries = splitFlowEntries(inner);
  const redactedEntries = entries.map((entry) => {
    if (!entry.trim()) return entry;
    const colonIdx = findFlowKeySeparator(entry);
    if (colonIdx === -1) {
      return redactInlineText(entry, location, opts, ctx);
    }

    const rawKeyPart = entry.slice(0, colonIdx);
    const rawValPart = entry.slice(colonIdx + 1);
    const { inner: keyName } = stripQuotes(rawKeyPart);
    if (!keyName || isProtectedKey(keyName, opts)) {
      return entry;
    }

    const valLead = rawValPart.match(/^\s*/)[0];
    const valTrail = rawValPart.match(/\s*$/)[0];
    const valTrimmed = rawValPart.trim();
    const childLoc = `${location}.${keyName}`;

    if (valTrimmed.startsWith('{') && valTrimmed.endsWith('}')) {
      return `${rawKeyPart}:${valLead}${redactYamlFlowMapping(valTrimmed, childLoc, opts, ctx)}${valTrail}`;
    }
    if (valTrimmed.startsWith('[') && valTrimmed.endsWith(']')) {
      return `${rawKeyPart}:${valLead}${redactYamlFlowSequence(valTrimmed, childLoc, opts, ctx)}${valTrail}`;
    }

    const renderedVal = redactQuotedKeyValue(keyName, rawValPart, childLoc, opts, ctx);
    return `${rawKeyPart}:${renderedVal}`;
  });

  return `${leadWs}{${redactedEntries.join(',')}}${trailWs}`;
}

function flushMultilineSensitiveBlock(state, opts, ctx, result) {
  if (!state) return;

  // Separate trailing empty lines so formatting after the block is preserved
  let lastNonEmpty = state.lines.length - 1;
  while (lastNonEmpty >= 0 && state.lines[lastNonEmpty].trimmed === '') {
    lastNonEmpty--;
  }

  const contentLines = state.lines.slice(0, lastNonEmpty + 1);
  const trailingBlanks = state.lines.slice(lastNonEmpty + 1);

  if (contentLines.length === 0) {
    for (const item of state.lines) result.push(item.line);
    return;
  }

  const blockContent = contentLines.map((item) => item.trimmed).join('\n').trim();
  if (shouldSkipSecretValue(blockContent, opts)) {
    for (const item of state.lines) result.push(item.line);
    return;
  }

  const firstContent = contentLines.find((item) => item.trimmed !== '') || contentLines[0];
  const category = PEM_RULES.beginLine.test(blockContent) ? 'PRIVATE_KEY' : 'SECRET';
  const ph = makePlaceholder(category, blockContent, opts, ctx);

  ctx.audit.push({
    location: `L${firstContent.lineNo} (${state.key})`,
    rule: category === 'PRIVATE_KEY' ? 'PEM Private Key' : 'Sensitive multiline block',
    detail: `${blockContent.length} chars → ${ph}`
  });

  result.push(' '.repeat(firstContent.indent) + ph);
  for (const blank of trailingBlanks) {
    result.push(blank.line);
  }
}

function matchYamlMappingLine(str) {
  return (
    str.match(/^(\s*(?:-\s+)?)(["'])([A-Za-z0-9_.-][A-Za-z0-9_./-]*)\2(\s*:\s*)(.*)$/) ||
    str.match(/^(\s*(?:-\s+)?)()([A-Za-z0-9_.-][A-Za-z0-9_./-]*)(\s*:(?:\s+|$))(.*)$/)
  );
}

export function processYamlText(text, opts, ctx) {
  const lines = text.split(/\r?\n/);
  const result = [];
  const pemTracker = createPemTracker();
  const heredocTracker = createSecretHeredocTracker();
  let multilineState = null;
  let pendingWrappedKey = null;
  let pendingYamlCliFlag = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;
    const indentMatch = line.match(/^(\s*)/);
    const indent = indentMatch ? indentMatch[1].length : 0;
    const trimmed = line.trim();

    if (multilineState !== null) {
      if (trimmed === '' || indent > multilineState.baseIndent) {
        multilineState.lines.push({ line, lineNo, indent, trimmed });
        continue;
      } else {
        flushMultilineSensitiveBlock(multilineState, opts, ctx, result);
        multilineState = null;
      }
    }

    if (processPemLine(line, lineNo, pemTracker, opts, ctx, result)) {
      pendingYamlCliFlag = null;
      pendingWrappedKey = null;
      continue;
    }

    if (processSecretHeredocLine(line, lineNo, heredocTracker, opts, ctx, result)) {
      pendingYamlCliFlag = null;
      pendingWrappedKey = null;
      continue;
    }

    if (!trimmed) {
      result.push(line);
      continue;
    }

    if (trimmed.startsWith('#')) {
      // Inspect secrets inside commented lines (# - PASSWORD=..., ### token: ..., # TMDB_API=...)
      const cPrefixMatch = line.match(/^(\s*#+\s*)(.*)$/);
      if (cPrefixMatch) {
        const [, cPrefix, cBody] = cPrefixMatch;
        const cListEnv = cBody.match(/^(-\s+)(["']?)([A-Za-z_][A-Za-z0-9_./-]*)=(.*)$/);
        if (cListEnv) {
          const [, lPref, lq, k, rest] = cListEnv;
          if (lq) {
            const closeIdx = findClosingQuote(rest, -1, lq);
            const rawVal = closeIdx !== -1 ? rest.slice(0, closeIdx) : rest;
            const trail = closeIdx !== -1 ? rest.slice(closeIdx + 1) : '';
            const nv = redactKeyValue(k, rawVal, `L${lineNo} (comment):${k}`, opts, ctx);
            const safeTrail = trail ? redactInlineText(trail, `L${lineNo} (comment)`, opts, ctx) : '';
            result.push(`${cPrefix}${lPref}${lq}${k}=${nv}${lq}${safeTrail}`);
          } else {
            const { valPart, trailingComment } = splitValueAndComment(rest);
            const rv = redactQuotedKeyValue(k, valPart, `L${lineNo} (comment):${k}`, opts, ctx);
            const safeTrail = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
            result.push(`${cPrefix}${lPref}${k}=${rv}${safeTrail}`);
          }
          continue;
        }
        const cMap = matchYamlMappingLine(cBody);
        if (cMap && cMap[5].trim()) {
          const [, mPref, kq, k, sep, rest] = cMap;
          const { valPart, trailingComment } = splitValueAndComment(rest);
          const valTrimmed = valPart.trim();
          const safeTrail = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
          if (!isProtectedKey(k, opts) && valTrimmed.startsWith('{') && valTrimmed.endsWith('}')) {
            const rv = redactYamlFlowMapping(valPart, `L${lineNo} (comment):${k}`, opts, ctx);
            result.push(`${cPrefix}${mPref}${kq}${k}${kq}${sep}${rv}${safeTrail}`);
            continue;
          }
          if (!isProtectedKey(k, opts) && valTrimmed.startsWith('[') && valTrimmed.endsWith(']')) {
            const rv = redactYamlFlowSequence(valPart, `L${lineNo} (comment):${k}`, opts, ctx);
            result.push(`${cPrefix}${mPref}${kq}${k}${kq}${sep}${rv}${safeTrail}`);
            continue;
          }
          const rv = redactQuotedKeyValue(k, valPart, `L${lineNo} (comment):${k}`, opts, ctx);
          result.push(`${cPrefix}${mPref}${kq}${k}${kq}${sep}${rv}${safeTrail}`);
          continue;
        }
        const cBareEnv = cBody.match(/^((?:export\s+)?)([A-Za-z_][A-Za-z0-9_./-]*)(\s*=\s*)(.*)$/);
        if (cBareEnv) {
          const [, ePref, k, eqSep, rest] = cBareEnv;
          const { valPart, trailingComment } = splitValueAndComment(rest);
          const rv = redactQuotedKeyValue(k, valPart, `L${lineNo} (comment):${k}`, opts, ctx);
          const safeTrail = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
          result.push(`${cPrefix}${ePref}${k}${eqSep}${rv}${safeTrail}`);
          continue;
        }
      }
      result.push(redactInlineText(line, `L${lineNo} (comment)`, opts, ctx));
      continue;
    }

    // Handle sensitive YAML key whose scalar value was wrapped onto the next indented line
    if (pendingWrappedKey !== null) {
      const wrappedInfo = pendingWrappedKey;
      pendingWrappedKey = null;
      if (
        indent > wrappedInfo.baseIndent &&
        trimmed !== '-' &&
        !trimmed.startsWith('- ') &&
        !matchYamlMappingLine(line)
      ) {
        const leadWs = line.slice(0, indent);
        const { valPart, trailingComment } = splitValueAndComment(line.slice(indent));
        const valTrimmed = valPart.trim();
        const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
        if (valTrimmed.startsWith('{') && valTrimmed.endsWith('}')) {
          result.push(`${leadWs}${redactYamlFlowMapping(valPart, `L${lineNo}:${wrappedInfo.key}`, opts, ctx)}${safeComment}`);
          continue;
        }
        if (valTrimmed.startsWith('[') && valTrimmed.endsWith(']')) {
          result.push(`${leadWs}${redactYamlFlowSequence(valPart, `L${lineNo}:${wrappedInfo.key}`, opts, ctx)}${safeComment}`);
          continue;
        }
        const renderedVal = redactQuotedKeyValue(wrappedInfo.key, valPart, `L${lineNo}:${wrappedInfo.key}`, opts, ctx);
        result.push(`${leadWs}${renderedVal}${safeComment}`);
        continue;
      }
    }

    const bareListMatch = line.match(/^(\s*-\s+)(.*)$/);
    if (pendingYamlCliFlag && bareListMatch) {
      const flagName = pendingYamlCliFlag;
      pendingYamlCliFlag = null;
      const [, prefix, rest] = bareListMatch;
      const { valPart, trailingComment } = splitValueAndComment(rest);
      const { quote, inner } = stripQuotes(valPart);
      if (opts.tokens && inner && !inner.startsWith('-') && !shouldSkipSecretValue(inner, opts)) {
        const ph = makePlaceholder('SECRET', inner, opts, ctx);
        ctx.audit.push({
          location: `L${lineNo} (${flagName})`,
          rule: 'CLI flag argument',
          detail: `${inner.length} chars → ${ph}`
        });
        const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
        result.push(`${prefix}${wrapQuote(ph, quote)}${safeComment}`);
        continue;
      }
    } else {
      pendingYamlCliFlag = null;
    }

    // YAML list environment item: - KEY=VALUE, - "KEY=VALUE" or - KEY="VALUE" (supports slash keys)
    const listEnvMatch = line.match(/^(\s*-\s+)(["']?)([A-Za-z_][A-Za-z0-9_./-]*)=(.*)$/);
    if (listEnvMatch) {
      const [, prefix, leadQuote, key, rest] = listEnvMatch;
      if (leadQuote) {
        const closeIdx = findClosingQuote(rest, -1, leadQuote);
        const rawVal = closeIdx !== -1 ? rest.slice(0, closeIdx) : rest;
        const trailingComment = closeIdx !== -1 ? rest.slice(closeIdx + 1) : '';
        const newVal = redactKeyValue(key, rawVal, `L${lineNo}:${key}`, opts, ctx);
        const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
        result.push(`${prefix}${leadQuote}${key}=${newVal}${leadQuote}${safeComment}`);
      } else {
        const { valPart, trailingComment } = splitValueAndComment(rest);
        const renderedVal = redactQuotedKeyValue(key, valPart, `L${lineNo}:${key}`, opts, ctx);
        const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
        result.push(`${prefix}${key}=${renderedVal}${safeComment}`);
      }
      continue;
    }

    // YAML key: value mapping (supports Docker/Kubernetes slash keys and compact quoted JSON keys)
    const mapMatch = matchYamlMappingLine(line);
    if (mapMatch) {
      const [, prefix, kQuote, key, sep, rest] = mapMatch;
      const trimmedRest = rest.trim();

      if (/^[|>](?:[+-]?\d*|\d+[+-]?)(?:\s+#.*)?$/.test(trimmedRest)) {
        if (opts.keys && !isProtectedKey(key, opts) && isSensitiveKeyName(key)) {
          multilineState = { baseIndent: prefix.length, key, startLineNo: lineNo, lines: [] };
        }
        const { valPart, trailingComment } = splitValueAndComment(rest);
        const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
        result.push(`${prefix}${kQuote}${key}${kQuote}${sep}${valPart}${safeComment}`);
        continue;
      }

      if (!trimmedRest || trimmedRest.startsWith('#')) {
        if (opts.keys && !isProtectedKey(key, opts) && isSensitiveKeyName(key)) {
          pendingWrappedKey = { key, baseIndent: prefix.length, lineNo };
        }
        result.push(trimmedRest.startsWith('#') ? redactInlineText(line, `L${lineNo} (comment)`, opts, ctx) : line);
        continue;
      }

      const { valPart, trailingComment } = splitValueAndComment(rest);
      const valTrimmed = valPart.trim();
      const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';

      // YAML flow mapping: environment: { DB_PASS: "abc", HOST: "db" }
      if (!isProtectedKey(key, opts) && valTrimmed.startsWith('{') && valTrimmed.endsWith('}')) {
        const redactedFlow = redactYamlFlowMapping(valPart, `L${lineNo}:${key}`, opts, ctx);
        result.push(`${prefix}${kQuote}${key}${kQuote}${sep}${redactedFlow}${safeComment}`);
        continue;
      }

      // YAML flow sequence: command: ["--api-key", "secret"] or environment: ["DB_PASS=abc"]
      if (!isProtectedKey(key, opts) && valTrimmed.startsWith('[') && valTrimmed.endsWith(']')) {
        const redactedSeq = redactYamlFlowSequence(valPart, `L${lineNo}:${key}`, opts, ctx);
        result.push(`${prefix}${kQuote}${key}${kQuote}${sep}${redactedSeq}${safeComment}`);
        continue;
      }

      let trailingJsonComma = '';
      let effectiveValPart = valPart;
      if (kQuote && !quoteEndsValue(valPart) && valTrimmed.endsWith(',')) {
        const commaPos = valPart.lastIndexOf(',');
        effectiveValPart = valPart.slice(0, commaPos);
        trailingJsonComma = valPart.slice(commaPos);
      }

      const renderedVal = redactQuotedKeyValue(key, effectiveValPart, `L${lineNo}:${key}`, opts, ctx);
      result.push(`${prefix}${kQuote}${key}${kQuote}${sep}${renderedVal}${trailingJsonComma}${safeComment}`);
      continue;
    }

    // Root-level or standalone flow mapping / single-line malformed JSON object
    if (trimmed.startsWith('{')) {
      const { valPart, trailingComment } = splitValueAndComment(line);
      let coreFlow = valPart;
      let trailingComma = '';
      if (coreFlow.trim().endsWith('},')) {
        const cIdx = coreFlow.lastIndexOf(',');
        trailingComma = coreFlow.slice(cIdx);
        coreFlow = coreFlow.slice(0, cIdx);
      }
      if (coreFlow.trim().endsWith('}')) {
        const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
        result.push(`${redactYamlFlowMapping(coreFlow, `L${lineNo}`, opts, ctx)}${trailingComma}${safeComment}`);
        continue;
      }
    }

    // Root-level or standalone flow sequence / single-line malformed JSON array
    if (trimmed.startsWith('[')) {
      const { valPart, trailingComment } = splitValueAndComment(line);
      let coreSeq = valPart;
      let trailingComma = '';
      if (coreSeq.trim().endsWith('],')) {
        const cIdx = coreSeq.lastIndexOf(',');
        trailingComma = coreSeq.slice(cIdx);
        coreSeq = coreSeq.slice(0, cIdx);
      }
      if (coreSeq.trim().endsWith(']')) {
        const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
        result.push(`${redactYamlFlowSequence(coreSeq, `L${lineNo}`, opts, ctx)}${trailingComma}${safeComment}`);
        continue;
      }
    }

    if (bareListMatch) {
      const { valPart, trailingComment } = splitValueAndComment(bareListMatch[2]);
      const valTrimmed = valPart.trim();
      const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
      if (valTrimmed.startsWith('{') && valTrimmed.endsWith('}')) {
        result.push(`${bareListMatch[1]}${redactYamlFlowMapping(valPart, `L${lineNo}`, opts, ctx)}${safeComment}`);
        continue;
      }
      if (valTrimmed.startsWith('[') && valTrimmed.endsWith(']')) {
        result.push(`${bareListMatch[1]}${redactYamlFlowSequence(valPart, `L${lineNo}`, opts, ctx)}${safeComment}`);
        continue;
      }
      const { quote, inner } = stripQuotes(valPart);
      if (CLI_FLAG_RULES.sensitiveFlagName.test(inner)) {
        pendingYamlCliFlag = inner;
        result.push(line);
        continue;
      }
      const newInner = redactInlineText(inner, `L${lineNo}`, opts, ctx);
      if (newInner !== inner) {
        result.push(`${bareListMatch[1]}${wrapQuote(newInner, quote)}${safeComment}`);
        continue;
      }
      if (!inner.startsWith('-')) {
        checkSuspiciousEntropy(inner, `L${lineNo}`, opts, ctx);
      }
      result.push(`${bareListMatch[1]}${valPart}${safeComment}`);
      continue;
    }

    const bareEnvMatch = line.match(/^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_./-]*)(\s*=\s*)(.*)$/);
    if (bareEnvMatch && !isShellPrefixEnvLine(bareEnvMatch[1], bareEnvMatch[4])) {
      const [, prefix, key, eqSep, rest] = bareEnvMatch;
      const { valPart, trailingComment } = splitValueAndComment(rest);
      const renderedVal = redactQuotedKeyValue(key, valPart, `L${lineNo}:${key}`, opts, ctx);
      const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
      result.push(`${prefix}${key}${eqSep}${renderedVal}${safeComment}`);
      continue;
    }

    const afterInline = redactInlineText(line, `L${lineNo}`, opts, ctx);
    scanInlineSuspiciousTokens(afterInline, `L${lineNo}`, opts, ctx);
    result.push(afterInline);
  }

  flushMultilineSensitiveBlock(multilineState, opts, ctx, result);
  flushPemTracker(pemTracker, lines.length, opts, ctx, result);

  return result.join('\n');
}

function quoteEndsValue(valPart) {
  const t = valPart.trim();
  return t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")));
}
