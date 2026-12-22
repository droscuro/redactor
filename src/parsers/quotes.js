import { redactKeyValue } from '../engine/keyValue.js';

export function wrapQuote(val, quoteChar, escapeDouble = false) {
  if (quoteChar === "'\\''") {
    return `'\\''${val}'\\''`;
  }
  if (quoteChar === '"') {
    if (escapeDouble) {
      return `"${val.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
    }
    return `"${val}"`;
  }
  if (quoteChar === "'") {
    return `'${val.replace(/'/g, "''")}'`;
  }
  return val;
}

export function stripQuotes(s) {
  const t = s.trim();
  if (t.length >= 8 && t.startsWith("'\\''") && t.endsWith("'\\''")) {
    return { quote: "'\\''", inner: t.slice(4, -4) };
  }
  if (t.length >= 2 && t.startsWith('"') && t.endsWith('"')) {
    return { quote: '"', inner: t.slice(1, -1) };
  }
  if (t.length >= 2 && t.startsWith("'") && t.endsWith("'")) {
    return { quote: "'", inner: t.slice(1, -1).replace(/''/g, "'") };
  }
  return { quote: '', inner: t };
}

/**
 * Finds the real closing quote while respecting backslash escapes (in double quotes)
 * and doubled single quotes (in YAML single quotes), avoiding quotes inside trailing comments.
 */
export function findClosingQuote(str, startIdx, quoteChar) {
  for (let i = startIdx + 1; i < str.length; i++) {
    const ch = str[i];
    if (quoteChar === '"') {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === '"') return i;
    } else {
      if (ch === "'") {
        if (str[i + 1] === "'") {
          i++;
          continue;
        }
        return i;
      }
    }
  }
  return -1;
}

export function splitValueAndComment(rest) {
  const trimmedRest = rest.trim();
  if (trimmedRest.startsWith("'\\''")) {
    const firstIdx = rest.indexOf("'\\''");
    const closeIdx = rest.indexOf("'\\''", firstIdx + 4);
    if (closeIdx > firstIdx) {
      return {
        valPart: rest.slice(0, closeIdx + 4),
        trailingComment: rest.slice(closeIdx + 4)
      };
    }
  }
  if (trimmedRest && (trimmedRest[0] === '"' || trimmedRest[0] === "'")) {
    const q = trimmedRest[0];
    const firstIdx = rest.indexOf(q);
    const closeIdx = findClosingQuote(rest, firstIdx, q);
    if (closeIdx > firstIdx) {
      return {
        valPart: rest.slice(0, closeIdx + 1),
        trailingComment: rest.slice(closeIdx + 1)
      };
    }
  }

  let quote = '';
  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i];
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i++;
        continue;
      }
      if (quote === "'" && ch === "'" && rest[i + 1] === "'") {
        i++;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '#' && i > 0 && /\s/.test(rest[i - 1])) {
      let wsStart = i;
      while (wsStart > 0 && /\s/.test(rest[wsStart - 1])) wsStart--;
      return {
        valPart: rest.slice(0, wsStart),
        trailingComment: rest.slice(wsStart)
      };
    }
  }

  return { valPart: rest, trailingComment: '' };
}

function unescapeDoubleQuotedJson(inner) {
  let out = '';
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === '\\' && i + 1 < inner.length) {
      const next = inner[i + 1];
      if (next === '"' || next === '\\') {
        out += next;
        i++;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

/**
 * Redacts a possibly-quoted value for a key while preserving original quotes,
 * whitespace, and double-quoted escaped JSON strings (e.g. CONFIG="{\"api_key\":\"...\"}").
 */
export function redactQuotedKeyValue(key, valPart, location, opts, ctx) {
  const leadWs = valPart.match(/^\s*/)[0];
  const trailWs = valPart.match(/\s*$/)[0];
  const { quote, inner } = stripQuotes(valPart);

  if (quote === '"' && /^(?:\{\s*\\"|\[\s*(?:\{\s*\\"|\\"))/.test(inner.trim())) {
    const decoded = unescapeDoubleQuotedJson(inner);
    const redacted = redactKeyValue(key, decoded, location, opts, ctx);
    if (redacted === decoded) return valPart;
    return `${leadWs}${wrapQuote(redacted, '"', true)}${trailWs}`;
  }

  const newInner = redactKeyValue(key, inner, location, opts, ctx);
  if (newInner === inner) return valPart;
  return `${leadWs}${wrapQuote(newInner, quote, false)}${trailWs}`;
}
