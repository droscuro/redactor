import { HEADER_RULES } from '../rules/registry.js';
import {
  isProtectedKey,
  isSensitiveKeyName,
  shouldSkipSecretValue,
  makePlaceholder,
  applyCustomTermsSafe,
  checkSuspiciousEntropy
} from '../rules/helpers.js';
import { redactInlineText, redactQueryStringInUrl, redactCookiePairs } from '../engine/inline.js';
import {
  createSecretHeredocTracker,
  processSecretHeredocLine,
  scanInlineSuspiciousTokens,
  isShellPrefixEnvLine
} from '../engine/shell.js';
import { processJsonNode } from './json.js';
import { stripQuotes, splitValueAndComment, redactQuotedKeyValue } from './quotes.js';
import { createPemTracker, processPemLine, flushPemTracker } from './pem.js';

const HTTP_REQUEST_LINE_RE = /^((?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+)(\S+)(\s+HTTP\/[12](?:\.\d)?.*)$/i;
const HTTP_RESPONSE_LINE_RE = /^HTTP\/[12](?:\.\d)?\s+\d{3}\b/i;
const SAFE_STANDARD_HTTP_HEADER_RE = /^(?:Host|User-Agent|Accept(?:-[A-Za-z0-9-]+)?|Content-(?:Type|Length|Encoding|Language|Disposition|Range|Security-Policy)|Cache-Control|Connection|Origin|Referer|Date|Server|Transfer-Encoding|Vary|ETag|If-None-Match|If-Modified-Since|Upgrade-Insecure-Requests|Sec-(?:Fetch-[A-Za-z]+|CH-UA[A-Za-z-]*|WebSocket-(?:Key|Accept|Version|Extensions|Protocol)))$/i;

function tryRedactFormUrlEncodedLine(line, lineNo, opts, ctx) {
  if (/^\s*(?:#|;|export\s)/.test(line)) return null;
  const trimmed = line.trim();
  if (!trimmed.includes('&') || !trimmed.includes('=')) return null;

  const firstAmp = trimmed.indexOf('&');
  const firstPair = trimmed.slice(0, firstAmp);
  const firstEq = firstPair.indexOf('=');
  if (firstEq <= 0) return null;

  const firstKey = firstPair.slice(0, firstEq);
  const firstVal = firstPair.slice(firstEq + 1);
  if (!/^[A-Za-z0-9_.%+-]+$/.test(firstKey)) return null;
  if (/[\s"']/.test(firstVal) || firstVal.includes('://') || firstVal.includes('?')) return null;

  const secondPart = trimmed.slice(firstAmp + 1);
  if (!/^[A-Za-z0-9_.%+-]+=/.test(secondPart)) return null;

  const leadWs = line.match(/^\s*/)[0];
  const trailWs = line.match(/\s*$/)[0];
  const withPrefix = (opts.urls || opts.keys || opts.tokens)
    ? redactQueryStringInUrl(`?${trimmed}`, `L${lineNo}(form)`, opts, ctx).slice(1)
    : trimmed;
  const finalBody = redactInlineText(withPrefix, `L${lineNo}(form)`, opts, ctx);
  return `${leadWs}${finalBody}${trailWs}`;
}

/**
 * Dedicated HTTP / shell / plain-text processor.
 * Properly handles multi-message HTTP traces, request-line relative query strings,
 * Cookie / Set-Cookie / Authorization and custom sensitive headers, JSON & form-urlencoded
 * HTTP bodies (preserving trailing newlines), multiline PEM keys, secret-file heredocs,
 * and ad-hoc / commented KEY=VAL or key: val snippets.
 */
export function processHttpOrPlainText(text, opts, ctx) {
  const lines = text.split(/\r?\n/);
  const result = [];
  const pemTracker = createPemTracker();
  const heredocTracker = createSecretHeredocTracker();
  let inHttpMessage = false;
  let seenHeaderLine = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;

    if (processPemLine(line, lineNo, pemTracker, opts, ctx, result)) {
      continue;
    }

    if (processSecretHeredocLine(line, lineNo, heredocTracker, opts, ctx, result)) {
      continue;
    }

    // Blank line separating HTTP headers from body: detect JSON body up to next HTTP message or EOF
    if (line.trim() === '' && (inHttpMessage || seenHeaderLine)) {
      result.push(line);

      let nextHttpIdx = lines.length;
      for (let j = i + 1; j < lines.length; j++) {
        if (HTTP_REQUEST_LINE_RE.test(lines[j]) || HTTP_RESPONSE_LINE_RE.test(lines[j])) {
          nextHttpIdx = j;
          break;
        }
      }

      let bodyEnd = nextHttpIdx;
      while (bodyEnd > i + 1 && lines[bodyEnd - 1].trim() === '') {
        bodyEnd--;
      }

      if (bodyEnd > i + 1) {
        const bodyLines = lines.slice(i + 1, bodyEnd);
        const rawBody = bodyLines.join('\n');
        const trimmedBody = rawBody.trim();
        if (
          (trimmedBody.startsWith('{') && trimmedBody.endsWith('}')) ||
          (trimmedBody.startsWith('[') && trimmedBody.endsWith(']'))
        ) {
          try {
            const parsedBody = JSON.parse(trimmedBody);
            if (parsedBody !== null && typeof parsedBody === 'object') {
              const sanitized = processJsonNode(parsedBody, 'body', opts, ctx);
              const pretty = trimmedBody.includes('\n');
              result.push(pretty ? JSON.stringify(sanitized, null, 2) : JSON.stringify(sanitized));
              for (let k = bodyEnd; k < nextHttpIdx; k++) {
                result.push(lines[k]);
              }
              i = nextHttpIdx - 1;
              inHttpMessage = false;
              seenHeaderLine = false;
              continue;
            }
          } catch {
            // Not valid JSON; continue line-by-line processing of the body
          }
        }
      }

      inHttpMessage = false;
      seenHeaderLine = false;
      continue;
    }

    // HTTP Request line: redact query params even on relative targets (/api/items?api_key=...)
    const reqMatch = line.match(HTTP_REQUEST_LINE_RE);
    if (reqMatch) {
      inHttpMessage = true;
      const [, methodPart, target, protoPart] = reqMatch;
      let cleanTarget = target;
      if (opts.urls && target.includes('?')) {
        cleanTarget = redactQueryStringInUrl(target, `L${lineNo}`, opts, ctx);
      }
      cleanTarget = redactInlineText(cleanTarget, `L${lineNo}`, opts, ctx);
      result.push(`${methodPart}${cleanTarget}${protoPart}`);
      continue;
    }

    if (HTTP_RESPONSE_LINE_RE.test(line)) {
      inHttpMessage = true;
      result.push(redactInlineText(line, `L${lineNo}`, opts, ctx));
      continue;
    }

    // Commented KEY=VAL lines inside pasted shell scripts / .env heredocs (excluding #! shebangs)
    const trimmed = line.trim();
    if (trimmed.startsWith('#') && !trimmed.startsWith('#!')) {
      const cPrefixMatch = line.match(/^(\s*#+\s*)(.*)$/);
      if (cPrefixMatch) {
        const [, cPrefix, cBody] = cPrefixMatch;
        const cEnv = cBody.match(/^((?:export\s+)?)([A-Za-z_][A-Za-z0-9_./-]*)(\s*=\s*)(.*)$/);
        if (cEnv) {
          const [, expPref, k, eqSep, rest] = cEnv;
          const { valPart, trailingComment } = splitValueAndComment(rest);
          const renderedVal = redactQuotedKeyValue(k, valPart, `L${lineNo} (comment):${k}`, opts, ctx);
          const safeComment = trailingComment ? redactInlineText(trailingComment, `L${lineNo} (comment)`, opts, ctx) : '';
          result.push(`${cPrefix}${expPref}${k}${eqSep}${renderedVal}${safeComment}`);
          continue;
        }
      }
      const afterComment = redactInlineText(line, `L${lineNo} (comment)`, opts, ctx);
      scanInlineSuspiciousTokens(afterComment, `L${lineNo} (comment)`, opts, ctx);
      result.push(afterComment);
      continue;
    }

    // Cookie / Set-Cookie headers
    const cookieMatch = line.match(HEADER_RULES.cookieHeaderLine);
    if (cookieMatch) {
      seenHeaderLine = true;
      const [, lead, hName, sep, hVal] = cookieMatch;
      if (!isProtectedKey(hName, opts) && (opts.tokens || opts.keys)) {
        let redactedVal = redactCookiePairs(hVal, `L${lineNo}:${hName}`, opts, ctx);
        redactedVal = applyCustomTermsSafe(redactedVal, `L${lineNo}:${hName}`, opts, ctx);
        result.push(`${lead}${hName}${sep}${redactedVal}`);
      } else {
        result.push(redactInlineText(line, `L${lineNo}`, opts, ctx));
      }
      continue;
    }

    // Authorization / Proxy-Authorization / X-API-Key / X-CSRF-Token / etc.
    const headerMatch = line.match(HEADER_RULES.sensitiveHeaderLine);
    if (headerMatch) {
      seenHeaderLine = true;
      const [, lead, hName, sep, hVal] = headerMatch;
      if (!isProtectedKey(hName, opts) && (opts.tokens || opts.keys)) {
        const authScheme = hVal.match(HEADER_RULES.authSchemePrefix);
        if (authScheme) {
          const [, scheme, cred] = authScheme;
          if (!shouldSkipSecretValue(cred, opts)) {
            const ph = makePlaceholder('SECRET', cred.trim(), opts, ctx);
            ctx.audit.push({
              location: `L${lineNo}:${hName}`,
              rule: `Header ${hName}`,
              detail: `${cred.trim().length} chars → ${ph}`
            });
            result.push(`${lead}${hName}${sep}${scheme}${ph}`);
            continue;
          }
        } else if (!shouldSkipSecretValue(hVal, opts)) {
          const ph = makePlaceholder('SECRET', hVal.trim(), opts, ctx);
          ctx.audit.push({
            location: `L${lineNo}:${hName}`,
            rule: `Header ${hName}`,
            detail: `${hVal.trim().length} chars → ${ph}`
          });
          result.push(`${lead}${hName}${sep}${ph}`);
          continue;
        }
      }
      result.push(redactInlineText(line, `L${lineNo}`, opts, ctx));
      continue;
    }

    // Custom sensitive HTTP headers (e.g. X-Vault-Token:, X-Webhook-Secret:) or partial JSON/YAML key: value lines
    const kvColonMatch = line.match(/^(\s*)(["']?)([A-Za-z_][A-Za-z0-9_./-]*)\2(\s*:\s*)(.+?)(,?)$/);
    if (kvColonMatch && !kvColonMatch[5].startsWith('//')) {
      const [, lead, kQuote, key, sep, valRaw, trailingComma] = kvColonMatch;
      if (!lead && !kQuote && !trailingComma) {
        seenHeaderLine = true;
      }
      if (!isProtectedKey(key, opts) && isSensitiveKeyName(key)) {
        const renderedVal = redactQuotedKeyValue(key, valRaw, `L${lineNo}:${key}`, opts, ctx);
        result.push(`${lead}${kQuote}${key}${kQuote}${sep}${renderedVal}${trailingComma}`);
        continue;
      }
      const afterInline = redactInlineText(line, `L${lineNo}`, opts, ctx);
      if (afterInline === line && !isProtectedKey(key, opts) && !SAFE_STANDARD_HTTP_HEADER_RE.test(key)) {
        checkSuspiciousEntropy(stripQuotes(valRaw).inner, `L${lineNo}:${key}`, opts, ctx);
      }
      result.push(afterInline);
      continue;
    }

    // application/x-www-form-urlencoded bodies (e.g. grant_type=client_credentials&client_secret=...)
    const formEncoded = tryRedactFormUrlEncodedLine(line, lineNo, opts, ctx);
    if (formEncoded !== null) {
      result.push(formEncoded);
      continue;
    }

    // Ad-hoc KEY=VAL lines pasted inside plain text / logs / shell heredocs
    const envMatch = line.match(/^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_./-]*)(\s*=\s*)(.*)$/);
    if (envMatch && !isShellPrefixEnvLine(envMatch[1], envMatch[4])) {
      const [, prefix, key, eqSep, rest] = envMatch;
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

  flushPemTracker(pemTracker, lines.length, opts, ctx, result);
  return result.join('\n');
}
