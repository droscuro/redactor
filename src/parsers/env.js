import { redactInlineText } from '../engine/inline.js';
import {
  createSecretHeredocTracker,
  processSecretHeredocLine,
  scanInlineSuspiciousTokens,
  isShellPrefixEnvLine
} from '../engine/shell.js';
import { splitValueAndComment, redactQuotedKeyValue } from './quotes.js';
import { createPemTracker, processPemLine, flushPemTracker } from './pem.js';

export function processEnvText(text, opts, ctx) {
  const lines = text.split(/\r?\n/);
  const result = [];
  const pemTracker = createPemTracker();
  const heredocTracker = createSecretHeredocTracker();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;

    if (processPemLine(line, lineNo, pemTracker, opts, ctx, result)) {
      continue;
    }

    if (processSecretHeredocLine(line, lineNo, heredocTracker, opts, ctx, result)) {
      continue;
    }

    const trimmed = line.trim();
    if (!trimmed || /^\[.+\]$/.test(trimmed)) {
      result.push(redactInlineText(line, `L${lineNo}`, opts, ctx));
      continue;
    }

    if (trimmed.startsWith('#') || trimmed.startsWith(';')) {
      const cPrefixMatch = line.match(/^(\s*(?:#+|;+)\s*)(.*)$/);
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
