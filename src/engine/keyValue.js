import {
  PLACEHOLDER_RULES,
  SENSITIVE_KEY_RULES,
  HEADER_RULES,
  NETWORK_IDENTITY_RULES
} from '../rules/registry.js';
import {
  isProtectedKey,
  isSecretFileKey,
  isFilePathValue,
  isSensitiveKeyName,
  isCookieKeyName,
  isAuthHeaderKeyName,
  shouldSkipSecretValue,
  makePlaceholder,
  checkSuspiciousEntropy
} from '../rules/helpers.js';
import { redactInlineText, redactCookiePairs } from './inline.js';

function isValidJsonContainer(str) {
  if (!((str.startsWith('{') && str.endsWith('}')) || (str.startsWith('[') && str.endsWith(']')))) {
    return false;
  }
  try {
    const parsed = JSON.parse(str);
    return parsed !== null && typeof parsed === 'object';
  } catch {
    return false;
  }
}

export function redactKeyValue(key, rawValue, location, opts, ctx) {
  if (typeof rawValue !== 'string') return rawValue;
  const trimmed = rawValue.trim();

  if (isProtectedKey(key, opts)) {
    return rawValue;
  }

  if (isSecretFileKey(key) && isFilePathValue(trimmed)) {
    return redactInlineText(rawValue, location, opts, ctx);
  }

  // Handle Cookie / Set-Cookie headers whether stored in HTTP, YAML, or JSON
  if ((opts.keys || opts.tokens) && isCookieKeyName(key) && trimmed.includes('=')) {
    return redactCookiePairs(rawValue, location, opts, ctx);
  }

  // Handle Authorization / Proxy-Authorization headers (including short Basic credentials)
  if ((opts.keys || opts.tokens) && isAuthHeaderKeyName(key)) {
    if (shouldSkipSecretValue(trimmed, opts)) {
      return redactInlineText(rawValue, location, opts, ctx);
    }
    const schemeMatch = trimmed.match(HEADER_RULES.authSchemePrefix);
    if (schemeMatch) {
      const [, scheme, cred] = schemeMatch;
      if (shouldSkipSecretValue(cred, opts)) {
        return redactInlineText(rawValue, location, opts, ctx);
      }
      const ph = makePlaceholder('SECRET', cred.trim(), opts, ctx);
      ctx.audit.push({ location, rule: `Sensitive key (${key})`, detail: `${cred.trim().length} chars → ${ph}` });
      return `${scheme}${ph}`;
    }
    const ph = makePlaceholder('SECRET', trimmed, opts, ctx);
    ctx.audit.push({ location, rule: `Sensitive key (${key})`, detail: `${trimmed.length} chars → ${ph}` });
    return ph;
  }

  if (opts.keys && isSensitiveKeyName(key)) {
    if (shouldSkipSecretValue(trimmed, opts)) {
      return redactInlineText(rawValue, location, opts, ctx);
    }
    // Selective Docker Compose / shell interpolation fallback: ${POSTGRES_PASSWORD:-<REDACTED>}
    const envDef = trimmed.match(PLACEHOLDER_RULES.envDefaultInterpolation);
    if (envDef) {
      const leadWs = rawValue.match(/^\s*/)[0];
      const trailWs = rawValue.match(/\s*$/)[0];
      const redactedFallback = redactKeyValue(key, envDef[2], location, opts, ctx);
      return `${leadWs}${envDef[1]}${redactedFallback}${envDef[3]}${trailWs}`;
    }
    // Keys ending in _API (e.g. GROCY_API=https://...) holding an endpoint URL/path rather than a token
    if (SENSITIVE_KEY_RULES.apiSuffix.test(key.trim()) && /^(?:https?:\/\/|wss?:\/\/|\/)/i.test(trimmed)) {
      return redactInlineText(rawValue, location, opts, ctx, true);
    }
    // DSN/URL with user:pass@ (except webhooks): mask only credentials/query to keep scheme/host/port intact
    if (NETWORK_IDENTITY_RULES.urlCredTest.test(trimmed) && !/webhook/i.test(key)) {
      return redactInlineText(rawValue, location, opts, ctx, true);
    }
    // Preserve Bearer/Basic/Token prefix (e.g. HARDCOVER_API=Bearer <REDACTED>)
    const schemeMatch = trimmed.match(HEADER_RULES.authSchemePrefix);
    if (schemeMatch) {
      const [, scheme, cred] = schemeMatch;
      if (shouldSkipSecretValue(cred, opts)) {
        return redactInlineText(rawValue, location, opts, ctx);
      }
      const ph = makePlaceholder('SECRET', cred.trim(), opts, ctx);
      ctx.audit.push({ location, rule: `Sensitive key (${key})`, detail: `${cred.trim().length} chars → ${ph}` });
      return `${scheme}${ph}`;
    }
    const ph = makePlaceholder('SECRET', trimmed, opts, ctx);
    ctx.audit.push({ location, rule: `Sensitive key (${key})`, detail: `${trimmed.length} chars → ${ph}` });
    return ph;
  }

  const afterInline = redactInlineText(rawValue, location, opts, ctx);
  if (afterInline === rawValue && !isValidJsonContainer(trimmed)) {
    checkSuspiciousEntropy(rawValue, location, opts, ctx);
  }
  return afterInline;
}
