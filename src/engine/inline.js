import {
  PLACEHOLDER_RULES,
  HEADER_RULES,
  CLI_FLAG_RULES,
  QUERY_PARAM_RULES,
  MIN_VALUE_SIGNATURE_LEN,
  VALUE_SIGNATURE_RULES,
  NETWORK_IDENTITY_RULES
} from '../rules/registry.js';
import {
  isProtectedKey,
  isIgnoredLiteral,
  isCookieKeyName,
  makePlaceholder,
  isPrivateOrSpecialIPv4,
  isGlobalUnicastIPv6,
  shouldSkipSecretValue,
  applyCustomTermsSafe
} from '../rules/helpers.js';
import {
  redactShellSecrets,
  redactInlineShellAssignments
} from './shell.js';

export function redactQueryStringInUrl(urlStr, location, opts, ctx) {
  const qIdx = urlStr.indexOf('?');
  if (qIdx === -1) return urlStr;
  const hashIdx = urlStr.indexOf('#', qIdx);
  const base = urlStr.slice(0, qIdx);
  const queryPart = hashIdx === -1 ? urlStr.slice(qIdx + 1) : urlStr.slice(qIdx + 1, hashIdx);
  const hashPart = hashIdx === -1 ? '' : urlStr.slice(hashIdx);
  if (!queryPart || !queryPart.includes('=')) return urlStr;

  let changed = false;
  const pairs = queryPart.split('&').map((pair) => {
    const eq = pair.indexOf('=');
    if (eq <= 0) return pair;
    const k = pair.slice(0, eq);
    const v = pair.slice(eq + 1);
    let decodedKey = k;
    try {
      decodedKey = decodeURIComponent(k);
    } catch {
      // Keep raw key if malformed percent-encoding
    }
    if (isProtectedKey(decodedKey, opts)) return pair;
    if (QUERY_PARAM_RULES.sensitiveParam.test(decodedKey) && !shouldSkipSecretValue(v, opts)) {
      changed = true;
      const ph = makePlaceholder('SECRET', v, opts, ctx);
      ctx.audit.push({
        location: `${location}?${decodedKey}`,
        rule: 'Sensitive URL query parameter',
        detail: `${v.length} chars → ${ph}`
      });
      return `${k}=${ph}`;
    }
    return pair;
  });

  return changed ? `${base}?${pairs.join('&')}${hashPart}` : urlStr;
}

function redactUrlMatchSafely(urlMatch, location, opts, ctx) {
  let trailingComma = '';
  let core = urlMatch;
  if (core.endsWith(',')) {
    trailingComma = ',';
    core = core.slice(0, -1);
  }
  const redacted = redactQueryStringInUrl(core, location, opts, ctx);
  return redacted === core ? urlMatch : `${redacted}${trailingComma}`;
}

export function redactCookiePairs(cookieHeaderValue, location, opts, ctx) {
  return cookieHeaderValue.split(';').map((segment) => {
    const trimmed = segment.trim();
    const eq = trimmed.indexOf('=');
    if (eq <= 0) return segment;
    const leadSpace = segment.match(/^\s*/)[0];
    const name = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim();
    if (HEADER_RULES.cookieAttribute.test(name) || isProtectedKey(name, opts) || shouldSkipSecretValue(val, opts)) {
      return segment;
    }
    const ph = makePlaceholder('COOKIE', val, opts, ctx);
    ctx.audit.push({
      location: `${location} (${name})`,
      rule: 'Cookie value',
      detail: `${val.length} chars → ${ph}`
    });
    return `${leadSpace}${name}=${ph}`;
  }).join(';');
}

function redactHeaderValue(hName, hVal, location, opts, ctx) {
  const cleanName = hName.trim();
  if (isProtectedKey(cleanName, opts)) return null;
  if (isCookieKeyName(cleanName)) {
    const next = redactCookiePairs(hVal, `${location}:${cleanName}`, opts, ctx);
    return next === hVal ? null : next;
  }
  const authScheme = hVal.match(HEADER_RULES.authSchemePrefix);
  if (authScheme) {
    const [, scheme, cred] = authScheme;
    if (shouldSkipSecretValue(cred, opts)) return null;
    const ph = makePlaceholder('SECRET', cred.trim(), opts, ctx);
    ctx.audit.push({
      location: `${location}:${cleanName}`,
      rule: `Header ${cleanName}`,
      detail: `${cred.trim().length} chars → ${ph}`
    });
    return `${scheme}${ph}`;
  }
  if (shouldSkipSecretValue(hVal, opts)) return null;
  const ph = makePlaceholder('SECRET', hVal.trim(), opts, ctx);
  ctx.audit.push({
    location: `${location}:${cleanName}`,
    rule: `Header ${cleanName}`,
    detail: `${hVal.trim().length} chars → ${ph}`
  });
  return ph;
}

function tryRedactEmbeddedJson(text, location, opts, ctx) {
  if (!ctx || typeof ctx.processJsonNode !== 'function') return null;
  if ((ctx.jsonDepth || 0) >= 3) return null;

  const trimmed = text.trim();
  const isObj = trimmed.startsWith('{') && trimmed.endsWith('}');
  const isArr = trimmed.startsWith('[') && trimmed.endsWith(']');
  if (!isObj && !isArr) return null;

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }

  if (parsed === null || typeof parsed !== 'object') return null;

  const leadWs = text.match(/^\s*/)[0];
  const trailWs = text.match(/\s*$/)[0];
  const auditBefore = ctx.audit.length;

  ctx.jsonDepth = (ctx.jsonDepth || 0) + 1;
  let sanitized;
  try {
    sanitized = ctx.processJsonNode(parsed, `${location}(json)`, opts, ctx);
  } finally {
    ctx.jsonDepth -= 1;
  }

  if (ctx.audit.length === auditBefore) {
    return text;
  }
  return `${leadWs}${JSON.stringify(sanitized)}${trailWs}`;
}

export function redactInlineText(text, location, opts, ctx, forceUrls = false) {
  if (typeof text !== 'string' || !text) return text;

  const embeddedJson = tryRedactEmbeddedJson(text, location, opts, ctx);
  if (embeddedJson !== null) {
    return embeddedJson;
  }

  let out = text;

  if (opts.urls || forceUrls) {
    if (out.includes('://')) {
      if (out.includes('@')) {
        NETWORK_IDENTITY_RULES.urlCred.lastIndex = 0;
        out = out.replace(NETWORK_IDENTITY_RULES.urlCred, (match, scheme, user, pass) => {
          if (shouldSkipSecretValue(pass, opts)) return match;
          const ph = makePlaceholder('SECRET', pass, opts, ctx);
          ctx.audit.push({ location, rule: 'URL credential', detail: `${pass.length} chars → ${ph}` });
          return `${scheme}${user}:${ph}@`;
        });
      }

      if (out.includes('?')) {
        NETWORK_IDENTITY_RULES.urlWithQuery.lastIndex = 0;
        out = out.replace(NETWORK_IDENTITY_RULES.urlWithQuery, (urlMatch) =>
          redactUrlMatchSafely(urlMatch, location, opts, ctx)
        );
      }
    }

    if (out.includes('?') && out.includes('/')) {
      NETWORK_IDENTITY_RULES.relativeUrlWithQuery.lastIndex = 0;
      out = out.replace(NETWORK_IDENTITY_RULES.relativeUrlWithQuery, (full, lead, relUrl) => {
        const redacted = redactUrlMatchSafely(relUrl, location, opts, ctx);
        return redacted === relUrl ? full : `${lead}${redacted}`;
      });
    }
  }

  if (opts.tokens) {
    if (out.includes(':')) {
      const cookieMatch = out.match(HEADER_RULES.cookieHeaderLine);
      if (cookieMatch) {
        const [, lead, hName, sep, hVal] = cookieMatch;
        if (!isProtectedKey(hName, opts)) {
          out = `${lead}${hName}${sep}${redactCookiePairs(hVal, `${location}:${hName}`, opts, ctx)}`;
        }
      } else {
        const headerMatch = out.match(HEADER_RULES.sensitiveHeaderLine);
        if (headerMatch) {
          const [, lead, hName, sep, hVal] = headerMatch;
          const nextVal = redactHeaderValue(hName, hVal, location, opts, ctx);
          if (nextVal !== null) {
            out = `${lead}${hName}${sep}${nextVal}`;
          }
        } else if (out.includes('"') || out.includes("'")) {
          HEADER_RULES.inlineQuotedHeader.lastIndex = 0;
          out = out.replace(
            HEADER_RULES.inlineQuotedHeader,
            (match, dqName, dqSep, dqVal, sqName, sqSep, sqVal, edqName, edqSep, edqVal) => {
              const quote = dqName !== undefined ? '"' : (sqName !== undefined ? "'" : '\\"');
              const hName = dqName !== undefined ? dqName : (sqName !== undefined ? sqName : edqName);
              const sep = dqSep !== undefined ? dqSep : (sqSep !== undefined ? sqSep : edqSep);
              const hVal = dqVal !== undefined ? dqVal : (sqVal !== undefined ? sqVal : edqVal);
              const nextVal = redactHeaderValue(hName, hVal, location, opts, ctx);
              if (nextVal === null) return match;
              return `${quote}${hName}${sep}${nextVal}${quote}`;
            }
          );
        }
      }
    }

    if (out.includes('--')) {
      CLI_FLAG_RULES.inlineFlag.lastIndex = 0;
      out = out.replace(CLI_FLAG_RULES.inlineFlag, (match, flag, sep, shSqVal, escDqVal, dqVal, sqVal, bareVal) => {
        if (bareVal !== undefined && /^\s+$/.test(sep) && bareVal.startsWith('-')) {
          return match;
        }
        const secretVal = shSqVal !== undefined
          ? shSqVal
          : (escDqVal !== undefined ? escDqVal : (dqVal !== undefined ? dqVal : (sqVal !== undefined ? sqVal : bareVal)));
        if (shouldSkipSecretValue(secretVal, opts)) return match;
        const quote = shSqVal !== undefined
          ? "'\\''"
          : (escDqVal !== undefined ? '\\"' : (dqVal !== undefined ? '"' : (sqVal !== undefined ? "'" : '')));
        const ph = makePlaceholder('SECRET', secretVal, opts, ctx);
        ctx.audit.push({ location, rule: 'Sensitive CLI flag', detail: `${secretVal.length} chars → ${ph}` });
        return `${flag}${sep}${quote}${ph}${quote}`;
      });
    }

    if (out.includes(':') && (/\bcurl\b/i.test(out) || out.includes('--proxy-user'))) {
      CLI_FLAG_RULES.curlUserFlag.lastIndex = 0;
      out = out.replace(
        CLI_FLAG_RULES.curlUserFlag,
        (match, flag, sep, shUser, shPass, eUser, ePass, dqUser, dqPass, sqUser, sqPass, bUser, bPass) => {
          const user = shUser !== undefined
            ? shUser
            : (eUser !== undefined ? eUser : (dqUser !== undefined ? dqUser : (sqUser !== undefined ? sqUser : bUser)));
          const pass = shPass !== undefined
            ? shPass
            : (ePass !== undefined ? ePass : (dqPass !== undefined ? dqPass : (sqPass !== undefined ? sqPass : bPass)));
          if (shouldSkipSecretValue(pass, opts)) return match;
          const quote = shUser !== undefined
            ? "'\\''"
            : (eUser !== undefined ? '\\"' : (dqUser !== undefined ? '"' : (sqUser !== undefined ? "'" : '')));
          const ph = makePlaceholder('SECRET', pass, opts, ctx);
          ctx.audit.push({ location, rule: 'CLI basic auth credential', detail: `${pass.length} chars → ${ph}` });
          return `${flag}${sep}${quote}${user}:${ph}${quote}`;
        }
      );
    }

    out = redactShellSecrets(out, location, opts, ctx);

    if (out.includes('Bearer') || out.includes('Basic')) {
      HEADER_RULES.authSchemeInline.lastIndex = 0;
      out = out.replace(HEADER_RULES.authSchemeInline, (match, prefix, token) => {
        if (shouldSkipSecretValue(token, opts)) return match;
        if (/^basic\s+/i.test(prefix) && /^[a-z]+$/.test(token)) return match;
        const ph = makePlaceholder('SECRET', token, opts, ctx);
        ctx.audit.push({ location, rule: 'Authorization header', detail: `${token.length} chars → ${ph}` });
        return `${prefix}${ph}`;
      });
    }

    if (out.length >= MIN_VALUE_SIGNATURE_LEN) {
      for (const rule of VALUE_SIGNATURE_RULES) {
        if (rule.quickCheck && !out.includes(rule.quickCheck)) continue;
        rule.pattern.lastIndex = 0;
        out = out.replace(rule.pattern, (full) => {
          if (PLACEHOLDER_RULES.alreadyRedacted.test(full) || isIgnoredLiteral(full, opts)) return full;
          const ph = makePlaceholder(rule.category, full, opts, ctx);
          ctx.audit.push({ location, rule: rule.name, detail: `${full.length} chars → ${ph}` });
          return ph;
        });
      }
    }
  }

  if (opts.keys && out.includes('=')) {
    out = redactInlineShellAssignments(out, location, opts, ctx);
  }

  if (opts.emails && out.includes('@')) {
    NETWORK_IDENTITY_RULES.email.lastIndex = 0;
    out = out.replace(NETWORK_IDENTITY_RULES.email, (m) => {
      if (/^git@github\.com$/i.test(m) || isIgnoredLiteral(m, opts)) return m;
      const ph = makePlaceholder('EMAIL', m.toLowerCase(), opts, ctx);
      ctx.audit.push({ location, rule: 'Email address', detail: `${m.length} chars → ${ph}` });
      return ph;
    });
  }

  if (opts.publicIps) {
    if (out.includes('.')) {
      NETWORK_IDENTITY_RULES.ipv4.lastIndex = 0;
      out = out.replace(NETWORK_IDENTITY_RULES.ipv4, (ip, offset, fullStr) => {
        if (isPrivateOrSpecialIPv4(ip) || isIgnoredLiteral(ip, opts)) return ip;
        const prev = offset > 0 ? fullStr[offset - 1] : '';
        if (/[vV\d.-]/.test(prev)) return ip;
        const afterIdx = offset + ip.length;
        if (fullStr[afterIdx] === '.' && /\d/.test(fullStr[afterIdx + 1] || '')) return ip;
        const ph = makePlaceholder('IP', ip, opts, ctx);
        ctx.audit.push({ location, rule: 'Public IPv4', detail: `${ip.length} chars → ${ph}` });
        return ph;
      });
    }

    if (out.includes(':')) {
      NETWORK_IDENTITY_RULES.ipv6Candidate.lastIndex = 0;
      out = out.replace(NETWORK_IDENTITY_RULES.ipv6Candidate, (full, lead, cand) => {
        if (!isGlobalUnicastIPv6(cand) || isIgnoredLiteral(cand, opts)) return full;
        const ph = makePlaceholder('IPV6', cand.toLowerCase(), opts, ctx);
        ctx.audit.push({ location, rule: 'Public IPv6', detail: `${cand.length} chars → ${ph}` });
        return `${lead}${ph}`;
      });
    }
  }

  out = applyCustomTermsSafe(out, location, opts, ctx);
  return out;
}
