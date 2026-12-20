import {
  PLACEHOLDER_RULES,
  SAFE_KEY_RULES,
  SENSITIVE_KEY_RULES,
  HEADER_RULES,
  ENTROPY_RULES
} from './registry.js';

export function normalizeKey(str) {
  return typeof str === 'string' ? str.trim().toLowerCase() : '';
}

export function slugifyKey(str) {
  return normalizeKey(str).replace(/[^a-z0-9]+/g, '');
}

export function buildNormalizedSet(list) {
  const set = new Set();
  for (const item of list || []) {
    const n = normalizeKey(item);
    if (!n) continue;
    set.add(n);
    const slug = slugifyKey(n);
    if (slug) set.add(slug);
  }
  return set;
}

export function isProtectedKey(key, opts) {
  if (!key || !opts.protectedSet || opts.protectedSet.size === 0) return false;
  const n = normalizeKey(key);
  if (opts.protectedSet.has(n)) return true;
  const slug = slugifyKey(n);
  return Boolean(slug && opts.protectedSet.has(slug));
}

export function isIgnoredLiteral(val, opts) {
  if (!val || !opts.ignoredSet || opts.ignoredSet.size === 0) return false;
  return opts.ignoredSet.has(val.trim().toLowerCase());
}

/**
 * Generates [REDACTED] in XML (avoiding &lt;/&gt; escaping) and <REDACTED> in YAML/JSON/.env
 * (avoiding YAML list interpretation).
 */
export function makePlaceholder(category, rawSecret, opts, ctx) {
  const prefix = category === 'SECRET' ? 'REDACTED' : `REDACTED_${category}`;
  const open = ctx.placeholderStyle === 'brackets' ? '[' : '<';
  const close = ctx.placeholderStyle === 'brackets' ? ']' : '>';
  if (!opts.correlated) {
    return `${open}${prefix}${close}`;
  }
  const mapKey = `${prefix}::${rawSecret}`;
  if (!ctx.corrMap.has(mapKey)) {
    const nextIdx = (ctx.corrCounts[prefix] || 0) + 1;
    ctx.corrCounts[prefix] = nextIdx;
    ctx.corrMap.set(mapKey, `${open}${prefix}_${nextIdx}${close}`);
  }
  return ctx.corrMap.get(mapKey);
}

export function isPrivateOrSpecialIPv4(ip) {
  const p = ip.split('.').map(Number);
  if (p[0] === 0 || p[0] === 10 || p[0] === 127) return true;
  if (p[0] === 192 && p[1] === 168) return true;
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
  if (p[0] === 169 && p[1] === 254) return true;
  if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true; // CGNAT / Tailscale
  if (p[0] >= 224) return true;
  return false;
}

/**
 * Strictly validates IPv6 Global Unicast (2000::/3), filtering out MAC addresses,
 * timestamps, link-local fe80::, and Docker port mappings like :::3000.
 */
export function isGlobalUnicastIPv6(candidate) {
  if (!candidate || candidate.indexOf(':') === -1) return false;
  if (candidate.startsWith(':::')) return false;
  if (/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(candidate)) return false;
  if (/^\d{1,2}:\d{2}:\d{2}$/.test(candidate)) return false;
  const doubleColonParts = candidate.split('::');
  if (doubleColonParts.length > 2) return false;
  const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
  const right = doubleColonParts.length === 2 && doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
  const totalGroups = left.length + right.length;
  if (doubleColonParts.length === 1 && totalGroups !== 8) return false;
  if (doubleColonParts.length === 2 && (totalGroups === 0 || totalGroups > 7)) return false;
  const allGroups = left.concat(right);
  for (const g of allGroups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return false;
  }
  if (left.length === 0) return false;
  const firstHextet = parseInt(left[0], 16);
  return firstHextet >= 0x2000 && firstHextet <= 0x3fff;
}

const ASCII_FREQ = new Uint16Array(128);

function unicodeShannonEntropy(str) {
  const freq = Object.create(null);
  for (let i = 0; i < str.length; i++) {
    freq[str[i]] = (freq[str[i]] || 0) + 1;
  }
  let e = 0;
  const len = str.length;
  for (const k in freq) {
    const p = freq[k] / len;
    e -= p * Math.log2(p);
  }
  return e;
}

export function shannonEntropy(str) {
  const len = str.length;
  if (len === 0) return 0;
  for (let i = 0; i < len; i++) {
    const code = str.charCodeAt(i);
    if (code >= 128) {
      for (let k = 0; k < i; k++) ASCII_FREQ[str.charCodeAt(k)] = 0;
      return unicodeShannonEntropy(str);
    }
    ASCII_FREQ[code]++;
  }
  let e = 0;
  for (let i = 0; i < len; i++) {
    const code = str.charCodeAt(i);
    const count = ASCII_FREQ[code];
    if (count > 0) {
      ASCII_FREQ[code] = 0;
      const p = count / len;
      e -= p * Math.log2(p);
    }
  }
  return e;
}

export function isSensitiveKeyName(key) {
  if (!key) return false;
  const clean = key.trim();
  if (SAFE_KEY_RULES.exactSafe.test(clean)) return false;
  if (SENSITIVE_KEY_RULES.exact.test(clean)) return true;
  if (SENSITIVE_KEY_RULES.pattern.test(clean)) return true;
  if (SENSITIVE_KEY_RULES.trailingSuffix.test(clean) && !SENSITIVE_KEY_RULES.safeTrailingExclusions.test(clean)) {
    return true;
  }
  return false;
}

export function isCookieKeyName(key) {
  return Boolean(key && HEADER_RULES.cookieKey.test(key.trim()));
}

export function isAuthHeaderKeyName(key) {
  return Boolean(key && HEADER_RULES.authHeaderKey.test(key.trim()));
}

export function isSecretFileKey(key) {
  return Boolean(key && SAFE_KEY_RULES.secretFileKey.test(key));
}

export function isFilePathValue(val) {
  return SAFE_KEY_RULES.filePathValue.test(val);
}

export function shouldSkipSecretValue(val, opts) {
  if (typeof val !== 'string') return true;
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (PLACEHOLDER_RULES.alreadyRedacted.test(trimmed)) return true;
  if (PLACEHOLDER_RULES.envRef.test(trimmed)) return true;
  const envDef = trimmed.match(PLACEHOLDER_RULES.envDefaultInterpolation);
  if (envDef) return shouldSkipSecretValue(envDef[2], opts);
  if (PLACEHOLDER_RULES.safeLiterals.test(trimmed)) return true;
  if (isIgnoredLiteral(trimmed, opts)) return true;
  return false;
}

export function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Precompiles a single combined regular expression and O(1) metadata lookup map
 * for all persistent and session-only custom terms (ordered longest-first).
 */
export function compileCustomTerms(allCustomTerms) {
  if (!Array.isArray(allCustomTerms) || allCustomTerms.length === 0) {
    return { regex: null, termMap: new Map() };
  }
  const sorted = [...allCustomTerms]
    .filter((t) => t && typeof t.value === 'string' && t.value.length > 0)
    .sort((a, b) => b.value.length - a.value.length);

  if (sorted.length === 0) {
    return { regex: null, termMap: new Map() };
  }

  const termMap = new Map();
  const patterns = [];
  for (const termObj of sorted) {
    const key = termObj.value.toLowerCase();
    if (!termMap.has(key)) {
      termMap.set(key, termObj);
      patterns.push(escapeRegex(termObj.value));
    }
  }

  return {
    regex: new RegExp(patterns.join('|'), 'gi'),
    termMap
  };
}

/**
 * Applies custom terms ONLY outside <REDACTED...> / [REDACTED...] placeholders
 * so short custom terms can never corrupt placeholders.
 */
export function applyCustomTermsSafe(text, location, opts, ctx) {
  const compiled = opts.compiledCustomTerms;
  if (!compiled || !compiled.regex || !text) return text;

  compiled.regex.lastIndex = 0;
  if (!compiled.regex.test(text)) return text;

  const replaceSegment = (segment) => {
    compiled.regex.lastIndex = 0;
    return segment.replace(compiled.regex, (match) => {
      const lower = match.toLowerCase();
      const termObj = compiled.termMap.get(lower);
      const isSession = Boolean(termObj && termObj.sessionOnly);
      const ph = makePlaceholder('CUSTOM', lower, opts, ctx);
      ctx.audit.push({
        location,
        rule: isSession ? 'Hidden in session' : 'Custom term',
        detail: `${match.length} chars → ${ph}`
      });
      return ph;
    });
  };

  if (!text.includes('REDACTED')) {
    return replaceSegment(text);
  }

  const parts = text.split(PLACEHOLDER_RULES.tokenSplit);
  let changed = false;

  for (let i = 0; i < parts.length; i++) {
    const segment = parts[i];
    if (!segment || PLACEHOLDER_RULES.alreadyRedacted.test(segment)) continue;
    const replaced = replaceSegment(segment);
    if (replaced !== segment) {
      changed = true;
      parts[i] = replaced;
    }
  }

  return changed ? parts.join('') : text;
}

export function checkSuspiciousEntropy(val, location, opts, ctx) {
  const rawTrimmed = typeof val === 'string' ? val.trim() : '';
  if (!rawTrimmed) return;
  const envDef = rawTrimmed.match(PLACEHOLDER_RULES.envDefaultInterpolation);
  const trimmed = envDef ? envDef[2].trim() : rawTrimmed;

  if (trimmed.length < ENTROPY_RULES.minLength || trimmed.length > ENTROPY_RULES.maxLength) return;
  if (/\s/.test(trimmed)) return;
  if (PLACEHOLDER_RULES.alreadyRedacted.test(trimmed) || PLACEHOLDER_RULES.envRef.test(trimmed)) return;
  if (PLACEHOLDER_RULES.containsPlaceholder.test(trimmed)) return;
  if (isIgnoredLiteral(trimmed, opts)) return;
  if (ENTROPY_RULES.ignoredValuePrefixes.test(trimmed)) return;
  if (ENTROPY_RULES.uuidPattern.test(trimmed)) return;

  const ent = shannonEntropy(trimmed);

  // Pure hex strings (32-128 chars) have a theoretical ceiling of 4.0 bits (typically 3.4-3.85 bits)
  const isPureHex = ENTROPY_RULES.pureHexPattern.test(trimmed) && /[a-f]/i.test(trimmed) && /\d/.test(trimmed);
  if (isPureHex) {
    if (ENTROPY_RULES.nonSecretHashLocation.test(location)) return;
    if (ent >= ENTROPY_RULES.hexThreshold) {
      const dedupeKey = `${trimmed}@@${location}`;
      if (!ctx.suspiciousSeen.has(dedupeKey)) {
        ctx.suspiciousSeen.add(dedupeKey);
        ctx.suspicious.push({
          location,
          reason: `Possible hex key (${ent.toFixed(2)} bits, ${trimmed.length} chars)`,
          rawValue: trimmed
        });
      }
    }
    return;
  }

  const classes = (/[A-Z]/.test(trimmed) ? 1 : 0) + (/[a-z]/.test(trimmed) ? 1 : 0) + (/\d/.test(trimmed) ? 1 : 0);
  if (ent >= ENTROPY_RULES.genericThreshold && classes >= 2) {
    const dedupeKey = `${trimmed}@@${location}`;
    if (!ctx.suspiciousSeen.has(dedupeKey)) {
      ctx.suspiciousSeen.add(dedupeKey);
      ctx.suspicious.push({
        location,
        reason: `High entropy (${ent.toFixed(2)} bits, ${trimmed.length} chars)`,
        rawValue: trimmed
      });
    }
  }
}
