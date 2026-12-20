import { CLI_FLAG_RULES } from '../rules/registry.js';
import {
  isProtectedKey,
  shouldSkipSecretValue,
  makePlaceholder,
  checkSuspiciousEntropy
} from '../rules/helpers.js';
import { redactInlineText } from '../engine/inline.js';
import { redactKeyValue } from '../engine/keyValue.js';

export function sortObjectKeys(obj) {
  if (typeof obj !== 'object' || obj === null) return obj;
  if (Array.isArray(obj)) return obj.map(sortObjectKeys);
  const sorted = {};
  for (const k of Object.keys(obj).sort()) {
    sorted[k] = sortObjectKeys(obj[k]);
  }
  return sorted;
}

export function processJsonNode(node, path, opts, ctx) {
  if (Array.isArray(node)) {
    let pendingCliFlag = null;
    return node.map((item, idx) => {
      const itemPath = `${path}[${idx}]`;
      if (typeof item === 'string') {
        const trimmedItem = item.trim();
        if (pendingCliFlag) {
          const flagName = pendingCliFlag;
          pendingCliFlag = null;
          if (opts.tokens && !trimmedItem.startsWith('-') && !shouldSkipSecretValue(trimmedItem, opts)) {
            const ph = makePlaceholder('SECRET', trimmedItem, opts, ctx);
            ctx.audit.push({
              location: `${itemPath} (${flagName})`,
              rule: 'CLI flag argument',
              detail: `${trimmedItem.length} chars → ${ph}`
            });
            return ph;
          }
        }
        if (CLI_FLAG_RULES.sensitiveFlagName.test(trimmedItem)) {
          pendingCliFlag = trimmedItem;
          return item;
        }
        const eqIdx = item.indexOf('=');
        if (eqIdx > 0 && /^[A-Za-z_][A-Za-z0-9_./-]*$/.test(item.slice(0, eqIdx))) {
          const k = item.slice(0, eqIdx);
          const v = item.slice(eqIdx + 1);
          const newVal = redactKeyValue(k, v, `${path}.${k}`, opts, ctx);
          return `${k}=${newVal}`;
        }
        const afterInline = redactInlineText(item, itemPath, opts, ctx);
        if (afterInline === item && !trimmedItem.startsWith('-')) {
          checkSuspiciousEntropy(trimmedItem, itemPath, opts, ctx);
        }
        return afterInline;
      }
      pendingCliFlag = null;
      return processJsonNode(item, itemPath, opts, ctx);
    });
  }

  if (node !== null && typeof node === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      const childPath = path ? `${path}.${k}` : k;
      if (isProtectedKey(k, opts)) {
        out[k] = v;
        continue;
      }
      if (typeof v === 'string') {
        out[k] = redactKeyValue(k, v, childPath, opts, ctx);
      } else {
        out[k] = processJsonNode(v, childPath, opts, ctx);
      }
    }
    return out;
  }

  return node;
}
