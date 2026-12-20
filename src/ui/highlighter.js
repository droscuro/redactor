import { PLACEHOLDER_RULES } from '../rules/registry.js';
import { escapeRegex } from '../rules/helpers.js';

/**
 * Precompiles a single longest-first RegExp for highlighting suspicious high-entropy values
 * so multi-thousand-line views compile the matcher once per render instead of once per line.
 */
export function compileSuspiciousRegex(suspiciousValues = []) {
  if (suspiciousValues instanceof RegExp) return suspiciousValues;
  const uniqueSusp = Array.from(new Set((suspiciousValues || []).filter(Boolean)))
    .sort((a, b) => b.length - a.length);
  return uniqueSusp.length > 0
    ? new RegExp(`(${uniqueSusp.map(escapeRegex).join('|')})`, 'g')
    : null;
}

/**
 * Tokenizes a single line of redacted output into plain text, green redacted placeholders,
 * and amber suspicious high-entropy candidates without ever using innerHTML.
 */
export function tokenizeHighlightLine(line, suspiciousValuesOrRegex = null) {
  if (!line) return [{ type: 'text', value: '' }];

  const suspRe = suspiciousValuesOrRegex instanceof RegExp
    ? suspiciousValuesOrRegex
    : compileSuspiciousRegex(suspiciousValuesOrRegex);

  const hasRedacted = line.includes('REDACTED');
  if (!hasRedacted) {
    if (!suspRe) return [{ type: 'text', value: line }];
    suspRe.lastIndex = 0;
    if (!suspRe.test(line)) return [{ type: 'text', value: line }];
  }

  const placeholderParts = hasRedacted ? line.split(PLACEHOLDER_RULES.tokenSplit) : [line];
  const tokens = [];

  for (const part of placeholderParts) {
    if (!part) continue;
    if (hasRedacted && (part.startsWith('<REDACTED') || part.startsWith('[REDACTED')) && PLACEHOLDER_RULES.alreadyRedacted.test(part)) {
      tokens.push({ type: 'redacted', value: part });
      continue;
    }

    if (!suspRe) {
      tokens.push({ type: 'text', value: part });
      continue;
    }

    suspRe.lastIndex = 0;
    const subParts = part.split(suspRe);
    for (let i = 0; i < subParts.length; i++) {
      const sub = subParts[i];
      if (!sub) continue;
      if (i % 2 === 1) {
        tokens.push({ type: 'suspicious', value: sub });
      } else {
        tokens.push({ type: 'text', value: sub });
      }
    }
  }

  return tokens.length > 0 ? tokens : [{ type: 'text', value: '' }];
}

const MYERS_HUNK_MAX_D = 600;

/**
 * Finds monotonic unique common lines (Patience Diff anchors) in O((N + M) log K)
 * to partition large files into tiny independent hunks before running Myers diff.
 */
function findUniqueCommonAnchors(midA, midB) {
  const countA = new Map();
  const indexA = new Map();
  for (let i = 0; i < midA.length; i++) {
    const line = midA[i];
    const c = (countA.get(line) || 0) + 1;
    countA.set(line, c);
    if (c === 1) indexA.set(line, i);
  }

  const countB = new Map();
  const indexB = new Map();
  for (let j = 0; j < midB.length; j++) {
    const line = midB[j];
    if (countA.get(line) !== 1) continue;
    const c = (countB.get(line) || 0) + 1;
    countB.set(line, c);
    if (c === 1) indexB.set(line, j);
  }

  const pairs = [];
  for (const [line, j] of indexB.entries()) {
    if (countB.get(line) === 1) {
      pairs.push({ i: indexA.get(line), j });
    }
  }
  if (pairs.length === 0) return [];

  // pairs are ordered by ascending j; extract Longest Increasing Subsequence on i
  const tailsIdx = [];
  const prev = new Int32Array(pairs.length).fill(-1);

  for (let p = 0; p < pairs.length; p++) {
    const val = pairs[p].i;
    let lo = 0;
    let hi = tailsIdx.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (pairs[tailsIdx[mid]].i < val) lo = mid + 1;
      else hi = mid;
    }
    if (lo > 0) prev[p] = tailsIdx[lo - 1];
    tailsIdx[lo] = p;
  }

  const anchors = [];
  let cur = tailsIdx[tailsIdx.length - 1];
  while (cur !== -1) {
    anchors.push(pairs[cur]);
    cur = prev[cur];
  }
  anchors.reverse();
  return anchors;
}

function appendMyersHunk(a, startA, lenA, b, startB, lenB, rows) {
  let s = 0;
  const minL = Math.min(lenA, lenB);
  while (s < minL && a[startA + s] === b[startB + s]) {
    rows.push({ type: 'same', lineNoIn: startA + s + 1, lineNoOut: startB + s + 1, text: b[startB + s] });
    s++;
  }

  let eA = lenA - 1;
  let eB = lenB - 1;
  while (eA >= s && eB >= s && a[startA + eA] === b[startB + eB]) {
    eA--;
    eB--;
  }

  const baseA = startA + s;
  const baseB = startB + s;
  const N = eA - s + 1;
  const M = eB - s + 1;

  if (N === 0 && M > 0) {
    for (let j = 0; j < M; j++) {
      rows.push({ type: 'added', lineNoIn: null, lineNoOut: baseB + j + 1, text: b[baseB + j] });
    }
  } else if (M === 0 && N > 0) {
    for (let i = 0; i < N; i++) {
      rows.push({ type: 'removed', lineNoIn: baseA + i + 1, lineNoOut: null, text: a[baseA + i] });
    }
  } else if (N > 0 && M > 0) {
    const limit = Math.min(N + M, MYERS_HUNK_MAX_D);
    const vOffset = limit + 1;
    const v = new Int32Array(2 * vOffset + 1);
    const trace = [];
    let foundD = -1;

    outer: for (let d = 0; d <= limit; d++) {
      for (let k = -d; k <= d; k += 2) {
        const kIdx = k + vOffset;
        let x;
        if (k === -d || (k !== d && v[kIdx - 1] < v[kIdx + 1])) {
          x = v[kIdx + 1];
        } else {
          x = v[kIdx - 1] + 1;
        }
        let y = x - k;
        while (x < N && y < M && a[baseA + x] === b[baseB + y]) {
          x++;
          y++;
        }
        v[kIdx] = x;
        if (x >= N && y >= M) {
          trace.push(v.slice(vOffset - d, vOffset + d + 1));
          foundD = d;
          break outer;
        }
      }
      trace.push(v.slice(vOffset - d, vOffset + d + 1));
    }

    if (foundD !== -1) {
      const ops = [];
      let x = N;
      let y = M;
      for (let d = foundD; d > 0; d--) {
        const k = x - y;
        const prevV = trace[d - 1];
        const prevOffset = d - 1;
        let prevK;
        if (k === -d || (k !== d && prevV[k - 1 + prevOffset] < prevV[k + 1 + prevOffset])) {
          prevK = k + 1;
        } else {
          prevK = k - 1;
        }
        const prevX = prevV[prevK + prevOffset];
        const prevY = prevX - prevK;
        while (x > prevX && y > prevY) {
          x--;
          y--;
          ops.push({ type: 'same', i: x, j: y });
        }
        if (x === prevX) {
          y--;
          ops.push({ type: 'added', i: null, j: y });
        } else {
          x--;
          ops.push({ type: 'removed', i: x, j: null });
        }
      }
      while (x > 0 && y > 0) {
        x--;
        y--;
        ops.push({ type: 'same', i: x, j: y });
      }
      for (let idx = ops.length - 1; idx >= 0; idx--) {
        const op = ops[idx];
        if (op.type === 'same') {
          rows.push({ type: 'same', lineNoIn: baseA + op.i + 1, lineNoOut: baseB + op.j + 1, text: b[baseB + op.j] });
        } else if (op.type === 'removed') {
          rows.push({ type: 'removed', lineNoIn: baseA + op.i + 1, lineNoOut: null, text: a[baseA + op.i] });
        } else {
          rows.push({ type: 'added', lineNoIn: null, lineNoOut: baseB + op.j + 1, text: b[baseB + op.j] });
        }
      }
    } else {
      const maxMid = Math.max(N, M);
      for (let k = 0; k < maxMid; k++) {
        if (k < N && k < M && a[baseA + k] === b[baseB + k]) {
          rows.push({ type: 'same', lineNoIn: baseA + k + 1, lineNoOut: baseB + k + 1, text: b[baseB + k] });
        } else {
          if (k < N) rows.push({ type: 'removed', lineNoIn: baseA + k + 1, lineNoOut: null, text: a[baseA + k] });
          if (k < M) rows.push({ type: 'added', lineNoIn: null, lineNoOut: baseB + k + 1, text: b[baseB + k] });
        }
      }
    }
  }

  for (let i = eA + 1, j = eB + 1; i < lenA; i++, j++) {
    rows.push({ type: 'same', lineNoIn: startA + i + 1, lineNoOut: startB + j + 1, text: b[startB + j] });
  }
}

/**
 * Computes an exact, ultra-fast line diff between original input and redacted output
 * using prefix/suffix trimming + Patience unique-line anchoring + Myers' O((M + N) * D)
 * shortest-edit-script algorithm on each hunk.
 */
export function computeLineDiff(inputText, outputText) {
  const cleanIn = (inputText || '').replace(/^\uFEFF+/, '');
  const cleanOut = outputText || '';
  if (!cleanIn && !cleanOut) return [];

  const a = cleanIn.split(/\r?\n/);
  const b = cleanOut.split(/\r?\n/);

  let start = 0;
  const minLen = Math.min(a.length, b.length);
  while (start < minLen && a[start] === b[start]) start++;

  let endA = a.length - 1;
  let endB = b.length - 1;
  while (endA >= start && endB >= start && a[endA] === b[endB]) {
    endA--;
    endB--;
  }

  const rows = [];
  for (let i = 0; i < start; i++) {
    rows.push({ type: 'same', lineNoIn: i + 1, lineNoOut: i + 1, text: b[i] });
  }

  const midLenA = endA - start + 1;
  const midLenB = endB - start + 1;

  if (midLenA > 0 || midLenB > 0) {
    if (midLenA + midLenB <= 160) {
      appendMyersHunk(a, start, midLenA, b, start, midLenB, rows);
    } else {
      const midA = a.slice(start, endA + 1);
      const midB = b.slice(start, endB + 1);
      const anchors = findUniqueCommonAnchors(midA, midB);

      let curA = 0;
      let curB = 0;
      for (const anc of anchors) {
        if (anc.i > curA || anc.j > curB) {
          appendMyersHunk(a, start + curA, anc.i - curA, b, start + curB, anc.j - curB, rows);
        }
        rows.push({
          type: 'same',
          lineNoIn: start + anc.i + 1,
          lineNoOut: start + anc.j + 1,
          text: b[start + anc.j]
        });
        curA = anc.i + 1;
        curB = anc.j + 1;
      }
      if (curA < midLenA || curB < midLenB) {
        appendMyersHunk(a, start + curA, midLenA - curA, b, start + curB, midLenB - curB, rows);
      }
    }
  }

  for (let i = endA + 1, j = endB + 1; i < a.length; i++, j++) {
    rows.push({ type: 'same', lineNoIn: i + 1, lineNoOut: j + 1, text: b[j] });
  }

  return rows;
}
