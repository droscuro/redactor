import {
  PLACEHOLDER_RULES,
  SENSITIVE_KEY_RULES,
  HEADER_RULES,
  NETWORK_IDENTITY_RULES,
  SHELL_SECRET_RULES,
  ENTROPY_RULES
} from '../rules/registry.js';
import {
  isProtectedKey,
  isSecretFileKey,
  isFilePathValue,
  isSensitiveKeyName,
  isIgnoredLiteral,
  shouldSkipSecretValue,
  makePlaceholder,
  shannonEntropy
} from '../rules/helpers.js';

const SHELL_SPECIAL_EXPANSION_RE = /^\$(?:\d+|[@*#?$-]|\([\s\S]*\))$|^`[\s\S]*`$/;
const PUBLIC_KEY_MATERIAL_RE = /^(?:-----BEGIN (?:PUBLIC KEY|CERTIFICATE|RSA PUBLIC KEY|EC PUBLIC KEY)-----|ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-)/i;
const SHELL_ENV_VAR_PATH_RE = /^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$/;
const SHELL_OP_START_RE = /^[;|&<>()`\r\n]/;
const PLACEHOLDER_AT_START_RE = /^(?:<REDACTED(?:_[A-Z0-9-]+)*>|\[REDACTED(?:_[A-Z0-9-]+)*\])/i;
const SHELL_PREFIX_ENV_REST_RE = /^[^\s"']+\s+(?:[A-Za-z_][A-Za-z0-9_]*=|sudo\b|env\b|restic\b|borg\b|docker\b|podman\b|kubectl\b|curl\b|wget\b|bash\b|sh\b|zsh\b|python[23]?\b|node\b|ssh\b|scp\b|rsync\b|openssl\b|gpg2?\b|mysql\b|mariadb\b|psql\b|aws\b|rclone\b)/;

/**
 * Returns true when an unquoted `KEY=VAL ...` line looks like a shell command prefixed with
 * one or more inline environment assignments (e.g. `AWS_ACCESS_KEY_ID=a AWS_SECRET_ACCESS_KEY=b restic check`),
 * so parsers delegate it to `redactInlineShellAssignments` instead of swallowing trailing tokens.
 */
export function isShellPrefixEnvLine(prefix, rest) {
  return !/export\s/.test(prefix) && SHELL_PREFIX_ENV_REST_RE.test(rest);
}

/**
 * Strips outer shell quoting wrappers (including bash -c escaped '\''...'\'') from a path or word.
 */
function unwrapShellWord(raw) {
  let s = typeof raw === 'string' ? raw.trim() : '';
  if (!s) return '';
  if (s.length >= 8 && s.startsWith("'\\''") && s.endsWith("'\\''")) {
    return s.slice(4, -4);
  }
  if (s.length >= 4 && s.startsWith('\\"') && s.endsWith('\\"')) {
    return s.slice(2, -2);
  }
  if (s.length >= 3 && s.startsWith("$'") && s.endsWith("'")) {
    return s.slice(2, -1);
  }
  if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) {
    return s.slice(1, -1);
  }
  return s;
}

/**
 * Determines whether a shell redirection or `tee` target path points to a raw secret/password/key file
 * (such as `/etc/restic-b2/b2.pass`, `/run/secrets/db_pass`, or `$B2_PASS_FILE`),
 * while excluding structured config files (`.env`, `.yml`, `.json`, `.service`, `.sh`) and public keys/certs.
 */
export function isRawSecretFilePath(rawPath) {
  let clean = unwrapShellWord(rawPath).replace(/[;),}]+$/, '').trim();
  if (!clean) return false;

  // Shell variable holding a secret file path (e.g. > "$B2_PASS_FILE" or > "${DB_PASSWORD_FILE}")
  const varMatch = clean.match(SHELL_ENV_VAR_PATH_RE);
  if (varMatch) {
    const varName = varMatch[1] || varMatch[2];
    if (SHELL_SECRET_RULES.publicFileStem.test(varName)) return false;
    return SHELL_SECRET_RULES.secretPathVarName.test(varName);
  }

  // Ignore special device paths and fd targets
  if (/^(?:\/dev\/(?:null|stdout|stderr|tty|zero)|&\d+|-)$/.test(clean)) {
    return false;
  }

  const slashIdx = Math.max(clean.lastIndexOf('/'), clean.lastIndexOf('\\'));
  const base = slashIdx >= 0 ? clean.slice(slashIdx + 1) : clean;
  if (!base || base === '.' || base === '..') return false;

  if (SHELL_SECRET_RULES.nonSecretFileExt.test(base)) return false;
  if (SHELL_SECRET_RULES.publicFileStem.test(base)) return false;

  if (SHELL_SECRET_RULES.secretFileExt.test(base)) return true;
  if (SHELL_SECRET_RULES.secretDotfile.test(base)) return true;
  if (SHELL_SECRET_RULES.secretDirPath.test(clean)) return true;

  // Files with no extension or generic text/data extension whose basename stem indicates a secret
  const dotSearch = base.startsWith('.') ? base.slice(1) : base;
  const hasExt = dotSearch.includes('.');
  if (!hasExt || SHELL_SECRET_RULES.genericTextExt.test(base)) {
    const stem = base.replace(SHELL_SECRET_RULES.genericTextExt, '');
    if (SHELL_SECRET_RULES.secretFileStem.test(stem)) return true;
  }

  return false;
}

/**
 * Reads a single shell token starting at or after `startIdx` in O(token length) linear time.
 * Supports shell-escaped single quotes ('\''), escaped double quotes (\"), ANSI-C quotes ($'...'),
 * standard double/single quotes, already-redacted placeholders, and unquoted bare words.
 */
export function readShellToken(str, startIdx, options = {}) {
  const len = str.length;
  let i = startIdx;
  if (!options.noSkipWs) {
    while (i < len && (str[i] === ' ' || str[i] === '\t')) i++;
  }
  if (i >= len) return null;

  const ch = str[i];

  // 0. Atomic placeholder token (<REDACTED...> or [REDACTED...]) for strict idempotency
  if (ch === '<' || ch === '[') {
    const phMatch = str.slice(i, i + 64).match(PLACEHOLDER_AT_START_RE);
    if (phMatch) {
      return {
        start: i,
        end: i + phMatch[0].length,
        open: '',
        inner: phMatch[0],
        close: '',
        raw: phMatch[0]
      };
    }
  }

  if (SHELL_OP_START_RE.test(ch)) return null;

  // 1. Bash-escaped single quote inside single-quoted string: '\''VALUE'\''
  if (str.startsWith("'\\''", i)) {
    const closeIdx = str.indexOf("'\\''", i + 4);
    if (closeIdx !== -1) {
      return {
        start: i,
        end: closeIdx + 4,
        open: "'\\''",
        inner: str.slice(i + 4, closeIdx),
        close: "'\\''",
        raw: str.slice(i, closeIdx + 4)
      };
    }
  }

  // 2. Backslash-escaped double quote: \"VALUE\"
  if (str.startsWith('\\"', i)) {
    let j = i + 2;
    while (j < len) {
      if (str[j] === '\\' && j + 1 < len) {
        if (str[j + 1] === '"') {
          return {
            start: i,
            end: j + 2,
            open: '\\"',
            inner: str.slice(i + 2, j),
            close: '\\"',
            raw: str.slice(i, j + 2)
          };
        }
        j += 2;
        continue;
      }
      if (str[j] === '\r' || str[j] === '\n') break;
      j++;
    }
  }

  // 3. ANSI-C quote: $'VALUE'
  if (str.startsWith("$'", i)) {
    let j = i + 2;
    while (j < len) {
      if (str[j] === '\\' && j + 1 < len) {
        j += 2;
        continue;
      }
      if (str[j] === "'") {
        return {
          start: i,
          end: j + 1,
          open: "$'",
          inner: str.slice(i + 2, j),
          close: "'",
          raw: str.slice(i, j + 1)
        };
      }
      if (str[j] === '\r' || str[j] === '\n') break;
      j++;
    }
  }

  // 4. Double-quoted string: "VALUE"
  if (ch === '"') {
    if (options.stopAtDoubleQuote) return null;
    let j = i + 1;
    while (j < len) {
      if (str[j] === '\\' && j + 1 < len) {
        j += 2;
        continue;
      }
      if (str[j] === '"') {
        return {
          start: i,
          end: j + 1,
          open: '"',
          inner: str.slice(i + 1, j),
          close: '"',
          raw: str.slice(i, j + 1)
        };
      }
      if (str[j] === '\r' || str[j] === '\n') break;
      j++;
    }
    return null;
  }

  // 5. Single-quoted string: 'VALUE'
  if (ch === "'") {
    if (options.stopAtSingleQuote) return null;
    const closeIdx = str.indexOf("'", i + 1);
    if (closeIdx !== -1 && !/[\r\n]/.test(str.slice(i + 1, closeIdx))) {
      return {
        start: i,
        end: closeIdx + 1,
        open: "'",
        inner: str.slice(i + 1, closeIdx),
        close: "'",
        raw: str.slice(i, closeIdx + 1)
      };
    }
    return null;
  }

  // 6. Bare unquoted shell word
  let j = i;
  while (j < len) {
    const c = str[j];
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n' ||
        c === ';' || c === '|' || c === '&' || c === '>' || c === '<' ||
        c === '(' || c === ')' || c === '`' || c === '"' || c === "'") {
      break;
    }
    if (options.stopAtComma && c === ',') break;
    if (options.stopAtBracket && (c === ']' || c === '}')) break;
    j++;
  }
  if (j === i) return null;

  const val = str.slice(i, j);
  return {
    start: i,
    end: j,
    open: '',
    inner: val,
    close: '',
    raw: val
  };
}

function isShellSecretSkipped(val, opts) {
  if (typeof val !== 'string') return true;
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (shouldSkipSecretValue(trimmed, opts)) return true;
  if (SHELL_SPECIAL_EXPANSION_RE.test(trimmed)) return true;
  if (PUBLIC_KEY_MATERIAL_RE.test(trimmed)) return true;
  return false;
}

function redactShellSecretPayload(inner, location, ruleName, opts, ctx, options = {}) {
  let core = inner;
  let trailNewline = '';
  if (options.preserveTrailingNewline) {
    const nlMatch = core.match(/((?:\\r)?\\n)+$/);
    if (nlMatch) {
      trailNewline = nlMatch[0];
      core = core.slice(0, core.length - trailNewline.length);
    }
  }

  if (options.userPassPairs && core.includes(':')) {
    const sepRe = /(\\n|\n)/;
    const parts = core.split(sepRe);
    let changed = false;
    for (let k = 0; k < parts.length; k += 2) {
      const entry = parts[k];
      const colonIdx = entry.indexOf(':');
      if (colonIdx <= 0) continue;
      const user = entry.slice(0, colonIdx);
      const pass = entry.slice(colonIdx + 1);
      if (isShellSecretSkipped(pass, opts)) continue;
      const ph = makePlaceholder('SECRET', pass, opts, ctx);
      ctx.audit.push({ location, rule: ruleName, detail: `${pass.length} chars → ${ph}` });
      parts[k] = `${user}:${ph}`;
      changed = true;
    }
    return changed ? `${parts.join('')}${trailNewline}` : null;
  }

  // Selective shell fallback: "${RESTIC_PASSWORD:-HardcodedFallback}"
  const envDef = core.trim().match(PLACEHOLDER_RULES.envDefaultInterpolation);
  if (envDef) {
    const fallback = envDef[2];
    if (isShellSecretSkipped(fallback, opts)) return null;
    const ph = makePlaceholder('SECRET', fallback.trim(), opts, ctx);
    ctx.audit.push({ location, rule: ruleName, detail: `${fallback.trim().length} chars → ${ph}` });
    return `${envDef[1]}${ph}${envDef[3]}${trailNewline}`;
  }

  if (isShellSecretSkipped(core, opts)) return null;
  const ph = makePlaceholder('SECRET', core, opts, ctx);
  ctx.audit.push({ location, rule: ruleName, detail: `${core.length} chars → ${ph}` });
  return `${ph}${trailNewline}`;
}

function applyEdits(str, edits) {
  if (!edits || edits.length === 0) return str;
  const sorted = [...edits].sort((a, b) => a.start - b.start);
  const nonOverlapping = [];
  let lastEnd = -1;
  for (const e of sorted) {
    if (e.start >= lastEnd) {
      nonOverlapping.push(e);
      lastEnd = e.end;
    }
  }
  let out = '';
  let cursor = 0;
  for (const e of nonOverlapping) {
    out += str.slice(cursor, e.start) + e.replacement;
    cursor = e.end;
  }
  return out + str.slice(cursor);
}

/**
 * Parses tokens and file redirections of a single shell simple command starting at `pos`
 * up to the next control operator (`;`, `&&`, `||`, `|`, `)`, `}`, or EOL).
 */
function parseSimpleCommand(str, pos) {
  const len = str.length;
  const tokens = [];
  const redirects = [];
  let i = pos;

  while (i < len) {
    while (i < len && (str[i] === ' ' || str[i] === '\t')) i++;
    if (i >= len) break;

    const ch = str[i];
    if (ch === ';' || ch === ')' || ch === '}' || ch === '\r' || ch === '\n') {
      return { tokens, redirects, stopOp: ch, nextPos: i };
    }
    if (ch === '|') {
      if (str[i + 1] === '|') return { tokens, redirects, stopOp: '||', nextPos: i };
      return { tokens, redirects, stopOp: '|', nextPos: i };
    }
    if (ch === '&') {
      if (str[i + 1] === '&') return { tokens, redirects, stopOp: '&&', nextPos: i };
      if (str[i + 1] === '>') {
        // &> file redirection
        i += 2;
        if (str[i] === '>') i++;
        const target = readShellToken(str, i);
        if (target) {
          redirects.push(target);
          i = target.end;
          continue;
        }
      }
      return { tokens, redirects, stopOp: '&', nextPos: i };
    }
    if (ch === '>') {
      i++;
      if (str[i] === '>' || str[i] === '|') i++;
      if (str[i] === '&') {
        i++;
        while (i < len && /\d/.test(str[i])) i++;
        continue;
      }
      const target = readShellToken(str, i);
      if (target) {
        redirects.push(target);
        i = target.end;
      }
      continue;
    }
    // Numeric fd redirect like 1> /path or 2>/dev/null
    if ((ch === '1' || ch === '2') && str[i + 1] === '>') {
      const fd = ch;
      i += 2;
      if (str[i] === '>' || str[i] === '|') i++;
      if (str[i] === '&') {
        i++;
        while (i < len && /\d/.test(str[i])) i++;
        continue;
      }
      const target = readShellToken(str, i);
      if (target) {
        if (fd === '1') redirects.push(target);
        i = target.end;
      }
      continue;
    }
    if (ch === '<') {
      const phMatch = str.slice(i, i + 64).match(PLACEHOLDER_AT_START_RE);
      if (phMatch) {
        const end = i + phMatch[0].length;
        tokens.push({ start: i, end, open: '', inner: phMatch[0], close: '', raw: phMatch[0] });
        i = end;
        continue;
      }
      if (str.startsWith('<<<', i)) {
        return { tokens, redirects, stopOp: '<<<', nextPos: i };
      }
      i++;
      if (str[i] === '<') {
        i++;
        if (str[i] === '-') i++;
      }
      const target = readShellToken(str, i);
      if (target) {
        i = target.end;
      }
      continue;
    }

    const tok = readShellToken(str, i);
    if (!tok) {
      // Unclosed quote (e.g. closing quote of outer bash -c '...') ends this simple command
      return { tokens, redirects, stopOp: ch, nextPos: i };
    }
    tokens.push(tok);
    i = tok.end;
  }

  return { tokens, redirects, stopOp: '', nextPos: i };
}

/**
 * Inspects a command token list (stripping `sudo`/`doas`/`env`/`command` wrappers)
 * to check if it represents a secret file write (`tee <secret_file>`) or a credential stdin sink.
 */
function classifyCommandSink(tokens, redirects) {
  for (const r of redirects) {
    if (isRawSecretFilePath(r.inner)) {
      return { kind: 'file', rule: 'Shell redirect to secret file', target: r.inner };
    }
  }

  let idx = 0;
  while (idx < tokens.length) {
    const w = tokens[idx].inner;
    if (w === 'sudo' || w === 'doas') {
      idx++;
      while (idx < tokens.length && tokens[idx].inner.startsWith('-')) {
        const flag = tokens[idx].inner;
        // `sudo -S` reads password from stdin!
        if (/^-[A-Za-z]*S[A-Za-z]*$/.test(flag) || flag === '--stdin') {
          return { kind: 'stdin', rule: 'Shell secret piped to sudo -S', target: 'sudo -S' };
        }
        idx++;
        if (flag === '-u' || flag === '-g' || flag === '-C' || flag === '-p' || flag === '-r' || flag === '-t') {
          idx++;
        }
      }
      continue;
    }
    if (w === 'env' || w === 'command' || w === 'builtin') {
      idx++;
      while (idx < tokens.length && (tokens[idx].inner.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx].inner))) {
        idx++;
      }
      continue;
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
      idx++;
      continue;
    }
    break;
  }

  if (idx >= tokens.length) return null;
  const cmd = tokens[idx].inner.replace(/^.*\//, '');
  const rest = tokens.slice(idx + 1).map((t) => t.inner);

  if (cmd === 'tee') {
    for (const arg of rest) {
      if (arg.startsWith('-')) continue;
      if (isRawSecretFilePath(arg)) {
        return { kind: 'file', rule: 'Shell pipe to secret file (tee)', target: arg };
      }
    }
    return null;
  }

  if (cmd === 'chpasswd') {
    return { kind: 'chpasswd', rule: 'Shell password piped to chpasswd', target: 'chpasswd' };
  }
  if (cmd === 'passwd') {
    return { kind: 'stdin', rule: 'Shell password piped to passwd', target: 'passwd' };
  }
  if ((cmd === 'docker' || cmd === 'podman') && rest[0] === 'secret' && rest[1] === 'create') {
    return { kind: 'stdin', rule: `Shell secret piped to ${cmd} secret create`, target: `${cmd} secret create` };
  }
  if (cmd === 'wg' && rest[0] === 'pubkey') {
    return { kind: 'stdin', rule: 'WireGuard private key piped to wg pubkey', target: 'wg pubkey' };
  }
  if (cmd === 'htpasswd' && rest.some((a) => /^-[A-Za-z]*i[A-Za-z]*$/.test(a))) {
    return { kind: 'stdin', rule: 'Shell password piped to htpasswd -i', target: 'htpasswd -i' };
  }
  if (cmd === 'cryptsetup') {
    return { kind: 'stdin', rule: 'Passphrase piped to cryptsetup', target: 'cryptsetup' };
  }
  if ((cmd === 'gpg' || cmd === 'gpg2') && rest.some((a) => a === '--passphrase-fd' || a.startsWith('--passphrase-fd='))) {
    return { kind: 'stdin', rule: 'Passphrase piped to gpg', target: 'gpg' };
  }
  if (cmd === 'openssl') {
    for (let k = 0; k < rest.length; k++) {
      if ((rest[k] === '-pass' || rest[k] === '-passin' || rest[k] === '-passout') && rest[k + 1] === 'stdin') {
        return { kind: 'stdin', rule: 'Passphrase piped to openssl', target: 'openssl' };
      }
    }
  }

  // Pass-through filter commands (e.g. `echo 'secret' | tr -d '\n' > /etc/app/b2.pass`)
  if (cmd === 'tr' || cmd === 'cat' || cmd === 'head' || cmd === 'tail') {
    return { kind: 'passthrough', cmd };
  }

  return null;
}

/**
 * Resolves a downstream pipe chain (up to 3 stages) to detect secret file writes or credential sinks.
 */
function resolvePipeSink(line, pipeIdx, depth = 0) {
  if (depth > 2) return null;
  const parsed = parseSimpleCommand(line, pipeIdx + 1);
  const sink = classifyCommandSink(parsed.tokens, parsed.redirects);
  if (sink && sink.kind !== 'passthrough') {
    return sink;
  }
  if (sink && sink.kind === 'passthrough' && parsed.stopOp === '|') {
    return resolvePipeSink(line, parsed.nextPos, depth + 1);
  }
  return null;
}

function isCommandBoundaryBefore(str, idx) {
  if (idx === 0) return true;
  const prev = str[idx - 1];
  return prev === ' ' || prev === '\t' || prev === ';' || prev === '|' ||
    prev === '&' || prev === '(' || prev === '{' || prev === "'" ||
    prev === '"' || prev === '`';
}

/**
 * Redacts shell commands that write literal secrets to secret files or pass secrets
 * to credential-accepting commands (`printf`, `echo`, `tee`, `<<<`, `chpasswd`, `htpasswd`,
 * `mosquitto_passwd`, `sshpass`, `openssl -pass pass:`, `mysql -p...`).
 */
export function redactShellSecrets(line, location, opts, ctx) {
  if (!line || !opts.tokens) return line;
  const edits = [];

  // 1. printf / echo writing to secret file (> / >> / >|) or piping (|) into secret sink
  if ((line.includes('printf') || line.includes('echo')) && (line.includes('>') || line.includes('|'))) {
    const cmdRe = /\b(printf|echo)\b/g;
    let m;
    while ((m = cmdRe.exec(line)) !== null) {
      if (!isCommandBoundaryBefore(line, m.index)) continue;
      const cmdName = m[1];
      const parsed = parseSimpleCommand(line, m.index + cmdName.length);

      let sink = null;
      for (const r of parsed.redirects) {
        if (isRawSecretFilePath(r.inner)) {
          sink = { kind: 'file', rule: 'Shell redirect to secret file', target: r.inner };
          break;
        }
      }
      // Also check leading redirection right before `printf` / `echo` (e.g. `> /etc/app/b2.pass printf ...`)
      if (!sink && m.index > 0) {
        const before = line.slice(0, m.index);
        const leadRedir = before.match(/(?:^|[\s;|&({])(?:1)?(?:>>|>\||>)\s*([^\s;|&<>()]+)\s+$/);
        if (leadRedir && isRawSecretFilePath(leadRedir[1])) {
          sink = { kind: 'file', rule: 'Shell redirect to secret file', target: leadRedir[1] };
        }
      }
      if (!sink && parsed.stopOp === '|') {
        sink = resolvePipeSink(line, parsed.nextPos, 0);
      }
      if (!sink) continue;

      const args = parsed.tokens;
      let secretArgs = [];
      let preserveTrailingNewline = false;

      if (cmdName === 'printf') {
        let aIdx = 0;
        let writesToVar = false;
        while (aIdx < args.length) {
          const w = args[aIdx].inner;
          if (w === '--') {
            aIdx++;
            break;
          }
          if (w === '-v') {
            writesToVar = true;
            break;
          }
          break;
        }
        if (writesToVar) continue;
        const posArgs = args.slice(aIdx);
        if (posArgs.length >= 2 && posArgs[0].inner.includes('%')) {
          secretArgs = posArgs.slice(1);
        } else if (posArgs.length >= 1) {
          secretArgs = posArgs;
          preserveTrailingNewline = true;
        }
      } else {
        // echo [-n] [-e] [-E] [--] ARGS...
        let aIdx = 0;
        while (aIdx < args.length) {
          const w = args[aIdx].inner;
          if (w === '--') {
            aIdx++;
            break;
          }
          if (args[aIdx].open === '' && /^-[neE]+$/.test(w)) {
            aIdx++;
            continue;
          }
          break;
        }
        secretArgs = args.slice(aIdx);
        preserveTrailingNewline = true;
      }

      for (const argTok of secretArgs) {
        const redactedInner = redactShellSecretPayload(argTok.inner, location, sink.rule, opts, ctx, {
          preserveTrailingNewline,
          userPassPairs: sink.kind === 'chpasswd'
        });
        if (redactedInner !== null) {
          edits.push({
            start: argTok.start,
            end: argTok.end,
            replacement: `${argTok.open}${redactedInner}${argTok.close}`
          });
        }
      }

      if (parsed.nextPos > cmdRe.lastIndex) {
        cmdRe.lastIndex = parsed.nextPos;
      }
    }
  }

  // 2. Here-strings: `tee /etc/restic-b2/b2.pass <<< 'SECRET'`, `chpasswd <<< 'root:SECRET'`, `cat <<< 'SECRET' > b2.pass`
  if (line.includes('<<<')) {
    let searchFrom = 0;
    let lastSegFloor = 0;
    while (searchFrom < line.length) {
      const hsIdx = line.indexOf('<<<', searchFrom);
      if (hsIdx === -1) break;
      searchFrom = hsIdx + 3;

      const valueTok = readShellToken(line, hsIdx + 3);
      if (!valueTok) {
        lastSegFloor = hsIdx + 3;
        continue;
      }

      // Find start of current simple command segment before <<< (bounded by lastSegFloor for O(N) time)
      let segStart = lastSegFloor;
      for (let k = hsIdx - 1; k >= lastSegFloor; k--) {
        const c = line[k];
        if (c === ';' || c === '|' || c === '&' || c === '(' || c === '{') {
          segStart = k + 1;
          break;
        }
      }
      const beforeCmd = parseSimpleCommand(line, segStart);
      const afterCmd = parseSimpleCommand(line, valueTok.end);
      lastSegFloor = Math.max(valueTok.end, afterCmd.nextPos);
      searchFrom = lastSegFloor;

      const allRedirects = beforeCmd.redirects.concat(afterCmd.redirects);
      const sink = classifyCommandSink(beforeCmd.tokens, allRedirects);
      if (!sink || sink.kind === 'passthrough') continue;

      const redactedInner = redactShellSecretPayload(valueTok.inner, location, sink.rule, opts, ctx, {
        userPassPairs: sink.kind === 'chpasswd'
      });
      if (redactedInner !== null) {
        edits.push({
          start: valueTok.start,
          end: valueTok.end,
          replacement: `${valueTok.open}${redactedInner}${valueTok.close}`
        });
      }
    }
  }

  // 3. Direct credential-accepting CLI commands (htpasswd -b, mosquitto_passwd -b, sshpass -p, openssl -pass pass:, mysql -p...)
  if (line.includes('htpasswd')) {
    const re = /\bhtpasswd\b/g;
    let m;
    while ((m = re.exec(line)) !== null) {
      if (!isCommandBoundaryBefore(line, m.index)) continue;
      const parsed = parseSimpleCommand(line, m.index + m[0].length);
      if (parsed.nextPos > re.lastIndex) re.lastIndex = parsed.nextPos;
      let hasBatch = false;
      let hasStdout = false;
      const positional = [];
      for (let k = 0; k < parsed.tokens.length; k++) {
        const t = parsed.tokens[k];
        if (t.open === '' && t.inner.startsWith('-') && t.inner !== '-') {
          if (t.inner.includes('b')) hasBatch = true;
          if (t.inner.includes('n')) hasStdout = true;
          if (t.inner === '-C' && k + 1 < parsed.tokens.length) k++;
          continue;
        }
        positional.push(t);
      }
      if (!hasBatch) continue;
      const passTok = hasStdout ? positional[1] : positional[2];
      if (!passTok) continue;
      const redactedInner = redactShellSecretPayload(passTok.inner, location, 'CLI htpasswd password', opts, ctx);
      if (redactedInner !== null) {
        edits.push({
          start: passTok.start,
          end: passTok.end,
          replacement: `${passTok.open}${redactedInner}${passTok.close}`
        });
      }
    }
  }

  if (line.includes('mosquitto_passwd')) {
    const re = /\bmosquitto_passwd\b/g;
    let m;
    while ((m = re.exec(line)) !== null) {
      if (!isCommandBoundaryBefore(line, m.index)) continue;
      const parsed = parseSimpleCommand(line, m.index + m[0].length);
      if (parsed.nextPos > re.lastIndex) re.lastIndex = parsed.nextPos;
      let hasBatch = false;
      const positional = [];
      for (const t of parsed.tokens) {
        if (t.open === '' && t.inner.startsWith('-')) {
          if (t.inner.includes('b')) hasBatch = true;
          continue;
        }
        positional.push(t);
      }
      if (!hasBatch || positional.length < 3) continue;
      const passTok = positional[2];
      const redactedInner = redactShellSecretPayload(passTok.inner, location, 'CLI mosquitto_passwd password', opts, ctx);
      if (redactedInner !== null) {
        edits.push({
          start: passTok.start,
          end: passTok.end,
          replacement: `${passTok.open}${redactedInner}${passTok.close}`
        });
      }
    }
  }

  if (line.includes('sshpass')) {
    const re = /\bsshpass\b/g;
    let m;
    while ((m = re.exec(line)) !== null) {
      if (!isCommandBoundaryBefore(line, m.index)) continue;
      const parsed = parseSimpleCommand(line, m.index + m[0].length);
      if (parsed.nextPos > re.lastIndex) re.lastIndex = parsed.nextPos;
      for (let k = 0; k < parsed.tokens.length; k++) {
        const t = parsed.tokens[k];
        if (t.open === '' && t.inner === '-p' && k + 1 < parsed.tokens.length) {
          const passTok = parsed.tokens[k + 1];
          const redactedInner = redactShellSecretPayload(passTok.inner, location, 'CLI sshpass password', opts, ctx);
          if (redactedInner !== null) {
            edits.push({
              start: passTok.start,
              end: passTok.end,
              replacement: `${passTok.open}${redactedInner}${passTok.close}`
            });
          }
          break;
        }
        if (t.open === '' && t.inner.startsWith('-p') && t.inner.length > 2) {
          const rawPass = t.inner.slice(2);
          const redactedInner = redactShellSecretPayload(rawPass, location, 'CLI sshpass password', opts, ctx);
          if (redactedInner !== null) {
            edits.push({ start: t.start, end: t.end, replacement: `-p${redactedInner}` });
          }
          break;
        }
        if (t.open === '' && !t.inner.startsWith('-')) break;
      }
    }
  }

  if (line.includes('openssl') && line.includes('pass:')) {
    const re = /(-(pass|passin|passout)\s+)(?:'\\''pass:([^'\r\n]+)'\\''|\\"pass:([^"\\\r\n]+)\\"|"pass:([^"\r\n]+)"|'pass:([^'\r\n]+)'|pass:([^\s"'\\;|&<>]+))/gi;
    let m;
    while ((m = re.exec(line)) !== null) {
      const prefix = m[1];
      const secret = m[3] !== undefined ? m[3]
        : (m[4] !== undefined ? m[4]
          : (m[5] !== undefined ? m[5]
            : (m[6] !== undefined ? m[6] : m[7])));
      const quote = m[3] !== undefined ? "'\\''"
        : (m[4] !== undefined ? '\\"'
          : (m[5] !== undefined ? '"'
            : (m[6] !== undefined ? "'" : '')));
      const redactedInner = redactShellSecretPayload(secret, location, 'CLI openssl passphrase', opts, ctx);
      if (redactedInner !== null) {
        edits.push({
          start: m.index,
          end: m.index + m[0].length,
          replacement: `${prefix}${quote}pass:${redactedInner}${quote}`
        });
      }
    }
  }

  if (line.includes('-p') && /\b(?:mysql|mariadb)(?:dump|-dump)?\b/i.test(line)) {
    const re = /\b(?:mysql|mariadb)(?:dump|-dump)?\b/gi;
    let m;
    while ((m = re.exec(line)) !== null) {
      if (!isCommandBoundaryBefore(line, m.index)) continue;
      const parsed = parseSimpleCommand(line, m.index + m[0].length);
      if (parsed.nextPos > re.lastIndex) re.lastIndex = parsed.nextPos;
      for (const t of parsed.tokens) {
        if (t.open === '' && t.inner.startsWith('-p') && t.inner.length > 2) {
          // Handle attached -pMyPass or -p'MyPass' or -p"MyPass" (note: readShellToken stopped before quote)
          const rawPass = t.inner.slice(2);
          const redactedInner = redactShellSecretPayload(rawPass, location, 'CLI mysql password', opts, ctx);
          if (redactedInner !== null) {
            edits.push({ start: t.start, end: t.end, replacement: `-p${redactedInner}` });
          }
        } else if (t.open === '' && t.inner === '-p' && t.end < line.length && (line[t.end] === "'" || line[t.end] === '"')) {
          // Attached quoted password: -p'Secret' or -p"Secret" or -p'\''Secret'\''
          const qTok = readShellToken(line, t.end, { noSkipWs: true });
          if (qTok) {
            const redactedInner = redactShellSecretPayload(qTok.inner, location, 'CLI mysql password', opts, ctx);
            if (redactedInner !== null) {
              edits.push({
                start: qTok.start,
                end: qTok.end,
                replacement: `${qTok.open}${redactedInner}${qTok.close}`
              });
            }
          }
        }
      }
    }
  }

  return applyEdits(line, edits);
}

/**
 * Creates a monotonically advancing O(N) scanner tracking shell quote nesting
 * (including `$(...)` subshells and `'\''` bash escapes) and XML/HTML opening-tag boundaries.
 */
function createInlineContextCursor(line) {
  const stack = [];
  let scanPos = 0;
  let lastLt = -1;
  let lastGt = -1;
  let cachedLtForGt = -2;
  let cachedHasClosingGt = false;

  return function advanceTo(pos) {
    while (scanPos < pos) {
      const ch = line[scanPos];
      if (ch === '<') lastLt = scanPos;
      else if (ch === '>') lastGt = scanPos;

      const top = stack.length > 0 ? stack[stack.length - 1] : '';
      if (top === "'") {
        if (line.startsWith("'\\''", scanPos)) {
          scanPos += 4;
          continue;
        }
        if (ch === "'") stack.pop();
        scanPos++;
        continue;
      }

      if (top === '"') {
        if (ch === '\\' && scanPos + 1 < pos) {
          scanPos += 2;
          continue;
        }
        if (ch === '$' && line[scanPos + 1] === '(') {
          stack.push('$(');
          scanPos += 2;
          continue;
        }
        if (ch === '"') stack.pop();
        scanPos++;
        continue;
      }

      if (ch === '\\' && scanPos + 1 < pos) {
        scanPos += 2;
        continue;
      }
      if (ch === '$' && line[scanPos + 1] === '(') {
        stack.push('$(');
        scanPos += 2;
        continue;
      }
      if (ch === ')' && top === '$(') {
        stack.pop();
        scanPos++;
        continue;
      }
      if (ch === '"' || ch === "'") {
        stack.push(ch);
      }
      scanPos++;
    }

    const top = stack.length > 0 ? stack[stack.length - 1] : '';
    const inSingle = top === "'";
    const inDouble = top === '"';

    let inXmlTag = false;
    if (lastLt !== -1 && lastLt > lastGt && /^<[A-Za-z_][\w:.-]*\s/.test(line.slice(lastLt, Math.min(pos, lastLt + 64)))) {
      if (cachedLtForGt !== lastLt) {
        cachedLtForGt = lastLt;
        cachedHasClosingGt = line.indexOf('>', pos) !== -1;
      }
      inXmlTag = cachedHasClosingGt;
    }

    return { inSingle, inDouble, inXmlTag };
  };
}

/**
 * Redacts inline sensitive `KEY=VALUE` shell assignments embedded inside commands
 * (e.g. `sudo bash -c 'RESTIC_PASSWORD="Secret" restic init'`, `docker run -e DB_PASS=Secret`,
 * `user@host:~ $ AWS_SECRET_ACCESS_KEY='Secret' restic check`) while safely ignoring
 * regex strings (`grep -E "^export RESTIC_PASSWORD=" ...`), XML attributes, and URL query params.
 */
export function redactInlineShellAssignments(line, location, opts, ctx) {
  if (!line || !opts.keys || !line.includes('=')) return line;

  const edits = [];
  const kvRe = /([A-Za-z_][A-Za-z0-9_.-]{0,80})=/g;
  const advanceContext = createInlineContextCursor(line);
  let m;

  while ((m = kvRe.exec(line)) !== null) {
    const key = m[1];
    const keyStart = m.index;
    const eqIdx = keyStart + key.length;

    // Left boundary: must be start of string or shell/delimiter boundary (never $, -, ?, &, /, :, ^, or identifier char)
    if (keyStart > 0) {
      const prev = line[keyStart - 1];
      if (!/[\s;,('"=`{[]/.test(prev)) continue;
      // Avoid matching inside `--flag=key=val` when preceded by `-` directly; `=` is allowed for `--from-literal=password=Secret`
    }

    // Must not be `==` or empty right-hand side
    const nextCh = line[eqIdx + 1];
    if (!nextCh || nextCh === '=' || nextCh === ' ' || nextCh === '\t' || nextCh === '\r' || nextCh === '\n') {
      continue;
    }

    if (isProtectedKey(key, opts) || !isSensitiveKeyName(key)) continue;

    const { inSingle, inDouble, inXmlTag } = advanceContext(keyStart);
    if (inXmlTag) continue;

    const valTok = readShellToken(line, eqIdx + 1, {
      noSkipWs: true,
      stopAtDoubleQuote: inDouble,
      stopAtSingleQuote: inSingle,
      stopAtComma: true,
      stopAtBracket: true
    });
    if (!valTok) continue;

    const val = valTok.inner;
    if (isSecretFileKey(key) && isFilePathValue(val.trim())) continue;
    if (SENSITIVE_KEY_RULES.apiSuffix.test(key) && /^(?:https?:\/\/|wss?:\/\/|\/)/i.test(val.trim())) continue;
    if (NETWORK_IDENTITY_RULES.urlCredTest.test(val.trim()) && !/webhook/i.test(key)) continue;
    if (isShellSecretSkipped(val, opts)) continue;
    if (/^(?:\.\*|\.\+)$/.test(val.trim())) continue;

    // Preserve Bearer/Basic/Token prefix
    const schemeMatch = val.match(HEADER_RULES.authSchemePrefix);
    if (schemeMatch) {
      const [, scheme, cred] = schemeMatch;
      if (isShellSecretSkipped(cred, opts)) continue;
      const ph = makePlaceholder('SECRET', cred.trim(), opts, ctx);
      ctx.audit.push({ location: `${location}:${key}`, rule: `Inline sensitive key (${key})`, detail: `${cred.trim().length} chars → ${ph}` });
      edits.push({ start: valTok.start, end: valTok.end, replacement: `${valTok.open}${scheme}${ph}${valTok.close}` });
      kvRe.lastIndex = valTok.end;
      continue;
    }

    const redactedInner = redactShellSecretPayload(val, `${location}:${key}`, `Inline sensitive key (${key})`, opts, ctx);
    if (redactedInner !== null) {
      edits.push({ start: valTok.start, end: valTok.end, replacement: `${valTok.open}${redactedInner}${valTok.close}` });
      kvRe.lastIndex = valTok.end;
    }
  }

  return applyEdits(line, edits);
}

/**
 * Tracks multiline shell heredocs writing directly into a raw secret file
 * (e.g. `cat <<'EOF' > /etc/restic-b2/b2.pass` or `sudo tee /run/secrets/db.pass << 'EOF'`).
 * Never triggers on structured files like `config.env`, `.sh`, `.service`, `.yml`, or `.json`.
 */
export function createSecretHeredocTracker() {
  return { active: false, delimiter: '', target: '', lineNo: 0 };
}

function detectSecretHeredocStart(line) {
  if (!line.includes('<<') || line.includes('<<<')) return null;
  const hdMatch = line.match(/<<-?\s*(?:'\\''([A-Za-z_][A-Za-z0-9_-]*)'\\''|\\"([A-Za-z_][A-Za-z0-9_-]*)\\"|'([A-Za-z_][A-Za-z0-9_-]*)'|"([A-Za-z_][A-Za-z0-9_-]*)"|\\?([A-Za-z_][A-Za-z0-9_-]*))/);
  if (!hdMatch) return null;
  const delimiter = hdMatch[1] || hdMatch[2] || hdMatch[3] || hdMatch[4] || hdMatch[5];
  if (!delimiter) return null;

  // Check command segment containing the heredoc for any redirection or `tee` to a raw secret file
  let segStart = 0;
  for (let k = hdMatch.index - 1; k >= 0; k--) {
    const c = line[k];
    if (c === ';' || c === '&' || c === '(' || c === '{') {
      segStart = k + 1;
      break;
    }
  }
  const parsed = parseSimpleCommand(line, segStart);
  const sink = classifyCommandSink(parsed.tokens, parsed.redirects);
  if (sink && sink.kind === 'file') {
    return { delimiter, target: sink.target };
  }
  return null;
}

export function processSecretHeredocLine(line, lineNo, tracker, opts, ctx, result) {
  if (tracker.active) {
    const trimmed = line.trim();
    // Close heredoc on exact delimiter line (allowing trailing closing quote for bash -c '... EOF')
    if (
      trimmed === tracker.delimiter ||
      (trimmed.startsWith(tracker.delimiter) && /^['";\s]/.test(trimmed.slice(tracker.delimiter.length)))
    ) {
      tracker.active = false;
      tracker.delimiter = '';
      tracker.target = '';
      result.push(line);
      return true;
    }
    // Safety valve for truncated/garbled terminal pastes: bail out cleanly on a new shell prompt
    if (SHELL_SECRET_RULES.shellPromptLine.test(line)) {
      tracker.active = false;
      tracker.delimiter = '';
      tracker.target = '';
      return false;
    }
    if (!trimmed) {
      result.push(line);
      return true;
    }
    if (opts.tokens && !isShellSecretSkipped(trimmed, opts)) {
      const leadWs = line.match(/^\s*/)[0];
      const ph = makePlaceholder('SECRET', trimmed, opts, ctx);
      ctx.audit.push({
        location: `L${lineNo} (${tracker.target})`,
        rule: 'Secret file heredoc',
        detail: `${trimmed.length} chars → ${ph}`
      });
      result.push(`${leadWs}${ph}`);
      return true;
    }
    result.push(line);
    return true;
  }

  if (opts.tokens && line.includes('<<')) {
    const started = detectSecretHeredocStart(line);
    if (started) {
      tracker.active = true;
      tracker.delimiter = started.delimiter;
      tracker.target = started.target;
      tracker.lineNo = lineNo;
    }
  }
  return false;
}

/**
 * Layer 3 defense-in-depth for unmatched plain-text / shell lines:
 * scans standalone tokens for high-entropy 3-class secrets (uppercase + lowercase + digits, >= 4.0 bits)
 * or pure 32-128 char hex keys (>= 3.35 bits), filtering paths, URLs, domains, UUIDs, timestamps, and flags.
 */
export function scanInlineSuspiciousTokens(line, location, opts, ctx) {
  if (typeof line !== 'string' || line.length < ENTROPY_RULES.minLength) return;

  const isHashContextLine = ENTROPY_RULES.nonSecretHashLocation.test(line);
  const rawTokens = line.split(/[\s"'`<>()[\]{},;|]+/);

  for (let raw of rawTokens) {
    if (!raw || raw.length < ENTROPY_RULES.minLength) continue;

    // Strip leading/trailing shell punctuation
    let tok = raw.replace(/^[.:!?\\]+|[.:!?\\]+$/g, '');
    if (tok.length < ENTROPY_RULES.minLength) continue;

    // Allow inspecting the value part of an unrecognized `--flag=VALUE` token
    if (tok.startsWith('-')) {
      const eq = tok.indexOf('=');
      if (eq > 1 && tok.length - eq - 1 >= ENTROPY_RULES.minLength) {
        tok = tok.slice(eq + 1).replace(/^[.:!?\\]+|[.:!?\\]+$/g, '');
      } else {
        continue;
      }
    }

    if (tok.length < ENTROPY_RULES.minLength || tok.length > ENTROPY_RULES.maxLength) continue;
    if (tok.startsWith('$') || tok.includes('://')) continue;
    if (PLACEHOLDER_RULES.alreadyRedacted.test(tok) || PLACEHOLDER_RULES.containsPlaceholder.test(tok)) continue;
    if (isIgnoredLiteral(tok, opts)) continue;
    if (ENTROPY_RULES.ignoredValuePrefixes.test(tok)) continue;
    if (ENTROPY_RULES.uuidPattern.test(tok) || ENTROPY_RULES.embeddedUuidPattern.test(tok)) continue;

    // Skip `KEY=VAL` tokens (only allow trailing Base64 `=` padding)
    const eqIdx = tok.indexOf('=');
    if (eqIdx !== -1 && eqIdx < tok.length - 2) continue;

    // Skip file paths, domains, systemd units, and timestamps
    if (tok.includes('/') && !/^[A-Za-z0-9+/]{24,}={0,2}$/.test(tok)) continue;
    if (tok.includes('\\')) continue;
    if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(tok) && !/[A-Z]/.test(tok)) continue;
    if (SHELL_SECRET_RULES.nonSecretFileExt.test(tok)) continue;
    if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|^\d{2}:\d{2}:\d{2}\.\d+/.test(tok)) continue;

    const ent = shannonEntropy(tok);
    const isPureHex = ENTROPY_RULES.pureHexPattern.test(tok) && /[a-f]/i.test(tok) && /\d/.test(tok);
    if (isPureHex) {
      if (isHashContextLine) continue;
      if (ent >= ENTROPY_RULES.inlineHexThreshold) {
        const dedupeKey = `${tok}@@${location}`;
        if (!ctx.suspiciousSeen.has(dedupeKey)) {
          ctx.suspiciousSeen.add(dedupeKey);
          ctx.suspicious.push({
            location,
            reason: `Possible hex key (${ent.toFixed(2)} bits, ${tok.length} chars)`,
            rawValue: tok
          });
        }
      }
      continue;
    }

    const classes = (/[A-Z]/.test(tok) ? 1 : 0) + (/[a-z]/.test(tok) ? 1 : 0) + (/\d/.test(tok) ? 1 : 0);
    if (classes === 3 && ent >= ENTROPY_RULES.inlineGenericThreshold) {
      const dedupeKey = `${tok}@@${location}`;
      if (!ctx.suspiciousSeen.has(dedupeKey)) {
        ctx.suspiciousSeen.add(dedupeKey);
        ctx.suspicious.push({
          location,
          reason: `High entropy (${ent.toFixed(2)} bits, ${tok.length} chars)`,
          rawValue: tok
        });
      }
    }
  }
}
