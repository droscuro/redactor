import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { VALUE_SIGNATURE_RULES, SHELL_SECRET_RULES } from '../src/rules/registry.js';
import { isRawSecretFilePath } from '../src/engine/shell.js';
import {
  buildNormalizedSet,
  isSensitiveKeyName,
  isPrivateOrSpecialIPv4,
  isGlobalUnicastIPv6,
  shannonEntropy,
  compileCustomTerms,
  applyCustomTermsSafe
} from '../src/rules/helpers.js';

describe('Declarative Rule Registry & Classifiers', () => {
  it('registers value signature rules sorted by ascending priority with required metadata', () => {
    assert.ok(VALUE_SIGNATURE_RULES.length >= 13);
    for (let i = 0; i < VALUE_SIGNATURE_RULES.length; i++) {
      const rule = VALUE_SIGNATURE_RULES[i];
      assert.ok(rule.id && rule.name && rule.category && rule.pattern instanceof RegExp);
      if (i > 0) {
        assert.ok(rule.priority >= VALUE_SIGNATURE_RULES[i - 1].priority);
      }
    }
    assert.equal(SHELL_SECRET_RULES.id, 'shell_secret_commands');
  });

  it('classifies raw secret file targets accurately while excluding public keys and structured configs', () => {
    const secretTargets = [
      '/etc/restic-b2/b2.pass',
      '/etc/restic-b2/local.pass',
      '/etc/app/db.password',
      '/etc/wireguard/private.key',
      '/etc/wireguard/wg0.key',
      '/etc/app/jwt.secret',
      '/etc/app/cf.token',
      '/etc/app/api.psk',
      '/etc/nginx/.htpasswd',
      '/root/.pgpass',
      '/root/.netrc',
      '/run/secrets/db_pass',
      '/run/secrets/api',
      '/etc/app/b2_password.txt',
      '/etc/app/b2pass',
      '"$B2_PASS_FILE"',
      '${DB_PASSWORD_FILE}'
    ];
    for (const p of secretTargets) {
      assert.equal(isRawSecretFilePath(p), true, `Expected "${p}" to be classified as raw secret file`);
    }

    const nonSecretTargets = [
      '/etc/restic-b2/config.env',
      '/usr/local/bin/restic-b2-copy.sh',
      '/etc/systemd/system/restic-b2-copy.service',
      '/etc/wireguard/public.key',
      '/root/.ssh/id_ed25519.pub',
      '/etc/ssl/server.crt',
      '/run/secrets/config.json',
      '/dev/null',
      '/tmp/status.txt',
      '/tmp/bypass.txt',
      '/tmp/compass',
      '"$CONFIG_FILE"',
      '"$PUBLIC_KEY_FILE"'
    ];
    for (const p of nonSecretTargets) {
      assert.equal(isRawSecretFilePath(p), false, `Expected "${p}" NOT to be classified as raw secret file`);
    }
  });

  it('classifies sensitive keys including exact "auth", "cookie", "authorization", and _API/_PW suffixes', () => {
    const sensitive = [
      'POSTGRES_PASSWORD',
      'NEXTAUTH_SECRET',
      'TMDB_API',
      'TRAKT_API',
      'HARDCOVER_API',
      'AUTH_SETUP_PW',
      'GITHUB_PAT',
      'AWS_CREDS',
      'prv',
      'otp_seed',
      'apikeys',
      'preAuthKey',
      'smtp_pass',
      'auth',
      'cookie',
      'Set-Cookie',
      'Authorization',
      'Proxy-Authorization'
    ];
    for (const k of sensitive) {
      assert.equal(isSensitiveKeyName(k), true, `Expected "${k}" to be sensitive`);
    }
  });

  it('excludes non-secret configuration keys to avoid false positives', () => {
    const safe = [
      'NEXTAUTH_URL',
      'NEXTAUTH_URL_INTERNAL',
      'ENABLE_AUTH',
      'DISABLE_AUTH',
      'AUTH_MODE',
      'AUTH_PROVIDER',
      'ENABLE_API',
      'passwordauth',
      'prefetchkey',
      'COOKIE_DOMAIN',
      'COOKIE_SECURE',
      'COOKIE_SAMESITE',
      'PUBLIC_KEY',
      'SSH_PUBLIC_KEY',
      'PORT',
      'TZ',
      'PUID',
      'PGID',
      'primary_key',
      'cache_key',
      'bypass'
    ];
    for (const k of safe) {
      assert.equal(isSensitiveKeyName(k), false, `Expected "${k}" to be safe`);
    }
  });

  it('distinguishes private/special IPv4 from public IPv4', () => {
    assert.equal(isPrivateOrSpecialIPv4('127.0.0.1'), true);
    assert.equal(isPrivateOrSpecialIPv4('10.0.0.5'), true);
    assert.equal(isPrivateOrSpecialIPv4('192.168.1.101'), true);
    assert.equal(isPrivateOrSpecialIPv4('172.16.0.1'), true);
    assert.equal(isPrivateOrSpecialIPv4('100.64.10.2'), true); // CGNAT / Tailscale
    assert.equal(isPrivateOrSpecialIPv4('0.0.0.0'), true);
    assert.equal(isPrivateOrSpecialIPv4('203.0.113.42'), false);
    assert.equal(isPrivateOrSpecialIPv4('8.8.8.8'), false);
  });

  it('validates Global Unicast IPv6 while rejecting fe80::, :::3000, MACs, and timestamps', () => {
    assert.equal(isGlobalUnicastIPv6('2001:db8:85a3::1'), true);
    assert.equal(isGlobalUnicastIPv6('2001:0db8:85a3:0000:0000:8a2e:0370:7334'), true);
    assert.equal(isGlobalUnicastIPv6('fe80::1'), false);
    assert.equal(isGlobalUnicastIPv6('::1'), false);
    assert.equal(isGlobalUnicastIPv6(':::3000'), false);
    assert.equal(isGlobalUnicastIPv6('aa:bb:cc:dd:ee:ff'), false);
    assert.equal(isGlobalUnicastIPv6('12:34:56'), false);
  });

  it('computes Shannon entropy accurately across ASCII and Unicode inputs', () => {
    assert.equal(shannonEntropy(''), 0);
    assert.equal(shannonEntropy('aaaaaaaaaa'), 0);
    assert.ok(shannonEntropy('Xq9Lm2Kp8Vw4Zr7Tn1Yb5Hc3Jf6Ds0Qa') >= 3.9);
    assert.ok(shannonEntropy('9f8e7d6c5b4a39281726354453627180') >= 3.25);
    assert.ok(shannonEntropy('claveUltraSecretaConÑyÁéíóú12345') > 3.5);
  });

  it('precompiles custom terms longest-first and never corrupts <REDACTED> or [REDACTED] placeholders', () => {
    const terms = [
      { value: 'ed', sessionOnly: false },
      { value: 'red', sessionOnly: false },
      { value: 'myhomelab.example.net', sessionOnly: false },
      { value: 'example.net', sessionOnly: true }
    ];
    const compiled = compileCustomTerms(terms);
    const opts = {
      correlated: true,
      compiledCustomTerms: compiled
    };
    const ctx = {
      audit: [],
      placeholderStyle: 'angle',
      corrMap: new Map(),
      corrCounts: Object.create(null)
    };

    const input = 'host=myhomelab.example.net secret=<REDACTED_1> xml=[REDACTED_2] word=red';
    const out = applyCustomTermsSafe(input, 'L1', opts, ctx);

    assert.equal(out, 'host=<REDACTED_CUSTOM_1> secret=<REDACTED_1> xml=[REDACTED_2] word=<REDACTED_CUSTOM_2>');
    assert.equal(ctx.audit.length, 2);
    assert.equal(ctx.audit[0].rule, 'Custom term');
  });

  it('normalizes and slugifies protected field sets (api_key === apiKey)', () => {
    const set = buildNormalizedSet(['api_key', 'AUTH-PROVIDER']);
    assert.equal(set.has('apikey'), true);
    assert.equal(set.has('authprovider'), true);
  });
});
