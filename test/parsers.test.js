import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { redactContent, detectFormat } from '../src/engine/index.js';
import { nodeXmlImpl } from './helpers/node-xml-dom.js';

const xmlDeps = { xmlImpl: nodeXmlImpl };

describe('Format Detection & Parser Edge Cases', () => {
  it('strips UTF-8 BOM before detecting and parsing JSON', () => {
    const raw = '\uFEFF{"password":"secretValue123","port":8080}';
    const res = redactContent(raw);
    assert.equal(res.formatCode, 'json');
    assert.equal(res.warnings.length, 0);
    assert.ok(!res.output.includes('secretValue123'));
    assert.ok(res.output.includes('"port": 8080'));
  });

  it('redacts short Base64 values under exact "auth" key (e.g. ~/.docker/config.json) without touching AUTH_MODE', () => {
    const raw = JSON.stringify({
      auths: { 'ghcr.io': { auth: 'dXNlcjpwdw==' } },
      AUTH_MODE: 'local',
      ENABLE_AUTH: 'true'
    });
    const res = redactContent(raw);
    assert.ok(!res.output.includes('dXNlcjpwdw=='));
    assert.ok(res.output.includes('"auth": "<REDACTED>"'));
    assert.ok(res.output.includes('"AUTH_MODE": "local"'));
    assert.ok(res.output.includes('"ENABLE_AUTH": "true"'));
  });

  it('redacts multiline PEM private keys under non-sensitive keys in YAML and preserves public certs', () => {
    const yaml = [
      'services:',
      '  proxy:',
      '    data_blob: |',
      '      -----BEGIN RSA PRIVATE KEY-----',
      '      MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M',
      '      SecondLineOfSecretPrivateKeyMaterial1234567890==',
      '      -----END RSA PRIVATE KEY-----',
      '    public_cert: |',
      '      -----BEGIN CERTIFICATE-----',
      '      MIIDPublicCertDataThatShouldStayIntact123456==',
      '      -----END CERTIFICATE-----',
      '    port: 443'
    ].join('\n');

    const res = redactContent(yaml);
    assert.ok(!res.output.includes('MIIEowIBAAKCAQEA'));
    assert.ok(!res.output.includes('SecondLineOfSecretPrivateKeyMaterial'));
    assert.ok(res.output.includes('      <REDACTED_PRIVATE_KEY>'));
    assert.ok(res.output.includes('-----BEGIN CERTIFICATE-----'));
    assert.ok(res.output.includes('port: 443'));
  });

  it('redacts multiline PEM private keys inside .env files even under non-sensitive keys', () => {
    const env = [
      'APP_NAME=homelab',
      'CUSTOM_BLOB="-----BEGIN OPENSSH PRIVATE KEY-----',
      'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAlw',
      '-----END OPENSSH PRIVATE KEY-----"',
      'PORT=8080'
    ].join('\n');

    const res = redactContent(env);
    assert.equal(res.formatCode, 'env');
    assert.ok(!res.output.includes('b3BlbnNzaC1rZXktdjE'));
    assert.ok(res.output.includes('CUSTOM_BLOB="<REDACTED_PRIVATE_KEY>"'));
    assert.ok(res.output.includes('PORT=8080'));
  });

  it('correlates identical YAML multiline sensitive blocks properly in correlated mode', () => {
    const yaml = [
      'secret_a: |',
      '  sharedLineOne',
      '  sharedLineTwo',
      'secret_b: |',
      '  sharedLineOne',
      '  sharedLineTwo',
      'secret_c: |',
      '  differentLine'
    ].join('\n');

    const res = redactContent(yaml, { correlated: true });
    assert.ok(res.output.includes('secret_a: |\n  <REDACTED_1>'));
    assert.ok(res.output.includes('secret_b: |\n  <REDACTED_1>'));
    assert.ok(res.output.includes('secret_c: |\n  <REDACTED_2>'));
  });

  it('redacts YAML flow mappings and flow sequences while preserving non-secret keys and comments', () => {
    const yaml = [
      'services:',
      '  app:',
      '    environment: { DB_PASS: "flowPass#123", NODE_ENV: "production", NESTED: { api_key: nestedSecret99 } } # keep note',
      '    command: ["--api-key", "seqSecret456", "--port=3000"]'
    ].join('\n');

    const res = redactContent(yaml);
    assert.ok(!res.output.includes('flowPass#123'));
    assert.ok(!res.output.includes('nestedSecret99'));
    assert.ok(!res.output.includes('seqSecret456'));
    assert.ok(res.output.includes('DB_PASS: "<REDACTED>"'));
    assert.ok(res.output.includes('NODE_ENV: "production"'));
    assert.ok(res.output.includes('api_key: <REDACTED>'));
    assert.ok(res.output.includes('"--api-key", "<REDACTED>", "--port=3000"'));
    assert.ok(res.output.includes('# keep note'));
  });

  it('redacts JSON objects embedded inside string values across .env, YAML, and JSON', () => {
    const env = [
      `CONFIG_SINGLE='{"api_key":"secretSingle1","port":8080}'`,
      `CONFIG_DOUBLE="{\\"db_password\\":\\"secretDouble2\\",\\"host\\":\\"db\\"}"`
    ].join('\n');

    const envRes = redactContent(env);
    assert.ok(!envRes.output.includes('secretSingle1'));
    assert.ok(!envRes.output.includes('secretDouble2'));
    assert.ok(envRes.output.includes(`CONFIG_SINGLE='{"api_key":"<REDACTED>","port":8080}'`));
    assert.ok(envRes.output.includes(`CONFIG_DOUBLE="{\\"db_password\\":\\"<REDACTED>\\",\\"host\\":\\"db\\"}"`));

    // Verify idempotency on double-quoted escaped JSON
    const secondPass = redactContent(envRes.output);
    assert.equal(secondPass.output, envRes.output);
  });

  it('redacts XML comments (nodeType === 8) both inside elements and at document root level using [REDACTED]', () => {
    const xml = [
      '<?xml version="1.0"?>',
      '<!-- Root note: smtp_pass=RootPass123 email admin@example.com -->',
      '<opnsense>',
      '  <!-- Inner note: https://u:InnerPass456@gw.example.com/hook?api_key=InnerKey789 IP 203.0.113.10 -->',
      '  <system><hostname>fw01</hostname></system>',
      '</opnsense>'
    ].join('\n');

    const res = redactContent(xml, { emails: true, publicIps: true }, xmlDeps);
    assert.equal(res.formatCode, 'xml');
    assert.ok(!res.output.includes('RootPass123'));
    assert.ok(!res.output.includes('admin@example.com'));
    assert.ok(!res.output.includes('InnerPass456'));
    assert.ok(!res.output.includes('InnerKey789'));
    assert.ok(!res.output.includes('203.0.113.10'));
    assert.ok(res.output.includes('[REDACTED]'));
    assert.ok(res.output.includes('[REDACTED_EMAIL]'));
    assert.ok(res.output.includes('[REDACTED_IP]'));
    assert.ok(!res.output.includes('&lt;REDACTED'));
    assert.ok(res.output.includes('<hostname>fw01</hostname>'));
  });

  it('never degrades malformed XML to text/html and preserves tag case on fallback', () => {
    const brokenXml = '<OPNsense><preAuthKey>tskey-auth-k1234567890abcdef</preAuthKey><unclosed></OPNsense>';
    const res = redactContent(brokenXml, {}, xmlDeps);
    assert.equal(res.formatCode, 'xml-fallback');
    assert.equal(res.warnings.length, 1);
    assert.ok(!res.output.includes('tskey-auth-k1234567890abcdef'));
    assert.ok(res.output.includes('<OPNsense>'));
  });

  it('redacts HTTP Cookie, Set-Cookie, short Basic Authorization, and relative query strings', () => {
    const http = [
      'GET /api/v1/export?token=queryTok999&format=json HTTP/1.1',
      'Host: app.example.com',
      'Authorization: Basic YTpibA==',
      'Cookie: session=sessSecret11; csrftoken=csrfSecret22; Path=/; HttpOnly',
      'Set-Cookie: auth_sid=setSecret33; Max-Age=3600; Secure; SameSite=Lax'
    ].join('\n');

    assert.equal(detectFormat(http), 'text');
    const res = redactContent(http);
    assert.ok(!res.output.includes('queryTok999'));
    assert.ok(!res.output.includes('YTpibA=='));
    assert.ok(!res.output.includes('sessSecret11'));
    assert.ok(!res.output.includes('csrfSecret22'));
    assert.ok(!res.output.includes('setSecret33'));
    assert.ok(res.output.includes('GET /api/v1/export?token=<REDACTED>&format=json HTTP/1.1'));
    assert.ok(res.output.includes('Authorization: Basic <REDACTED>'));
    assert.ok(res.output.includes('Cookie: session=<REDACTED_COOKIE>; csrftoken=<REDACTED_COOKIE>; Path=/; HttpOnly'));
    assert.ok(res.output.includes('Set-Cookie: auth_sid=<REDACTED_COOKIE>; Max-Age=3600; Secure; SameSite=Lax'));
  });

  it('does not falsely redact plain prose like "Basic authentication" in comments', () => {
    const yaml = '# Basic authentication enabled for local dashboard\nENABLE_AUTH: true';
    const res = redactContent(yaml);
    assert.equal(res.output, yaml);
    assert.equal(res.audit.length, 0);
  });

  it('respects protectedFields (case/separator insensitive) and ignoredWords', () => {
    const env = [
      'API_KEY=keep_me_because_protected',
      'DB_PASSWORD=dummy_local_password',
      'REAL_SECRET=must_be_redacted'
    ].join('\n');

    const res = redactContent(env, {
      protectedFields: ['apiKey'],
      ignoredWords: ['dummy_local_password']
    });

    assert.ok(res.output.includes('API_KEY=keep_me_because_protected'));
    assert.ok(res.output.includes('DB_PASSWORD=dummy_local_password'));
    assert.ok(res.output.includes('REAL_SECRET=<REDACTED>'));
    assert.ok(!res.output.includes('must_be_redacted'));
  });

  it('does not swallow config lines after a lone PEM BEGIN mention in a comment, while redacting truncated PEM blocks', () => {
    const withLoneComment = [
      '# Paste your -----BEGIN RSA PRIVATE KEY----- block in secrets/',
      'services:',
      '  app:',
      '    image: nginx:latest',
      '    ports:',
      '      - 8080:80'
    ].join('\n');

    const res1 = redactContent(withLoneComment);
    assert.ok(res1.output.includes('image: nginx:latest'));
    assert.ok(res1.output.includes('- 8080:80'));

    const withTruncatedPem = [
      'CERT_DATA="-----BEGIN EC PRIVATE KEY-----',
      'MHcCAQEEIJ2K3L4M5N6O7P8Q9R0S1T2U3V4W5X6Y7Z8A9B0C',
      'PORT=8080'
    ].join('\n');

    const res2 = redactContent(withTruncatedPem);
    assert.ok(!res2.output.includes('MHcCAQEEIJ2K3L4M5N6O7P8Q9R0S1T2U3V4W5X6Y7Z8A9B0C'));
    assert.ok(res2.output.includes('CERT_DATA="<REDACTED_PRIVATE_KEY>'));
    assert.ok(res2.output.includes('PORT=8080'));
  });

  it('redacts slash-containing YAML keys (K8s/Docker labels), commented YAML flow mappings, and block header comments', () => {
    const yaml = [
      'metadata:',
      '  annotations:',
      '    "app.kubernetes.io/api-key": "k8sSecret123"',
      '    com.example/db_password: "labelSecret456"',
      '  # environment: { DB_PASS: "commentedFlowSecret", PORT: 5432 }',
      '  data: |2- # backup sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz',
      '    harmless text'
    ].join('\n');

    const res = redactContent(yaml);
    assert.ok(!res.output.includes('k8sSecret123'));
    assert.ok(!res.output.includes('labelSecret456'));
    assert.ok(!res.output.includes('commentedFlowSecret'));
    assert.ok(!res.output.includes('sk-proj-AbCdEf1234567890'));
    assert.ok(res.output.includes('"app.kubernetes.io/api-key": "<REDACTED>"'));
    assert.ok(res.output.includes('com.example/db_password: "<REDACTED>"'));
    assert.ok(res.output.includes('DB_PASS: "<REDACTED>", PORT: 5432'));
    assert.ok(res.output.includes('harmless text'));
  });

  it('handles XML key/value identifier attributes accurately without false positives or leaks', () => {
    const xml = [
      '<!-- Leading comment before root element -->',
      '<configuration>',
      '  <entry key="hostname">fw01.local</entry>',
      '  <setting key="smtp_password">XmlTextSecret1</setting>',
      '  <add key="db_password" value="XmlAttrSecret2" />',
      '  <add key="app_env" value="production" />',
      '  <api key="StandaloneSecretKey3" />',
      '</configuration>'
    ].join('\n');

    assert.equal(detectFormat(xml), 'xml');
    const res = redactContent(xml, {}, xmlDeps);
    assert.equal(res.formatCode, 'xml');
    assert.ok(res.output.includes('<entry key="hostname">fw01.local</entry>'));
    assert.ok(res.output.includes('<setting key="smtp_password">[REDACTED]</setting>'));
    assert.ok(res.output.includes('<add key="db_password" value="[REDACTED]"/>'));
    assert.ok(res.output.includes('<add key="app_env" value="production"/>'));
    assert.ok(res.output.includes('<api key="[REDACTED]"/>'));
    assert.ok(!res.output.includes('XmlTextSecret1'));
    assert.ok(!res.output.includes('XmlAttrSecret2'));
    assert.ok(!res.output.includes('StandaloneSecretKey3'));

    // Idempotency check
    const second = redactContent(res.output, {}, xmlDeps);
    assert.equal(second.output, res.output);
  });

  it('handles multi-message HTTP traces, custom sensitive HTTP headers, and single-header HTTP pastes', () => {
    const singleHeader = 'Cookie: sid=singleHeaderSecret; Path=/; HttpOnly';
    assert.equal(detectFormat(singleHeader), 'text');
    assert.equal(redactContent(singleHeader).output, 'Cookie: sid=<REDACTED_COOKIE>; Path=/; HttpOnly');

    const trace = [
      'POST /v1/login HTTP/1.1',
      'Host: vault.example.com',
      'X-Vault-Token: s.vaultRootSecret999',
      'Content-Type: application/json',
      '',
      '{"username":"admin","password":"reqPassword11"}',
      '',
      'HTTP/1.1 200 OK',
      'Set-Cookie: session=respCookie22; HttpOnly; Secure',
      'Content-Type: application/json',
      '',
      '{"access_token":"respToken33","expires_in":3600}'
    ].join('\n');

    const res = redactContent(trace);
    assert.equal(res.formatCode, 'text');
    assert.ok(!res.output.includes('s.vaultRootSecret999'));
    assert.ok(!res.output.includes('reqPassword11'));
    assert.ok(!res.output.includes('respCookie22'));
    assert.ok(!res.output.includes('respToken33'));
    assert.ok(res.output.includes('X-Vault-Token: <REDACTED>'));
    assert.ok(res.output.includes('"username":"admin"'));
    assert.ok(res.output.includes('"expires_in":3600'));

    const pass2 = redactContent(res.output);
    assert.equal(pass2.output, res.output);
  });

  it('redacts additional homelab token signatures (GitLab, Grafana, HuggingFace, Age/SOPS, npm, DigitalOcean)', () => {
    // Constructed dynamically so static secret scanners do not flag synthetic unit-test strings
    const tokens = [
      ['glpat', 'AbCdEf1234567890GhIjKl'].join('-'),
      ['glsa', 'AbCdEf1234567890GhIjKlMnOpQrStUv', '1234abcd'].join('_'),
      ['hf', 'AbCdEf1234567890GhIjKlMnOpQrStUvWx'].join('_'),
      ['AGE', 'SECRET', 'KEY', '1' + 'Q'.repeat(58)].join('-'),
      ['npm', 'AbCdEf1234567890GhIjKlMnOpQrStUvWxYz'].join('_'),
      ['dop', 'v1', '0123456789abcdef'.repeat(4)].join('_')
    ];
    const text = tokens.map((t, i) => `ITEM_${i}=${t}`).join('\n');
    const res = redactContent(text);
    for (const tok of tokens) {
      assert.ok(!res.output.includes(tok), `Token leaked: ${tok}`);
    }
    assert.equal(res.audit.length, tokens.length);
  });

  it('completes ReDoS stress inputs (50 KB repetitive strings) in linear time without backtracking hangs', () => {
    const stressPayloads = [
      'a'.repeat(50000),
      '1.'.repeat(25000),
      'https://' + 'a'.repeat(50000),
      'Bearer ' + 'A'.repeat(50000)
    ];

    const t0 = performance.now();
    for (const payload of stressPayloads) {
      redactContent(payload, { emails: true, publicIps: true, correlated: true });
    }
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 500, `Expected linear-time execution (<500ms), took ${elapsedMs.toFixed(1)}ms`);
  });

  it('redacts Base64URL tokens ending with hyphen (-) completely without leaking or leaving dangling hyphens', () => {
    const googleKey = 'AIza' + 'A'.repeat(34) + '-';
    const telegramTok = '123456789:' + 'B'.repeat(34) + '-';
    const openaiTok = ['sk', 'proj', 'C'.repeat(24) + '-'].join('-');
    const gitlabTok = ['glpat', 'D'.repeat(22) + '-'].join('-');
    const jwtTok = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5-';

    const input = [
      `NOTE_GOOGLE="${googleKey}"`,
      `NOTE_TG=${telegramTok}`,
      `NOTE_OAI=${openaiTok}`,
      `NOTE_GL=${gitlabTok}`,
      `NOTE_JWT=${jwtTok}`
    ].join('\n');

    const res = redactContent(input);
    assert.ok(!res.output.includes(googleKey));
    assert.ok(!res.output.includes(telegramTok));
    assert.ok(!res.output.includes('<REDACTED>-'));
    assert.ok(!res.output.includes('<REDACTED_JWT>-'));
    assert.equal(redactContent(res.output).output, res.output);
  });

  it('redacts sensitive URL query parameters after comma-separated params, relative URLs, and respects authority boundaries', () => {
    const input = [
      'FETCH_URL=https://api.example.com/v1/items?fields=id,name&api_key=QueryAfterCommaSecret99',
      'CALLBACK_PATH=/oauth/callback?scope=read,write&client_secret=RelCallbackSecret88',
      'REDIRECT=http://localhost:8080?next=mailto:admin@example.com',
      'LOG_LINE=upstream=http://10.0.0.5:8080,contact=admin@example.com'
    ].join('\n');

    const res = redactContent(input);
    assert.ok(!res.output.includes('QueryAfterCommaSecret99'));
    assert.ok(!res.output.includes('RelCallbackSecret88'));
    assert.ok(res.output.includes('FETCH_URL=https://api.example.com/v1/items?fields=id,name&api_key=<REDACTED>'));
    assert.ok(res.output.includes('CALLBACK_PATH=/oauth/callback?scope=read,write&client_secret=<REDACTED>'));
    assert.ok(res.output.includes('REDIRECT=http://localhost:8080?next=mailto:admin@example.com'));
    assert.ok(res.output.includes('LOG_LINE=upstream=http://10.0.0.5:8080,contact=admin@example.com'));
  });

  it('selectively redacts hardcoded Docker Compose ${VAR:-fallback} defaults while preserving variable syntax and safe defaults', () => {
    const yaml = [
      'services:',
      '  db:',
      '    environment:',
      '      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD:-HardcodedFallback2026!}',
      '      - DB_URL=postgres://admin:HardcodedFallback2026!@db:5432/app',
      '      - EMPTY_DEFAULT=${JWT_SECRET:-}',
      '      - SAFE_DEFAULT=${API_TOKEN:-changeme}',
      '      - PURE_REF=${EXTERNAL_SECRET}'
    ].join('\n');

    const corr = redactContent(yaml, { correlated: true });
    assert.ok(!corr.output.includes('HardcodedFallback2026!'));
    assert.ok(corr.output.includes('POSTGRES_PASSWORD=${POSTGRES_PASSWORD:-<REDACTED_1>}'));
    assert.ok(corr.output.includes('DB_URL=postgres://admin:<REDACTED_1>@db:5432/app'));
    assert.ok(corr.output.includes('EMPTY_DEFAULT=${JWT_SECRET:-}'));
    assert.ok(corr.output.includes('SAFE_DEFAULT=${API_TOKEN:-changeme}'));
    assert.ok(corr.output.includes('PURE_REF=${EXTERNAL_SECRET}'));

    // Strict idempotency check
    const corr2 = redactContent(corr.output, { correlated: true });
    assert.equal(corr2.output, corr.output);
    assert.equal(corr2.audit.length, 0);
  });

  it('handles YAML compact sequence block scalars (- password: |), wrapped next-line scalars, root flow, and slash list keys', () => {
    const yaml = [
      'users:',
      '  - password: |',
      '      AliceMultiLineSecret123',
      '    role: admin',
      '    username: alice',
      'environment:',
      '  POSTGRES_PASSWORD:',
      '    "WrappedLineSecret2026!"',
      'secrets:',
      '  db_password:',
      '    file: ./db_password.txt',
      'labels:',
      '  - "app.kubernetes.io/api-key=k8sArrayLabelSecret77"',
      'note: \'Admin\'\'s key is sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\''
    ].join('\n');

    const res = redactContent(yaml);
    assert.ok(!res.output.includes('AliceMultiLineSecret123'));
    assert.ok(res.output.includes('    role: admin'));
    assert.ok(res.output.includes('    username: alice'));
    assert.ok(!res.output.includes('WrappedLineSecret2026!'));
    assert.ok(res.output.includes('file: ./db_password.txt'));
    assert.ok(!res.output.includes('k8sArrayLabelSecret77'));
    assert.ok(res.output.includes('- "app.kubernetes.io/api-key=<REDACTED>"'));
    assert.ok(res.output.includes("note: 'Admin''s key is <REDACTED>'"));

    const rootFlow = '{ DB_PASS: "topFlowSecret1", PORT: 5432 }';
    const malformedJson = '{"password":"compactBrokenJsonSecret2","port":8080,}';
    assert.ok(redactContent(rootFlow).output.includes('DB_PASS: "<REDACTED>"'));
    assert.ok(redactContent(malformedJson).output.includes('"password":"<REDACTED>"'));
  });

  it('handles XML attribute order priority, protected parent subtrees, and XML-aware fallback on unescaped & or truncated XML', () => {
    const xml1 = '<config><item name="smtp_pass" id="item_1">SmtpOrderSecret99</item></config>';
    const res1 = redactContent(xml1, {}, xmlDeps);
    assert.ok(!res1.output.includes('SmtpOrderSecret99'));
    assert.ok(res1.output.includes('[REDACTED]'));

    const xml2 = '<config><provider id="auth_provider"><label>keep_label</label><client_secret>SubtreeOAuthSecret88</client_secret></provider></config>';
    const res2 = redactContent(xml2, { protectedFields: ['auth_provider'] }, xmlDeps);
    assert.ok(!res2.output.includes('SubtreeOAuthSecret88'));
    assert.ok(res2.output.includes('<client_secret>[REDACTED]</client_secret>'));

    // Unescaped '&' in XML URL triggers parsererror in real browsers and NodeDOMParser, routing through XML-aware fallback
    const brokenXml = [
      '<OPNsense>',
      '  <password>RouterAdminPass2026!</password>',
      '  <prv><![CDATA[MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKg=]]></prv>',
      '  <item name="smtp_pass" id="1">FallbackSmtpSecret!</item>',
      '  <url>https://example.com/hook?a=1&token=UnescapedAmpToken77</url>',
      '</OPNsense>'
    ].join('\n');
    const res3 = redactContent(brokenXml, {}, xmlDeps);
    assert.equal(res3.formatCode, 'xml-fallback');
    assert.ok(!res3.output.includes('RouterAdminPass2026!'));
    assert.ok(!res3.output.includes('MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKg='));
    assert.ok(!res3.output.includes('FallbackSmtpSecret!'));
    assert.ok(!res3.output.includes('UnescapedAmpToken77'));
    assert.ok(res3.output.includes('<OPNsense>'));
    assert.equal(redactContent(res3.output, {}, xmlDeps).output, res3.output);
  });

  it('redacts HTTP x-www-form-urlencoded bodies, inline curl headers/basic-auth, spaced escaped JSON, and yescrypt/MD5-crypt hashes', () => {
    const httpForm = [
      'POST /oauth/token HTTP/1.1',
      'Host: auth.example.com',
      'X-Custom-Mystery: Xq9Lm2Kp8Vw4Zr7Tn1Yb5Hc3Jf6Ds0Qa',
      'Content-Type: application/x-www-form-urlencoded',
      '',
      'grant_type=client_credentials&client_id=homelab-ui&client_secret=OAuthFormSecret999&password=UserFormPass888'
    ].join('\n');

    const httpRes = redactContent(httpForm);
    assert.ok(!httpRes.output.includes('OAuthFormSecret999'));
    assert.ok(!httpRes.output.includes('UserFormPass888'));
    assert.ok(httpRes.output.includes('grant_type=client_credentials&client_id=homelab-ui&client_secret=<REDACTED>&password=<REDACTED>'));
    assert.ok(httpRes.suspicious.some((s) => s.rawValue === 'Xq9Lm2Kp8Vw4Zr7Tn1Yb5Hc3Jf6Ds0Qa'));

    const cliAndEnv = [
      'CMD="--api-key \\"EscapedCliSecret123\\" --token --port=8080"',
      'CURL_CMD=curl -sSL -u admin:CurlBasicPass123 -H "X-API-Key: CurlHeaderKey456" -H \'Cookie: sid=CurlCookie789; Path=/\' https://api.example.com',
      'DOCKER_SAFE=docker run -u postgres:postgres postgres:16',
      'SPACED_JSON="{ \\"api_key\\": \\"SpacedEscapedJsonSecret77\\", \\"port\\": 8080 }"',
      'YESCRYPT_SHADOW=root:$y$j9T$F5Jx5f5A1234567890abcd$0123456789abcdefghijklmnopqrstuvwxyzABCDEFG:19700:0:99999:7:::',
      'MD5_SHADOW=admin:$1$deadbeef$0123456789abcdefABCDEF',
      'SNMP_OID=1.3.6.1.4.1.8072'
    ].join('\n');

    const envRes = redactContent(cliAndEnv, { publicIps: true });
    assert.ok(!envRes.output.includes('EscapedCliSecret123'));
    assert.ok(envRes.output.includes('--token --port=8080'));
    assert.ok(!envRes.output.includes('CurlBasicPass123'));
    assert.ok(!envRes.output.includes('CurlHeaderKey456'));
    assert.ok(!envRes.output.includes('CurlCookie789'));
    assert.ok(envRes.output.includes('docker run -u postgres:postgres postgres:16'));
    assert.ok(!envRes.output.includes('SpacedEscapedJsonSecret77'));
    assert.ok(!envRes.output.includes('0123456789abcdefghijklmnopqrstuvwxyzABCDEFG'));
    assert.ok(!envRes.output.includes('0123456789abcdefABCDEF'));
    assert.ok(envRes.output.includes('SNMP_OID=1.3.6.1.4.1.8072'));

    // Verify no spurious second-pass entropy alert on strings containing <REDACTED_CUSTOM>
    const customRule = 'RULE=Host(`dashboard.myhomelab.net`)';
    const customOpts = { allCustomTerms: [{ value: 'myhomelab.net', sessionOnly: false }] };
    const p1 = redactContent(customRule, customOpts);
    const p2 = redactContent(p1.output, customOpts);
    assert.equal(p2.output, p1.output);
    assert.equal(p2.suspicious.length, 0);
  });

  it('redacts passwords written to secret files inside bash -c terminal sessions while preserving env vars, grep, and systemd units', () => {
    const terminalTranscript = [
      'user@homelab:~ $ sudo install -d -m 700 /etc/restic-b2',
      "sudo bash -c '",
      'set -euo pipefail',
      'umask 077',
      'eval "$(grep -E "^export RESTIC_PASSWORD=" /var/lib/openmediavault/restic/restic-job-00000000-0000-0000-0000-000000000001.sh)"',
      'printf "%s\\n" "$RESTIC_PASSWORD" > /etc/restic-b2/local.pass',
      `printf "%s\\n" '\\''SynthResticPass2026AbCdEfGh12345'\\'' > /etc/restic-b2/b2.pass`,
      'stat -c "%a %U:%G %s bytes %n" /etc/restic-b2/local.pass /etc/restic-b2/b2.pass',
      "'",
      `user@homelab:~ $ sudo bash -c 'umask 077; cat <<'\\''EOF'\\'' > /etc/restic-b2/config.env`,
      'LOCAL_PASS_FILE="/etc/restic-b2/local.pass"',
      'B2_REPO="s3:https://s3.example.com/homelab-backups/node01/s3-backups"',
      'B2_PASS_FILE="/etc/restic-b2/b2.pass"',
      'AWS_ACCESS_KEY_ID="001a2b3c4d5e6f0000000001"',
      'AWS_SECRET_ACCESS_KEY="SynthAwsSecretKeyForUnitTest12345678"',
      '# OLD_B2_SECRET="CommentedOldSecret2026!"',
      'KEEP_DAILY=14',
      "EOF'",
      'OK: sintaxis válida',
      'OK: unidades válidas'
    ].join('\n');

    assert.equal(detectFormat(terminalTranscript), 'text');

    for (const fmt of ['auto', 'text', 'env', 'yaml']) {
      const res = redactContent(terminalTranscript, { formatMode: fmt, correlated: true });
      assert.ok(!res.output.includes('SynthResticPass2026AbCdEfGh12345'), `Leaked b2.pass secret in mode ${fmt}`);
      assert.ok(!res.output.includes('001a2b3c4d5e6f0000000001'), `Leaked AWS key id in mode ${fmt}`);
      assert.ok(!res.output.includes('SynthAwsSecretKeyForUnitTest12345678'), `Leaked AWS secret in mode ${fmt}`);
      assert.ok(!res.output.includes('CommentedOldSecret2026!'), `Leaked commented secret in mode ${fmt}`);
      assert.ok(res.output.includes(`printf "%s\\n" '\\''<REDACTED_1>'\\'' > /etc/restic-b2/b2.pass`));
      assert.ok(res.output.includes('printf "%s\\n" "$RESTIC_PASSWORD" > /etc/restic-b2/local.pass'));
      assert.ok(res.output.includes('eval "$(grep -E "^export RESTIC_PASSWORD=" /var/lib/openmediavault/restic/restic-job-00000000-0000-0000-0000-000000000001.sh)"'));
      assert.ok(res.output.includes('B2_PASS_FILE="/etc/restic-b2/b2.pass"'));
      assert.ok(res.output.includes('KEEP_DAILY=14'));
      assert.equal(res.suspicious.length, 0, `Unexpected suspicious alert in mode ${fmt}: ${JSON.stringify(res.suspicious)}`);

      // Strict idempotency
      const pass2 = redactContent(res.output, { formatMode: fmt, correlated: true });
      assert.equal(pass2.output, res.output);
      assert.equal(pass2.audit.length, 0);
    }
  });

  it('redacts shell pipes, here-strings, secret-file heredocs, and credential CLI tools without false positives', () => {
    const shellCases = [
      [`sudo bash -c 'printf "%s\\n" '\\''OneLineBashSecret1!'\\'' > /etc/restic-b2/b2.pass'`, 'OneLineBashSecret1!', `sudo bash -c 'printf "%s\\n" '\\''<REDACTED>'\\'' > /etc/restic-b2/b2.pass'`],
      [`printf 'DirectPrintfSecret2!\\n' > /etc/restic-b2/b2.pass`, 'DirectPrintfSecret2!', `printf '<REDACTED>\\n' > /etc/restic-b2/b2.pass`],
      [`printf "%s" "VarPathSecret3!" >> "$B2_PASS_FILE"`, 'VarPathSecret3!', `printf "%s" "<REDACTED>" >> "$B2_PASS_FILE"`],
      [`echo -n "TeePipeSecret4!" | sudo tee /etc/restic-b2/b2.pass > /dev/null`, 'TeePipeSecret4!', `echo -n "<REDACTED>" | sudo tee /etc/restic-b2/b2.pass > /dev/null`],
      [`echo BareSecret5! > /run/secrets/db_pass`, 'BareSecret5!', `echo <REDACTED> > /run/secrets/db_pass`],
      [`echo "TrPipeSecret6!" | tr -d '\\n' > /etc/app/master.key`, 'TrPipeSecret6!', `echo "<REDACTED>" | tr -d '\\n' > /etc/app/master.key`],
      [`> /etc/app/api.token printf "%s" 'LeadRedirSecret7!'`, 'LeadRedirSecret7!', `> /etc/app/api.token printf "%s" '<REDACTED>'`],
      [`sudo tee /etc/restic-b2/b2.pass <<< 'HereStrSecret8!' >/dev/null`, 'HereStrSecret8!', `sudo tee /etc/restic-b2/b2.pass <<< '<REDACTED>' >/dev/null`],
      [`cat <<< "CatHereSecret9!" > /etc/app/db.password`, 'CatHereSecret9!', `cat <<< "<REDACTED>" > /etc/app/db.password`],
      [`echo 'root:RootChPass10!' | sudo chpasswd`, 'RootChPass10!', `echo 'root:<REDACTED>' | sudo chpasswd`],
      [`sudo chpasswd <<< 'admin:AdminChPass11!'`, 'AdminChPass11!', `sudo chpasswd <<< 'admin:<REDACTED>'`],
      [`printf "%s" "DockerSec12!" | docker secret create db_password -`, 'DockerSec12!', `printf "%s" "<REDACTED>" | docker secret create db_password -`],
      [`echo "WgPrivKeySynth1234567890=" | wg pubkey > /etc/wireguard/public.key`, 'WgPrivKeySynth1234567890=', `echo "<REDACTED>" | wg pubkey > /etc/wireguard/public.key`],
      [`echo "SudoStdin13!" | sudo -S systemctl restart nginx`, 'SudoStdin13!', `echo "<REDACTED>" | sudo -S systemctl restart nginx`],
      [`echo "HtStdin14!" | htpasswd -i /etc/nginx/.htpasswd admin`, 'HtStdin14!', `echo "<REDACTED>" | htpasswd -i /etc/nginx/.htpasswd admin`],
      [`htpasswd -nbB admin 'HtBatch15!'`, 'HtBatch15!', `htpasswd -nbB admin '<REDACTED>'`],
      [`htpasswd -b /etc/nginx/.htpasswd admin HtFile16!`, 'HtFile16!', `htpasswd -b /etc/nginx/.htpasswd admin <REDACTED>`],
      [`mosquitto_passwd -b /etc/mosquitto/passwd iotuser MqttPass17!`, 'MqttPass17!', `mosquitto_passwd -b /etc/mosquitto/passwd iotuser <REDACTED>`],
      [`sshpass -p 'SshPass18!' ssh user@10.0.0.5`, 'SshPass18!', `sshpass -p '<REDACTED>' ssh user@10.0.0.5`],
      [`sshpass -pSshAttached19! ssh user@10.0.0.5`, 'SshAttached19!', `sshpass -p<REDACTED> ssh user@10.0.0.5`],
      [`openssl enc -aes-256-cbc -pass pass:OpenSslPass20! -in a -out b`, 'OpenSslPass20!', `openssl enc -aes-256-cbc -pass pass:<REDACTED> -in a -out b`],
      [`mysql -u root -p'MySqlPass21!' mydb`, 'MySqlPass21!', `mysql -u root -p'<REDACTED>' mydb`],
      [`mysqldump -uroot -pMySqlBare22! mydb > dump.sql`, 'MySqlBare22!', `mysqldump -uroot -p<REDACTED> mydb > dump.sql`],
      [`cat <<'EOF' > /etc/restic-b2/b2.pass\nHeredocSecret23!\nEOF`, 'HeredocSecret23!', `cat <<'EOF' > /etc/restic-b2/b2.pass\n<REDACTED>\nEOF`],
      [`sudo tee /run/secrets/db_password > /dev/null << 'EOF'\nTeeHeredocSecret24!\nEOF`, 'TeeHeredocSecret24!', `sudo tee /run/secrets/db_password > /dev/null << 'EOF'\n<REDACTED>\nEOF`]
    ];

    for (const [input, secret, expected] of shellCases) {
      const p1 = redactContent(input);
      assert.ok(!p1.output.includes(secret), `Secret leaked in: ${input}`);
      assert.equal(p1.output, expected);
      const p2 = redactContent(p1.output);
      assert.equal(p2.output, p1.output, `Not idempotent: ${input}`);
      assert.equal(p2.audit.length, 0, `Second pass produced audits for: ${input}`);
    }

    // Truncated secret heredoc must bail out safely when a new shell prompt appears
    const truncatedHeredoc = [
      `cat <<'EOF' > /etc/restic-b2/b2.pass`,
      'TruncatedHeredocPass25!',
      'user@homelab:~ $ echo "healthy prompt command"'
    ].join('\n');
    const truncRes = redactContent(truncatedHeredoc);
    assert.ok(!truncRes.output.includes('TruncatedHeredocPass25!'));
    assert.ok(truncRes.output.includes('user@homelab:~ $ echo "healthy prompt command"'));

    // Safe non-secret shell commands must stay untouched
    const safeShell = [
      'printf "%s\\n" "$(pwgen -s 32 1)" > /etc/restic-b2/b2.pass',
      'echo "public-key-value" > /etc/wireguard/public.key',
      'echo "OK: sintaxis válida" > /tmp/status.txt',
      'echo "hello" > /tmp/bypass.txt',
      'mysql -u root -p mydb',
      'htpasswd -c /etc/nginx/.htpasswd admin',
      'sshpass -f /etc/ssh.pass ssh user@10.0.0.5',
      'openssl enc -aes-256-cbc -pass file:/etc/app/key.pass -in a -out b'
    ];
    for (const cmd of safeShell) {
      const res = redactContent(cmd);
      assert.equal(res.output, cmd, `False positive on safe command: ${cmd}`);
      assert.equal(res.audit.length, 0);
    }
  });

  it('redacts inline shell KEY=VAL assignments, bash-escaped CLI flags, idempotent DB_DSN, and flags unknown inline high-entropy tokens', () => {
    const inlineCases = [
      [`sudo bash -c 'RESTIC_PASSWORD="InlinePass1!" restic init'`, `sudo bash -c 'RESTIC_PASSWORD="<REDACTED>" restic init'`],
      [`sudo bash -c 'export RESTIC_PASSWORD='\\''EscapedInline2!'\\''; restic check'`, `sudo bash -c 'export RESTIC_PASSWORD='\\''<REDACTED>'\\''; restic check'`],
      [`export RESTIC_PASSWORD='\\''MultiLineBashC3!'\\''`, `export RESTIC_PASSWORD='\\''<REDACTED>'\\''`],
      [`docker run -e POSTGRES_PASSWORD=DockerEnv4 -e "API_KEY=DockerEnv5" postgres:16`, `docker run -e POSTGRES_PASSWORD=<REDACTED> -e "API_KEY=<REDACTED>" postgres:16`],
      [`AWS_ACCESS_KEY_ID=AwsKey6 AWS_SECRET_ACCESS_KEY=AwsSec7 restic snapshots`, `AWS_ACCESS_KEY_ID=<REDACTED> AWS_SECRET_ACCESS_KEY=<REDACTED> restic snapshots`],
      [`user@homelab:~ $ RESTIC_PASSWORD=PromptPass8 restic check`, `user@homelab:~ $ RESTIC_PASSWORD=<REDACTED> restic check`],
      [`kubectl create secret generic my-sec --from-literal=password=KubePass9`, `kubectl create secret generic my-sec --from-literal=password=<REDACTED>`],
      [`sudo bash -c 'tool --password '\\''CliEscPass10!'\\'' --port 8080'`, `sudo bash -c 'tool --password '\\''<REDACTED>'\\'' --port 8080'`],
      [`DB_DSN=postgres://admin:DsnPass11@10.0.0.5:5432/app`, `DB_DSN=postgres://admin:<REDACTED>@10.0.0.5:5432/app`]
    ];

    for (const [input, expected] of inlineCases) {
      const p1 = redactContent(input);
      assert.equal(p1.output, expected);
      const p2 = redactContent(p1.output);
      assert.equal(p2.output, p1.output, `Not idempotent: ${input}`);
      assert.equal(p2.audit.length, 0);
    }

    // Layer 3 defense-in-depth on unrecognized shell commands with high-entropy literals
    const unknownCmd = `my-custom-tool --unknown-flag 'Zx9Km4Pq2Vw8Rn5Tb7Yh3Jc6Df1La0Qe' > /tmp/output.txt`;
    const uRes = redactContent(unknownCmd);
    assert.ok(uRes.suspicious.some((s) => s.rawValue === 'Zx9Km4Pq2Vw8Rn5Tb7Yh3Jc6Df1La0Qe'));

    // Linear-time O(N) performance on adversarial shell payloads
    const t0 = performance.now();
    for (const stress of [
      'printf ' + 'a '.repeat(10000) + '> /etc/app/b2.pass',
      'echo ' + "'".repeat(10000) + ' | tee /etc/app/b2.pass',
      'PASSWORD=a '.repeat(4000),
      '<<< '.repeat(5000)
    ]) {
      redactContent(stress);
    }
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 500, `Expected linear-time shell parsing (<500ms), took ${elapsedMs.toFixed(1)}ms`);
  });
});
