# Homelab Redactor

[![CI](https://github.com/droscuro/redactor/actions/workflows/ci.yml/badge.svg)](https://github.com/droscuro/redactor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/droscuro/redactor?label=release)](https://github.com/droscuro/redactor/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json)

A **100% offline, zero-dependency, auditable** secret redactor built specifically for self-hosted and homelab configuration files before sharing them with AI assistants, forums, or GitHub issues. Includes a built-in **EN / ES** UI toggle.

> **Selective sanitization, not destructive anonymization.**
> Unlike generic anonymizers that scramble container images, ports, booleans, and file paths with random strings, Homelab Redactor preserves technical structure, indentation, and comments while masking **only** credentials, tokens, private keys, cookies, and your custom private terms.

---

## Before & After Example

```yaml
# Before
services:
  app:
    image: ghcr.io/example/app:latest
    ports: ["8080:8080/tcp"]
    environment:
      - POSTGRES_PASSWORD=SuperSecretPassword!2026
      - DB_URL=postgres://admin:SuperSecretPassword!2026@192.168.1.101:5432/app
      - WIREGUARD_PRIVATE_KEY_SECRETFILE=/run/secrets/wg_private_key
      - ALREADY_SAFE=${MY_ENV_SECRET}
      - ENABLE_AUTH=true
      # - OLD_TOKEN=1a2b3c4d5e6f708192a3b4c5d6e7f809
```

```yaml
# After (correlated mode enabled)
services:
  app:
    image: ghcr.io/example/app:latest
    ports: ["8080:8080/tcp"]
    environment:
      - POSTGRES_PASSWORD=<REDACTED_1>
      - DB_URL=postgres://admin:<REDACTED_1>@192.168.1.101:5432/app
      - WIREGUARD_PRIVATE_KEY_SECRETFILE=/run/secrets/wg_private_key
      - ALREADY_SAFE=${MY_ENV_SECRET}
      - ENABLE_AUTH=true
      # - OLD_TOKEN=<REDACTED_2>
```

---

## Quick Start

### Option 1: Standalone Offline HTML (Recommended)

1. Download **`homelab-redactor.html`** (and optional `SHA256SUMS.txt`) from the [Latest Release](https://github.com/droscuro/redactor/releases/latest).
2. *(Optional)* Verify integrity locally:
   ```bash
   sha256sum -c SHA256SUMS.txt
   ```
3. Open `homelab-redactor.html` directly in any modern browser (`file://`) — no web server, no installation, and no internet connection required.

### Option 2: Live Web / Self-Host (GitHub Pages)

Use the hosted strict-CSP build directly at **[redactor.droscu.ro](https://redactor.droscu.ro)**, or build the static site yourself (`npm run build:pages` → `dist/pages/`) / enable **Settings → Pages → Source: GitHub Actions** to deploy automatically via [`.github/workflows/pages.yml`](.github/workflows/pages.yml).

### Verifiable Zero-Network Guarantee

| Distribution | Content Security Policy (CSP) | External Requests |
|---|---|---|
| `homelab-redactor.html` (Release) | `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'none';` | **0** (verifiable in DevTools → Network) |
| `dist/pages/` (GitHub Pages) | `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';` | **0** (no `'unsafe-inline'`, no CDNs) |

---

## Supported Formats

Auto-detected automatically or selectable manually:

| Format | Highlights |
|---|---|
| **JSON** | Cosmos Cloud exports, `~/.docker/config.json` (exact `"auth"` Base64), automatic UTF-8 BOM stripping, `KEY=VAL` environment & slash-label arrays, split CLI flag pairs (`["--api-key", "..."]`), optional A–Z key sorting. |
| **YAML** | Docker Compose & Kubernetes manifests preserving comments and indentation; selective `${VAR:-<REDACTED>}` default fallback sanitization; multiline sensitive block scalars (`\|`, `\|2-`, `- password: \|`) & next-line wrapped scalars; multiline PEM private keys even under non-sensitive keys; root & inline flow mappings (`{ DB_PASS: "..." }`) & flow sequences; slash-containing label keys (`app.kubernetes.io/api-key`); commented lines (`#`). |
| **`.env` / INI** | `export KEY=VAL`, quoted values containing `#`, commented secrets (`#` / `;`), multiline PEM keys, and embedded JSON strings (both single- and escaped double-quoted). |
| **XML** | Native `DOMParser` / `XMLSerializer` tailored for OPNsense `config.xml`: `<prv>`, `<otp_seed>`, `<apikeys>`, `<preAuthKey>`, `<item name="...pass...">`, `<add key="db_password" value="..."/>`, CDATA, and XML comments (`<!-- ... -->`) at root and nested levels using `[REDACTED]` to avoid `&lt;/&gt;` escaping, plus XML-aware fallback on truncated or unescaped-`&` pastes without degrading to `text/html`. |
| **HTTP / Plain Text** | Single- and multi-message HTTP traces, request-line & relative query parameters (`/api?api_key=...`), `Authorization` / `Proxy-Authorization`, `Cookie` / `Set-Cookie` (preserving cookie names and attributes), custom sensitive headers (`X-API-Key`, `X-CSRF-Token`, `X-Vault-Token`, `X-Webhook-Secret`), JSON & `application/x-www-form-urlencoded` HTTP bodies, inline `curl` (`-u`, `-H`), and shell / terminal sessions (`bash -c`, `printf`/`echo`/`tee`/heredoc to secret files, inline `KEY=VAL`, `chpasswd`, `htpasswd`, `sshpass`, `wg pubkey`). |

---

## 3-Layer Detection Engine

1. **Layer 1 — Key-Name Intelligence**
   - Detects passwords, secrets, tokens, API keys, WireGuard keys, webhooks, cookies, hashes, exact `"auth"`, suffixes (`_API`, `_PW`, `_PAT`, `_CRED(S)`), and OPNsense XML tags.
   - Excludes safe config keys (`NEXTAUTH_URL`, `ENABLE_AUTH`, `ENABLE_API`, `AUTH_MODE`, `<passwordauth>`, `<prefetchkey>`), safe literals (`true`, `false`, ports, `${VAR}`), Docker Secret file paths (`*_SECRETFILE`, `FILE__*` → `/run/secrets/...`), and URL endpoints under `*_API` keys (`GROCY_API=https://...`), while selectively redacting hardcoded defaults inside `${VAR:-secret}`.
2. **Layer 2 — Value Signatures & Inline Context**
   - URL credentials (`user:pass@`), sensitive query parameters (including comma-containing and relative URLs), HTTP headers & cookies, CLI flags (`--flag=val`, `--flag "val"`, `curl -u`/`-H`, split array/list arguments), and embedded JSON strings (`CONFIG='{"api_key":"..."}'`).
   - Shell & terminal secret commands: `printf` / `echo` / `tee` / here-strings (`<<<`) / heredocs writing literal secrets to secret files (`.pass`, `.key`, `.secret`, `.token`, `/run/secrets/*`, `$*_PASS_FILE`, including `bash -c` escaped `'\''...'\''` quotes) while preserving `$VAR` references and structured configs; credential stdin pipes (`chpasswd`, `passwd`, `sudo -S`, `docker`/`podman secret create`, `wg pubkey`, `htpasswd -i`, `cryptsetup`, `gpg`, `openssl`); credential CLI tools (`htpasswd -b`, `mosquitto_passwd -b`, `sshpass -p`, `openssl -pass pass:`, `mysql -p...`); and quote-aware inline shell `KEY=VAL` assignments.
   - PEM/PGP private keys (single-line and multiline, preserving public certificates), Age/SOPS secret keys, password hashes (bcrypt, apr1, MD5-crypt `$1$`, Argon2, yescrypt `$y$`, `$5$`/`$6$`, Traefik `$$2y$$`), and provider tokens: OpenAI, Anthropic, GitHub, GitLab, Grafana, Hugging Face, Google, AWS, DigitalOcean, npm, Tailscale, Stripe, Slack, SendGrid, Telegram, Discord, and JWT.
   - ReDoS-hardened regular expressions and linear-time `O(n)` shell scanners for fast execution on large files and Base64 blobs.
3. **Layer 3 — Non-Destructive Entropy Alerts**
   - Flags high-entropy strings (≥ 3.9 bits in key/value fields; ≥ 4.0 bits 3-class tokens on unmatched plain-text/shell lines) and pure hex keys (32–128 chars, ≥ 3.25 bits, excluding non-secret hashes like `PYTHON_SHA256`, `org.opencontainers.image.revision`, UUIDs, and URLs including `s3:https://...`) for one-click **RAM-only session redaction**.

---

## Visual Inspector & UX

- **Plain / Highlight / Diff output modes**: scan thousands of lines at a glance with green redacted badges, keyboard-accessible amber high-entropy candidates, and a fast exact Myers `O((M+N)·D)` line diff (*Changed only* toggle) — built with safe DOM nodes and **zero `innerHTML`**.
- **Strict idempotency**: `redact(redact(x)) === redact(x)` across all 5 formats in both normal and correlated modes (`<REDACTED_1>` / `[REDACTED_1]`).
- **Optional PII & Network filters**: Email addresses and public IPv4 / Global Unicast IPv6 (preserving RFC 1918, CGNAT `100.64.0.0/10`, SNMP OIDs, `fe80::`, and Docker `:::3000`).
- **Customizable & Portable**: Protected fields (case- and separator-insensitive), ignored values, custom private domains/terms, Export / Import preferences JSON (**never** includes RAM-only session secrets), Drag & Drop with >2 MB / binary (`0x00`, UTF-16 BOM-aware) confirmation modal, `Ctrl/Cmd + Enter` shortcut, Dark / Light theme, and EN / ES toggle.

---

## Development, Testing & Building

Requires **Node.js ≥ 20** and **zero `npm install` steps** (zero runtime dependencies and zero devDependencies).

```bash
# Run the full test suite (rules, parsers, 5 golden fixtures, ReDoS checks, highlighter, builds & CSP)
npm test

# Build standalone offline single-file HTML -> dist/homelab-redactor.html
npm run build:singlefile

# Build strict-CSP GitHub Pages bundle -> dist/pages/
npm run build:pages

# Build both targets and run the full test suite
npm run check
```

### Project Structure

```text
├── src/
│   ├── rules/          # Declarative rule registry & key/IP/entropy classifiers
│   ├── engine/         # Layer 1-3 orchestrator, inline engine, format auto-detection
│   ├── parsers/        # Dedicated JSON, YAML, .env/INI, XML, and HTTP/text parsers
│   └── ui/             # Strict-CSP HTML template, Vanilla CSS, EN/ES i18n, Highlight/Diff inspector
├── scripts/            # Zero-dependency ESM bundler for single-file HTML and GitHub Pages
├── test/               # Native node --test suite, zero-dep XML test DOM, 5 golden fixtures
└── .github/workflows/  # CI verification, GitHub Pages deployment, and Release packaging
```

### Contributing Rules

1. Add or update rules declaratively in [`src/rules/registry.js`](src/rules/registry.js) (with `id`, `category`, `priority`, and documented `falsePositives`).
2. Add synthetic positive and false-positive test cases to `test/fixtures/` or [`test/parsers.test.js`](test/parsers.test.js) (never commit real credentials or real ISP IPs — use RFC 2606 / RFC 3849 / RFC 5737 documentation values).
3. Run `npm run check` to verify zero leaks, zero false positives, strict idempotency, ReDoS safety, and clean single-file / Pages builds.

---

## Disclaimer & License

> **Preventive tool only:** Heuristic redaction cannot guarantee 100% detection of every secret format. Always inspect the Highlight/Diff view and audit tables before sharing files, and immediately revoke and rotate any credential that may have been exposed.

See [SECURITY.md](SECURITY.md) for the security model and [LICENSE](LICENSE) (MIT).
