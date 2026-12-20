# Security Policy

## Security Model & Offline Guarantee

Homelab Redactor is designed to sanitize sensitive infrastructure files **strictly inside your browser** with zero network egress:

- **Zero external dependencies**: no CDNs, no remote fonts, no analytics, no telemetry, and no third-party npm packages in runtime or development builds.
- **Verifiable Content Security Policy (CSP)**:
  - The standalone single-file download (`homelab-redactor.html`) ships with:
    `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'none';`
  - The GitHub Pages deployment ships with:
    `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';`
- **No `innerHTML` rendering**: the visual highlight, diff view, and audit tables construct DOM nodes exclusively via `document.createTextNode` and `.textContent`, preventing DOM XSS even when inspecting hostile HTML/XML/SVG payloads.
- **RAM-only session secrets**: values hidden interactively from the high-entropy review panel stay strictly in memory (`Set`) and are **never** written to `localStorage` or included in exported preference JSON files.

### How to Verify Zero Network Activity

1. Download `homelab-redactor.html` from the [GitHub Releases](https://github.com/droscuro/redactor/releases) page (optional: verify its hash against `SHA256SUMS.txt`).
2. Disconnect from the network or open browser DevTools → **Network**.
3. Open `homelab-redactor.html` directly via `file://` and redact a sample file.
4. Confirm **0 outbound requests** appear in the Network tab.

## Honest Limitations

> **Homelab Redactor is a preventive assistant, not a security guarantee.**

- No heuristic or regex-based redactor can guarantee 100% detection of every custom or proprietary secret format.
- Always inspect the **Highlight** or **Diff** view and both audit tables before sharing sanitized files with AI tools, forums, or issue trackers.
- If a real credential is ever accidentally shared publicly, **revoke and rotate it immediately** rather than relying on post-hoc edits.

## Reporting a Secret Bypass or Security Issue

If you discover:
- A common homelab secret pattern that leaks through redaction (false negative),
- A CSP weakness, DOM XSS vector, or unintended data persistence, or
- Any security defect in the build pipeline,

please report it responsibly:

1. **Do not include real credentials** in any issue or pull request — always replace them with synthetic values (RFC 2606 domains, RFC 3849 / RFC 5737 documentation IPs, and fake tokens).
2. For security vulnerabilities (XSS, CSP bypass, persistence leaks), use [GitHub Private Vulnerability Reporting](https://github.com/droscuro/redactor/security/advisories/new) if enabled on the repository.
3. For detection misses / new rule requests, open a regular GitHub issue with an anonymized minimal reproduction fixture so it can be added permanently to `test/fixtures/`.
