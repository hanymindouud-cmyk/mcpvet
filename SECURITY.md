# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `mcpvet` (for example, a bypass in `ToolGuard` path-jail / SSRF / secret-redaction logic or an AST parser crash on adversarial input), please **do not** open a public GitHub issue with exploit details.

Instead, report it privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab).

Please include:
- A concise description of the issue and affected component.
- Minimal reproduction input or test case.
- Impact assessment (e.g., false negative in a security rule, SSRF bypass, ReDoS).

We aim to acknowledge reports within 48 hours and publish a fix and advisory promptly once verified.
