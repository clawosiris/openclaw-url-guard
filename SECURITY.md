# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.2.x   | :white_check_mark: |
| < 0.2   | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability in openclaw-url-guard, please report it responsibly:

1. **Do NOT open a public issue** for security vulnerabilities
2. Email the maintainers directly at: **security@llnvd.net** (or open a private security advisory on Codeberg if available)
3. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Any suggested fixes (optional)

### What to Expect

- **Acknowledgment**: Within 48 hours
- **Initial Assessment**: Within 7 days
- **Resolution Timeline**: Depends on severity
  - Critical: 24-72 hours
  - High: 7 days
  - Medium: 30 days
  - Low: Next release

### Scope

This security policy covers:
- The openclaw-url-guard plugin code
- Configuration handling
- URL filtering logic
- Integration with URLhaus and other threat intel sources

### Out of Scope

- Vulnerabilities in OpenClaw core (report to OpenClaw project)
- Vulnerabilities in upstream dependencies (report to respective projects, but let us know)
- Social engineering attacks
- Denial of service via legitimate high-volume requests

## Security Best Practices

When using this plugin:

1. **Keep updated**: Always use the latest version
2. **Review config**: Audit your allowlist/blocklist regularly
3. **Use hybrid mode**: Combine allowlist + URLhaus for defense in depth
4. **Monitor logs**: Watch for blocked request patterns that might indicate compromise attempts

## Acknowledgments

We appreciate responsible disclosure and will acknowledge security researchers in our release notes (unless anonymity is requested).
