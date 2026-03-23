# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.3.x   | :white_check_mark: |
| < 0.3   | :x:                |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them via GitHub's private vulnerability reporting:

1. Go to the [Security tab](https://github.com/clawosiris/openclaw-url-guard/security)
2. Click "Report a vulnerability"
3. Fill in the details

You should receive a response within 48 hours. If the issue is confirmed, we will release a patch as soon as possible depending on complexity.

## Security Features

This plugin implements several security measures:

- **URL allowlist/blocklist** - Control which domains the LLM can access
- **SSRF protection** - Blocks private IPs, validates DNS resolution, validates redirect chains
- **Threat feed integration** - Optional URLhaus lookups for known malicious URLs
- **Protocol restrictions** - Only HTTP/HTTPS allowed

## Best Practices

When configuring this plugin:

1. Use `allowlist` mode (default) rather than `blocklist` for maximum security
2. Keep `blockPrivateIps: true` (default) to prevent SSRF
3. Enable `ssrf.validateDns: true` (default) to catch DNS rebinding
4. Consider enabling URLhaus threat feeds for additional protection
