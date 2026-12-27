# Security Policy

## Security Practices in BreakRadar

- **Zero runtime dependencies**: Minimizes software supply-chain exposure.
- **Cross-origin redirect protection**: Sensitive authentication headers (`Authorization`, `Cookie`, `Proxy-Authorization`, `X-API-Key`) are automatically stripped on cross-origin HTTP redirects.
- **No secret persistence**: Configuration serialization preserves `${ENV_VAR}` placeholders instead of writing resolved API keys or tokens to disk.
- **Read-only scanning**: Scanning a codebase never executes target repository code.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `toddsky04-alt/BreakRadar`.
