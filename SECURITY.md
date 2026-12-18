# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Security Design Guarantees

- **Zero Hang Guarantee**: `regexrail` never runs unbounded CPython `re` matching on synthesized ReDoS witnesses. Complexity is determined statically from the AST + Thompson NFA and verified in a pure-Python step-capped simulator (`n = 4, 8, 12, 16`, max 25,000 transitions).
- **Local-Only Studio Binding**: `regexrail studio` binds strictly to `127.0.0.1` by default and caps live test-string lengths when evaluating `CRITICAL O(2^n)` patterns.
- **Zero External Runtime Dependencies**: Eliminates third-party supply-chain risk on Python 3.11+.

## Reporting a Vulnerability

Please report security issues privately through [GitHub Security Advisories](https://github.com/chuanfeng-he/regexrail/security/advisories/new) rather than opening a public issue. You can expect an initial response within 72 hours.
