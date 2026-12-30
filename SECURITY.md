# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ |

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Use GitHub's
private "[Report a vulnerability](https://github.com/nzsnyn/rmap/security/advisories/new)"
flow (Security → Advisories) or contact the maintainers directly.

We aim to acknowledge reports within a week and to ship a fix or mitigation as
soon as possible. Credit is given to reporters unless they prefer to stay
anonymous.

## Scope notes

rmap sends network packets by design. Security issues we care about include:
memory-safety bugs in packet parsers, denial-of-service (panics) on malformed
network input, and unsafe handling of addresses/privileges.
