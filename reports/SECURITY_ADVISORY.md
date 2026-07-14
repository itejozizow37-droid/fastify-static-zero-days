# Security Advisory: @fastify/static

**Advisory ID:** FSV-2026-001  
**Published:** 2026-07-14  
**Discoverer:** [itejozizow37-droid](https://github.com/itejozizow37-droid)

## Affected Package

- **Name:** @fastify/static
- **npm:** https://www.npmjs.com/package/@fastify/static
- **Versions:** >= 8.0.0, <= 9.1.0
- **Weekly downloads:** ~500,000

## Vulnerabilities

| ID | Title | Severity | CWE |
|----|-------|----------|-----|
| FSV-001 | Extension filter bypass via URL encoding | Medium | CWE-22 |
| FSV-002 | Symlink traversal outside static root | Medium | CWE-61 |
| FSV-003 | Dotfile directory listing leak | Medium | CWE-548 |
| FSV-004 | Pre-compressed file ACL bypass | Low | CWE-552 |
| FSV-005 | File existence timing oracle | Low | CWE-208 |

## Disclosure Timeline

| Date | Event |
|------|-------|
| 2026-07-09 | Discovered during security assessment |
| 2026-07-10 | Lab reproduction confirmed |
| 2026-07-14 | Full public disclosure |

## References

- [Full report](../README.md)
- [PoC code](../poc/poc.js)
- [Reproduction lab](../lab/server.js)
