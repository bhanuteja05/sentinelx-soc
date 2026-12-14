# Security Policy

## Defensive Safety Architecture
SentinelX is engineered around fail-closed operational safety:
- **Active Response Killswitch:** `RESPONSE_ENABLED` defaults to `false`; containment actions require explicit admin enablement and RBAC authorization.
- **Target Allowlist & Network Guards:** Loopback (`127.0.0.0/8`, `::1`), multicast, `0.0.0.0`, and `RESPONSE_PROTECTED_TARGETS` hosts are unconditionally blocked from containment actions.
- **Credential & Secret Hygiene:** Wazuh API and Indexer credentials are redacted from logs and never exposed in API error responses.
- **Database Isolation:** PostgreSQL binds to `127.0.0.1:5433` in local Compose deployments, and Wazuh Indexer (`9200`) remains internal to `sentinelx-siem`.

## Reporting Security Issues
Please report security issues responsibly to `19256bhanuteja@gmail.com` with steps to reproduce.
