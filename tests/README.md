# SentinelX Test Suite

The backend automated test suite (`272` tests covering auth, alerts, IOC/MITRE analysis, triage, case management, evidence locker, containment guardrails, Wazuh ingestion/scheduler, Alembic migrations, and database connectivity) lives under:

- [`backend/tests/`](../backend/tests/)

Run against PostgreSQL (e.g. via Docker Compose or GitHub Actions CI):

```bash
cd backend
alembic upgrade head
pytest -q --tb=short
```
