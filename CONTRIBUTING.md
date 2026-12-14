# Contributing to SentinelX

## Development Workflow
1. Copy `.env.example` to `.env` and configure secure secrets.
2. Start PostgreSQL, FastAPI backend, and React frontend with `docker compose up -d --build`.
3. Run database migrations: `docker compose exec backend alembic upgrade head`.
4. Run the full test suite before opening a pull request:
   - Backend: `docker compose exec backend pytest -q --tb=short`
   - Frontend: `cd frontend && npm ci && npm run lint && npm run build`

## Adding Detection Rules
- Place Sigma rules under `detections/sigma/*.yml` with valid `title`, `id`, `logsource`, `detection`, and `attack.tXXXX` tags.
- Register new detections in `detections/mitre/baseline_attack_matrix.json`.
- Verify Detection-as-Code compliance via `pytest tests/test_detections_pack.py -v`.
