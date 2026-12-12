.PHONY: check lint type test integration github-test fixtures osv-data schema

check: lint type test

lint:
	uv run ruff check .
	uv run ruff format --check .

type:
	uv run mypy

test:
	uv run pytest

integration:
	uv run pytest -m 'integration and not github'

# Needs PATCHLOOP_SANDBOX, PATCHLOOP_SANDBOX_REMOTE and (optionally) PATCHLOOP_GH_USER.
github-test:
	uv run pytest -m github -rs

osv-data:
	uv run python scripts/capture_osv.py

fixtures:
	uv run python scripts/regen_fixtures.py

# The results and progress JSON Schemas, generated from patchloop/results.py; a test checks it's current.
schema:
	uv run python -c "from patchloop.results import schema_text; print(schema_text(), end='')" > schema/results-v1.schema.json
	uv run python -c "from patchloop.results import progress_schema_text; print(progress_schema_text(), end='')" > schema/progress-v1.schema.json
