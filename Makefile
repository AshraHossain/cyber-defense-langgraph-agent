.PHONY: setup dev lint test eval eval-live check docker-build

setup:
	uv sync

dev:
	uv run uvicorn app.main:app --reload

lint:
	uv run ruff check .
	uv run ruff format --check .

test:
	uv run pytest --cov=app --cov-report=term-missing --cov-fail-under=80

eval:
	uv run python -m app.eval

eval-live:
	uv run python -m app.eval --live

check: lint test eval

docker-build:
	docker build -t cyber-defense-langgraph-agent:0.1.0 .
