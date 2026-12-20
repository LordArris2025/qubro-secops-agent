.PHONY: install fixtures test bench run lint

install:
	pip install -r requirements-dev.txt

fixtures:
	python fixtures/generate.py

test:
	python -m pytest

bench:
	python bench/run_bench.py

run:
	@test -f .env || cp .env.example .env
	set -a; . ./.env; set +a; uvicorn app.main:app --reload --port 8000

lint:
	ruff check .
