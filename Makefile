.PHONY: install dev lint typecheck test doctor docker-build docker-up docker-down

install:
	pip install -e .

dev:
	pip install -e ".[dev,llm,report]"

lint:
	ruff check adjudge tests

typecheck:
	mypy adjudge

test:
	pytest -q

eval:
	pytest tests/eval -q

doctor:
	adjudge doctor

docker-build:
	docker compose build

docker-up:
	docker compose up

docker-down:
	docker compose down
