PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.PHONY: test benchmark compare status gui docker-benchmark clean

test:
	$(PYTHON) -B -m unittest discover -s tests -v

benchmark:
	$(PYTHON) -B benchmarks/run_benchmarks.py

compare:
	$(PYTHON) -B main.py compare

status:
	$(PYTHON) -B main.py status

gui:
	$(PYTHON) -B gui.py

docker-benchmark:
	docker build -f docker/Dockerfile -t sentinel-remediation:1.0.0 . && docker compose -f docker/docker-compose.yml run --rm --no-build sentinel-repro

clean:
	find . -type d -name '__pycache__' -exec rm -rf {} +
