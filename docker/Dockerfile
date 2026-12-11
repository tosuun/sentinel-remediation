FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 \
        nmap \
        openssh-client \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY README.md LICENSE pyproject.toml requirements.txt Makefile config.example.json main.py gui.py reset_lab_baseline.py ./
COPY src ./src
COPY tests ./tests
COPY data ./data
COPY ui ./ui
COPY benchmarks ./benchmarks
COPY results/budget-comparisons ./results/budget-comparisons

# Default command runs the full automated test suite and reproduces all CSV tables & B&W SVG figures.
CMD ["sh", "-c", "python3 -B -m unittest discover -s tests -v && python3 -B benchmarks/run_benchmarks.py"]
