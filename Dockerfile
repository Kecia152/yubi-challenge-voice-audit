FROM python:3.13.3-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY pyproject.toml Makefile README.md SUBMISSION.md ./
COPY src/ ./src/
COPY data/ ./data/
COPY tests/ ./tests/

CMD ["python3", "-m", "src.main", "--all"]
