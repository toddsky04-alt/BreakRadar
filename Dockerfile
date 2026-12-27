FROM python:3.12-slim

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY profiles ./profiles
COPY skills ./skills

RUN pip install --no-cache-dir .

ENTRYPOINT ["breakradar"]
CMD ["scan", "/workspace"]
