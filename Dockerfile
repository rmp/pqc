FROM python:3.13-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends binutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY pyproject.toml build.py ./
COPY src/ src/

RUN pip install --no-cache-dir ".[build]" \
    && python build.py
