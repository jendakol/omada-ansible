FROM python:3.13-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "pytest>=8" "requests>=2.32" "PyYAML>=6" "mcp>=2.3,<3"
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
