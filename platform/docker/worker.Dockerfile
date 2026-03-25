FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl docker.io \
    libpango-1.0-0 libpangoft2-1.0-0 libcairo2 libgdk-pixbuf-2.0-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /tmp/shadownet/reports

LABEL shadownet.role="platform-worker"

CMD ["celery", "-A", "worker.tasks", "worker", "--loglevel=info"]
