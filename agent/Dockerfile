FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install Playwright browsers for JS rendering
RUN playwright install chromium --with-deps 2>/dev/null || true

COPY . .

RUN mkdir -p /output

LABEL shadownet.role="agent"
LABEL shadownet.contract.version="1.0"

# stdout = NDJSON findings + SUMMARY line
# stderr = logs
CMD ["python", "agent.py"]
