FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir httpx fastapi uvicorn[standard]

WORKDIR /app

# This container sits inside the isolated sandbox network.
# It acts as a transparent HTTP proxy to the real target app,
# allowing the agent to attack a mirror without ever touching production.
COPY mirror_proxy.py .

ENV TARGET_URL=""
ENV PORT=8080

EXPOSE 8080
LABEL shadownet.role="target-mirror"

CMD ["python", "mirror_proxy.py"]
