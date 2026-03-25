FROM python:3.11-slim

# Minimal attack surface — no shell utilities beyond what the agent needs
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# The agent image is built by Dev 1 — this Dockerfile is for the sandbox wrapper
# that enforces output format and environment contracts.

# Drop all Linux capabilities except what's strictly needed
# (set in docker run via --cap-drop ALL --cap-add NET_BIND_SERVICE)

# Output directory where findings JSON lines are written
RUN mkdir -p /output
VOLUME ["/output"]

# Agent binary/entrypoint is provided by Dev 1's image
# This Dockerfile just enforces the sandbox contract:
#   - Reads: SHADOWNET_TARGET_URL, SHADOWNET_SCAN_ID, SHADOWNET_SCOPE_*
#   - Writes: newline-delimited JSON to stdout (one finding per line)
#   - Writes: SUMMARY:{...} as final stdout line
#   - Exit code 0 = success, non-zero = error

LABEL shadownet.role="agent-sandbox"
LABEL shadownet.contract.input="SHADOWNET_TARGET_URL,SHADOWNET_SCAN_ID"
LABEL shadownet.contract.output="ndjson-findings-to-stdout"
