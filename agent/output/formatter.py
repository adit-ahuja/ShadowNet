"""
Output Formatter

Writes to stdout in the NDJSON format Dev 2 expects:
  - One JSON object per line for each finding
  - A SUMMARY: line at the end
  - Patch files written to /output/fix-{fingerprint}.patch
"""
import hashlib
import json
import logging
import os
import sys
import time
from typing import Optional

from core.config import AgentConfig
from core.models import Finding

logger = logging.getLogger(__name__)


def _fingerprint(finding: Finding) -> str:
    key = f"{finding.vuln_type}|{finding.endpoint}|{finding.parameter or ''}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


class OutputFormatter:
    def __init__(self, config: AgentConfig):
        self.config = config
        self._emitted: list[Finding] = []

    def emit(self, finding: Finding):
        """Write a single finding as a JSON line to stdout."""
        fp = _fingerprint(finding)
        data = finding.to_dict()
        print(json.dumps(data), flush=True)
        self._emitted.append(finding)
        logger.info(
            f"[output] Emitted {finding.vuln_type.upper()} "
            f"{finding.endpoint} confidence={finding.confidence:.2f}"
        )

    def emit_summary(self, modules_run: list[str], http_requests: int, start_time: float):
        """Write the SUMMARY: line — must be the last stdout line."""
        summary = {
            "http_requests": http_requests,
            "modules_run": modules_run,
            "duration_seconds": int(time.time() - start_time),
            "findings_count": len(self._emitted),
        }
        print(f"SUMMARY:{json.dumps(summary)}", flush=True)

    def write_patch(self, finding: Finding, patch_content: str):
        """Write a patch file to /output for Dev 2 to apply in the fix PR."""
        fp = _fingerprint(finding)
        path = os.path.join(self.config.output_dir, f"fix-{fp}.patch")
        os.makedirs(self.config.output_dir, exist_ok=True)
        try:
            with open(path, "w") as fh:
                fh.write(patch_content)
            logger.info(f"[output] Patch written: {path}")
        except Exception as e:
            logger.warning(f"[output] Could not write patch: {e}")


class PatchGenerator:
    """
    Generates code-level fix patches for common vulnerability types.
    These are heuristic patches — always review before applying.
    """

    def generate(self, finding: Finding) -> Optional[str]:
        generators = {
            "sqli": self._patch_sqli,
            "xss": self._patch_xss,
            "broken_auth": self._patch_auth,
            "path_traversal": self._patch_traversal,
        }
        gen = generators.get(finding.vuln_type)
        if gen:
            return gen(finding)
        return None

    def _patch_sqli(self, finding: Finding) -> str:
        param = finding.parameter or "user_input"
        return f"""--- a/app/db.py
+++ b/app/db.py
@@ SQLi fix for endpoint {finding.endpoint} parameter '{param}' @@
-    query = f"SELECT * FROM table WHERE {param} = '{{request.args['{param}']}}'\"
+    query = "SELECT * FROM table WHERE {param} = %s"
+    cursor.execute(query, (request.args['{param}'],))
"""

    def _patch_xss(self, finding: Finding) -> str:
        param = finding.parameter or "user_input"
        return f"""--- a/app/views.py
+++ b/app/views.py
@@ XSS fix for endpoint {finding.endpoint} parameter '{param}' @@
-    output = request.args['{param}']
+    from markupsafe import escape
+    output = escape(request.args['{param}'])
"""

    def _patch_auth(self, finding: Finding) -> str:
        return f"""--- a/app/middleware.py
+++ b/app/middleware.py
@@ Auth fix for endpoint {finding.endpoint} @@
+    @require_auth
     def {finding.endpoint.strip('/').replace('/', '_')}():
"""

    def _patch_traversal(self, finding: Finding) -> str:
        param = finding.parameter or "path"
        return f"""--- a/app/files.py
+++ b/app/files.py
@@ Path traversal fix for parameter '{param}' @@
-    filepath = os.path.join(BASE_DIR, request.args['{param}'])
+    import os
+    BASE_DIR = '/var/app/files'
+    filepath = os.path.realpath(os.path.join(BASE_DIR, request.args['{param}']))
+    if not filepath.startswith(BASE_DIR):
+        abort(400, 'Invalid path')
"""
