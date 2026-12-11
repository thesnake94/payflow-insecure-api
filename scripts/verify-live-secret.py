#!/usr/bin/env python3
"""Exercise TruffleHog verification and revocation entirely on the CI runner."""

import hmac
import json
import os
import secrets
import subprocess
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

DETECTOR = "PayFlowDisposableReadToken"
IMAGE = "ghcr.io/trufflesecurity/trufflehog:3.100.1"


def scan(repository: Path) -> tuple[int, int]:
    result = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "host",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{repository}:/fixture:ro", IMAGE, "git", "file:///fixture/repo",
            "--config=/fixture/trufflehog.yaml", "--only-verified", "--fail", "--no-update", "--json",
        ],
        capture_output=True, encoding="utf-8", timeout=90, check=False,
    )
    verified = sum(
        item.get("Verified") is True
        for line in result.stdout.splitlines()
        if line.strip()
        for item in [json.loads(line)]
    )
    return result.returncode, verified


def main() -> None:
    token = "payflow-live-" + secrets.token_hex(24)
    active_token = token
    responses = Counter()

    def authorize(candidate: str) -> int:
        return 200 if active_token and hmac.compare_digest(active_token, candidate) else 401

    class Verifier(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.path != "/verify":
                self.send_error(404)
                return
            try:
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                candidate = payload[DETECTOR]["token"][-1]
                status = authorize(candidate)
            except (IndexError, KeyError, TypeError, ValueError):
                status = 400
            responses[status] += 1
            self.send_response(status)
            self.end_headers()

        def log_message(self, *_args) -> None:
            pass

    with TemporaryDirectory(prefix="payflow-live-") as directory, ThreadingHTTPServer(
        ("127.0.0.1", 0), Verifier,
    ) as server:
        fixture = Path(directory)
        repo = fixture / "repo"
        repo.mkdir()
        (repo / "credential.txt").write_text(f"temporary_read_token={token}\n", encoding="utf-8")
        git = ["git", "-C", str(repo)]
        subprocess.run([*git, "init", "--quiet"], check=True)
        subprocess.run([*git, "add", "credential.txt"], check=True)
        subprocess.run(
            [*git, "-c", "user.name=PayFlow CI", "-c", "user.email=ci@payflow.invalid",
             "commit", "--quiet", "-m", "Isolated live-token fixture"],
            check=True,
        )
        (fixture / "trufflehog.yaml").write_text(
            f"""detectors:
  - name: {DETECTOR}
    keywords: [payflow-live-]
    regex:
      token: '(payflow-live-[0-9a-f]{{48}})'
    verify:
      - endpoint: http://127.0.0.1:{server.server_port}/verify
        unsafe: true
        successRanges: ['200']
        rotatedRanges: ['401']
""",
            encoding="utf-8",
        )
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            code, count = scan(fixture)
            if code != 183 or count != 1 or responses[200] == 0:
                raise RuntimeError(f"Active credential proof failed (exit={code}, verified={count}, HTTP={dict(responses)})")
            print("LIVE_PROOF active HTTP=200 verified=1 exit=183", flush=True)

            active_token = ""
            code, count = scan(fixture)
            if code != 0 or count != 0 or responses[401] == 0:
                raise RuntimeError(f"Revocation proof failed (exit={code}, verified={count}, HTTP={dict(responses)})")
            print("LIVE_PROOF revoked HTTP=401 verified=0 exit=0", flush=True)
        finally:
            active_token = ""
            server.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
