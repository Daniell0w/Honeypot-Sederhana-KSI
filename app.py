import json
import os
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, render_template, request

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "honeypot.jsonl"


def get_client_ip() -> str:
    """Return client IP, respecting X-Forwarded-For when behind a proxy."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def write_log(event_type: str, extra: dict | None = None) -> None:
    """Append a structured JSON line for every captured honeypot event."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event_type,
        "ip": get_client_ip(),
        "method": request.method,
        "path": request.path,
        "user_agent": request.headers.get("User-Agent", ""),
        "query": request.args.to_dict(flat=True),
    }
    if extra:
        record.update(extra)

    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
@app.route("/admin", methods=["GET", "POST"])
@app.route("/admin/login", methods=["GET", "POST"])
@app.route("/wp-login.php", methods=["GET", "POST"])
def fake_login():
    """Serve a realistic admin login page and log all visits and credential attempts."""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        write_log(
            "login_attempt",
            {"username": username, "password": password},
        )
        return (
            render_template(
                "login.html",
                error="Username atau password salah. Silakan coba lagi.",
            ),
            401,
        )

    write_log("page_visit")
    return render_template("login.html", error=None)


@app.route("/<path:subpath>", methods=["GET", "POST", "PUT", "DELETE", "HEAD"])
def catch_all_probe(subpath: str):
    """Log arbitrary path probes from scanners or attackers."""
    write_log("probe", {"subpath": f"/{subpath}"})
    return "Not Found", 404


if __name__ == "__main__":
    host = os.environ.get("HONEYPOT_HOST", "0.0.0.0")
    port = int(os.environ.get("HONEYPOT_PORT", "5000"))
    app.run(host=host, port=port, debug=False)
