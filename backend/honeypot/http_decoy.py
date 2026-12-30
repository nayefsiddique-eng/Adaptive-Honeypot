"""
Real HTTP Web & Admin Panel Decoy for PRAETOR/MIRAGE (Phase 2).

This is a real web server built using aiohttp. It listens on port 8080 (or HONEYPOT_HTTP_PORT)
and presents realistic enterprise web decoy traps:
- Fake Enterprise Admin / Router Login Portal (GET/POST /login, /admin)
- Decoy Configuration & Credential Leakage (GET /.env, GET /wp-config.php, GET /config.yaml)
- Web Application Exploit Traps (SQLi, XSS, PHPUnit RCE, Path Traversal)

Every HTTP request (method, path, headers, query parameters, payload, credentials)
is reported in real-time to the PRAETOR backend API at /api/logs/ingest.
"""

import asyncio
import base64
import logging
import os
import time
import uuid
from aiohttp import web
import httpx

from backend.honeypot.internal_client import (
    attach_listener_response_to_buffer,
    create_ingest_client,
    report_event_and_get_policy,
    send_policy_ack,
    sha256_response,
)

logger = logging.getLogger("http_honeypot")
logging.basicConfig(level=logging.INFO)

LISTEN_PORT = int(os.environ.get("HONEYPOT_HTTP_PORT", 8080))
BACKEND_INGEST_URL = os.environ.get("BACKEND_INGEST_URL", "http://127.0.0.1:8000/api/logs/ingest")

_http_client: httpx.AsyncClient | None = None
_http_client_url: str | None = None
_last_policy_epoch: int = 0


async def get_http_client() -> httpx.AsyncClient:
    global _http_client, _http_client_url
    if _http_client is None or _http_client_url != BACKEND_INGEST_URL:
        if _http_client is not None:
            await _http_client.aclose()
        _http_client = create_ingest_client(BACKEND_INGEST_URL, timeout=1.5)
        _http_client_url = BACKEND_INGEST_URL
    return _http_client


async def report_event_with_policy(ip: str, port: int, payload: str, metadata: dict) -> dict:
    """Report HTTP decoy event and return validated policy envelope (current-interaction scope)."""
    global _last_policy_epoch
    client = await get_http_client()
    policy = await report_event_and_get_policy(
        client,
        BACKEND_INGEST_URL,
        {
            "ip_address": ip,
            "port": port,
            "protocol": "http",
            "payload": payload,
            "metadata": metadata,
        },
        logger,
        "HTTP",
        min_epoch=_last_policy_epoch,
    )
    if not policy["fallback_used"] and policy["policy_epoch"] > _last_policy_epoch:
        _last_policy_epoch = policy["policy_epoch"]
    return policy


async def report_event(ip: str, port: int, payload: str, metadata: dict) -> bool:
    """Report HTTP decoy event to PRAETOR ingestion pipeline."""
    policy = await report_event_with_policy(ip, port, payload, metadata)
    return not policy["fallback_used"] or policy["fallback_reason"] not in {
        "http_status_error",
        "transport_error",
    }


# HTML Decoy Templates
LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Enterprise Security Gateway — Login</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
        .card { background: #1e293b; border: 1px solid #334155; padding: 32px; border-radius: 8px; width: 340px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }
        h2 { margin-top: 0; font-size: 18px; color: #38bdf8; text-transform: uppercase; letter-spacing: 1px; }
        label { display: block; font-size: 12px; color: #94a3b8; margin-top: 14px; margin-bottom: 4px; }
        input { width: 100%; padding: 8px 12px; background: #0f172a; border: 1px solid #475569; color: #fff; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; margin-top: 20px; padding: 10px; background: #0284c7; color: white; border: none; border-radius: 4px; font-weight: bold; cursor: pointer; }
        button:hover { background: #0369a1; }
        .footer { font-size: 10px; color: #64748b; margin-top: 16px; text-align: center; }
    </style>
</head>
<body>
    <div class="card">
        <h2>Enterprise Gateway</h2>
        <form method="POST" action="/login">
            <label for="username">Username</label>
            <input type="text" id="username" name="username" required placeholder="admin">
            <label for="password">Password</label>
            <input type="password" id="password" name="password" required>
            <button type="submit">Authenticate</button>
        </form>
        <div class="footer">Restricted Access — Internal Systems Only</div>
    </div>
</body>
</html>"""

DECOY_ENV_TEXT = """# Production Environment Configuration
APP_NAME=EnterpriseCore
APP_ENV=production
APP_KEY=base64:eW91X2ZvdW5kX2FfZGVjb3lfZW52aXJvbm1lbnRfa2V5
DB_HOST=10.0.0.15
DB_PORT=3306
DB_DATABASE=enterprise_prod
DB_USERNAME=admin_root
DB_PASSWORD=P@ssw0rd2026!
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
"""


async def handle_request(request: web.Request) -> web.Response:
    peername = request.transport.get_extra_info('peername')
    client_ip = peername[0] if peername else "127.0.0.1"
    method = request.method
    path = request.path
    query_str = request.query_string
    user_agent = request.headers.get("User-Agent", "unknown")

    body_text = ""
    try:
        if request.can_read_body:
            body_bytes = await request.read()
            body_text = body_bytes.decode('utf-8', errors='ignore')
    except Exception:
        pass

    full_payload = f"{method} {path}"
    if query_str:
        full_payload += f"?{query_str}"
    if body_text:
        full_payload += f"\n{body_text}"

    conn_id = f"http-{uuid.uuid4().hex[:12]}"
    conn_seq = 1
    metadata = {
        "event": "http_request",
        "method": method,
        "path": path,
        "user_agent": user_agent,
        "headers": dict(request.headers),
        "connection_id": conn_id,
        "connection_seq": conn_seq,
    }

    # Route-specific decoy responses and classification flags
    suspicious_paths = [
        "/.env", "/config.env", "/admin", "/login", "/wp-login.php",
        "/phpmyadmin", "/actuator", "/server-status", "/wp-config.php", "/config.yaml",
        "/robots.txt", "/api", "/wp-admin"
    ]
    if any(sp in path for sp in suspicious_paths):
        metadata["event"] = "reconnaissance" if method == "GET" else "exploit_attempt"

    if path in ["/login", "/admin/login", "/admin", "/wp-login.php"] and method == "POST":
        post_data = {}
        try:
            post_data = await request.post()
        except Exception:
            pass
        user = post_data.get("username", post_data.get("log", ""))
        pwd = post_data.get("password", post_data.get("pwd", ""))
        metadata["event"] = "login_attempt"
        metadata["username"] = user
        metadata["password"] = pwd
        report_payload = f"login:{user}:{pwd}"
    elif "eval-stdin.php" in path or "phpunit" in path:
        metadata["event"] = "exploit_attempt"
        report_payload = full_payload
    else:
        report_payload = full_payload

    t_ack_start = time.perf_counter()
    policy_env = await report_event_with_policy(client_ip, LISTEN_PORT, report_payload, metadata)
    deception = policy_env["deception"]

    # Actuate adaptive policy on the CURRENT HTTP interaction:
    # 1. Server banner (experimental correlation header disabled by default)
    applied_banner = deception.get("fake_banners", {}).get("http", "Apache/2.4.52 (Ubuntu)")
    headers = {
        "Server": applied_banner,
    }
    if os.environ.get("PRAETOR_EXPOSE_CORRELATION_HEADERS", "0") == "1":
        headers["X-PRAETOR-Decision-Id"] = policy_env["decision_id"]

    # 2. Bounded response delay
    delay_ms = int(deception.get("response_delay_ms", 0))
    if delay_ms > 0:
        await asyncio.sleep(delay_ms / 1000.0)

    # 3. Dynamic decoy file routes + static decoy endpoints
    decoy_files = [str(f).lstrip("/") for f in deception.get("decoy_files", [])]
    clean_path = path.lstrip("/")
    if clean_path and clean_path in decoy_files:
        body_out = f"# PRAETOR synthetic decoy artifact: {clean_path}\n"
        content_type = "text/plain"
        status_code = 200
    elif path in ["/.env", "/config.env", "/wp-config.php", "/config.yaml"]:
        body_out = DECOY_ENV_TEXT
        content_type = "text/plain"
        status_code = 200
    elif path == "/server-status":
        body_out = "Apache Server Status for prod-web-03 (freeway.internal)\nServer Version: Apache/2.4.52 (Ubuntu)\nServer Built: 2024-03-12T00:00:00\nTotal accesses: 14201 - Total Traffic: 84.2 MB\nCPU Usage: u.42 s.12 cu0 cs0 - .015% CPU load\n.0454 requests/sec - 279 B/second - 6.1 kB/request\n1 requests currently being processed, 49 idle workers\nWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW\n"
        content_type = "text/plain"
        status_code = 200
    elif path == "/actuator":
        body_out = '{"_links":{"self":{"href":"http://localhost:8080/actuator","templated":false},"health":{"href":"http://localhost:8080/actuator/health","templated":false},"info":{"href":"http://localhost:8080/actuator/info","templated":false}}}'
        content_type = "application/json"
        status_code = 200
    elif path == "/robots.txt":
        body_out = "User-agent: *\nDisallow: /admin/\nDisallow: /login/\nDisallow: /.env\nDisallow: /backup/\n"
        content_type = "text/plain"
        status_code = 200
    elif path in ["/api", "/api/v1"]:
        body_out = '{"status":"online","version":"v1.4.2","environment":"production"}'
        content_type = "application/json"
        status_code = 200
    elif path in ["/login", "/admin/login", "/admin", "/wp-login.php"] and method == "POST":
        if deception.get("fake_credentials_accepted"):
            body_out = "<html><body><h2>Authenticated</h2><p>Session initialized.</p></body></html>"
            status_code = 200
        else:
            body_out = LOGIN_HTML.replace("Authenticate", "Invalid Credentials")
            status_code = 401
        content_type = "text/html"
    elif "eval-stdin.php" in path or "phpunit" in path:
        body_out = "Status: OK"
        content_type = "text/plain"
        status_code = 200
    else:
        body_out = LOGIN_HTML
        content_type = "text/html"
        status_code = 200

    raw_http_bytes = f"{status_code}|{applied_banner}|{body_out}".encode("utf-8", errors="ignore")
    observed_hash = sha256_response(raw_http_bytes)
    server_b64 = base64.b64encode(raw_http_bytes).decode("ascii")
    if policy_env.get("fallback_used"):
        attach_listener_response_to_buffer(
            policy_env.get("event_uuid"),
            observed_hash,
            canonical_response_hash=observed_hash,
            server_response_b64=server_b64,
        )
    ack_latency_ms = round((time.perf_counter() - t_ack_start) * 1000.0, 3)
    client = await get_http_client()
    await send_policy_ack(
        client,
        BACKEND_INGEST_URL,
        {
            "decision_id": policy_env["decision_id"],
            "session_id": policy_env["session_id"],
            "event_id": policy_env["event_id"],
            "connection_id": conn_id,
            "connection_seq": conn_seq,
            "protocol": "http",
            "applied_profile": policy_env["profile"],
            "applied_level": deception.get("interaction_level", "low"),
            "applied_delay_ms": delay_ms,
            "applied_banner": applied_banner,
            "applied_decoy_files": decoy_files,
            "fallback_used": policy_env["fallback_used"],
            "fallback_reason": policy_env["fallback_reason"],
            "raw_payload_hash": policy_env["raw_payload_hash"],
            "observed_response_hash": observed_hash,
            "canonical_response_hash": observed_hash,
            "server_response_b64": server_b64,
            "timing_scope": "current_interaction",
            "ack_latency_ms": ack_latency_ms,
        },
        logger,
        "HTTP",
    )
    return web.Response(text=body_out, content_type=content_type, status=status_code, headers=headers)


async def main():
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handle_request)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", LISTEN_PORT)
    logger.info(f"[*] Starting Real HTTP Decoy Honeypot on port {LISTEN_PORT}...")
    await site.start()
    while True:
        await asyncio.sleep(3600)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("[*] HTTP Decoy stopped.")
