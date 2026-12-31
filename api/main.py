import hmac
import json
import logging
import os
import re
import secrets
import time
from datetime import timedelta
from functools import wraps

import psycopg2
from flask import Flask, g, jsonify, redirect, render_template, request, session, url_for
from flask_cors import CORS
from psycopg2.extras import Json
from werkzeug.security import check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")

app = Flask(__name__, template_folder=TEMPLATE_DIR, static_folder=STATIC_DIR, static_url_path="/static")
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Only allow cross-origin requests on the ingestion endpoint, never on the dashboard/auth routes.
CORS(app, resources={r"/capture": {"origins": "*"}}, supports_credentials=False)

DATABASE_URL = os.environ.get("DATABASE_URL")
_configured_secret = os.environ.get("SECRET_KEY", "").strip()
app.secret_key = _configured_secret if _configured_secret else secrets.token_hex(32)

try:
    _session_hours = max(1, min(168, int(os.environ.get("SESSION_HOURS", "12"))))
except ValueError:
    _session_hours = 12

_secure_cookie_env = os.environ.get("SESSION_COOKIE_SECURE")
if _secure_cookie_env is not None:
    _session_cookie_secure = _secure_cookie_env.strip().lower() in ("1", "true", "yes")
else:
    _session_cookie_secure = bool(os.environ.get("VERCEL"))

app.config.update(
    SESSION_COOKIE_NAME="cookiedb_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_session_cookie_secure,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=_session_hours),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,  # 5 MB payload cap
)

# Common two-part public suffixes so e.g. login.example.co.uk groups under example.co.uk
_MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "gen.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br",
    "com.sg", "com.hk", "co.nz", "co.za", "com.mx", "com.tr",
    "co.id", "com.ph", "com.my", "com.tw", "co.kr", "com.cn",
}

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_SAFE_LABEL_RE = re.compile(r"[^a-z0-9.-]+")

# Lightweight per-instance failed login tracker (complements external rate limiting)
_failed_attempts = {}
_MAX_FAILED_ATTEMPTS = 5
_LOCKOUT_SECONDS = 300


def get_db_connection():
    db_url = os.environ.get("DATABASE_URL") or DATABASE_URL
    if not db_url:
        return None
    return psycopg2.connect(db_url)


def get_auth_config():
    username = os.environ.get("ADMIN_USERNAME", "").strip()
    password_hash = os.environ.get("ADMIN_PASSWORD_HASH", "").strip()
    password = os.environ.get("ADMIN_PASSWORD", "")
    secret_key = os.environ.get("SECRET_KEY", "").strip()
    return username, password_hash, password, secret_key


def get_missing_env_vars():
    username, password_hash, password, secret_key = get_auth_config()
    missing = []
    if not username:
        missing.append("ADMIN_USERNAME")
    if not password_hash and not password:
        missing.append("ADMIN_PASSWORD (or ADMIN_PASSWORD_HASH)")
    if not secret_key:
        missing.append("SECRET_KEY")
    if not (os.environ.get("DATABASE_URL") or DATABASE_URL):
        missing.append("DATABASE_URL")
    return missing


def is_auth_configured():
    username, password_hash, password, secret_key = get_auth_config()
    return bool(username and (password_hash or password) and secret_key)


def verify_credentials(submitted_user, submitted_pass):
    username, password_hash, password, secret_key = get_auth_config()
    if not (username and (password_hash or password) and secret_key):
        return False

    user_ok = hmac.compare_digest(
        (submitted_user or "").strip().encode("utf-8"),
        username.encode("utf-8"),
    )

    if password_hash:
        try:
            pass_ok = check_password_hash(password_hash, submitted_pass or "")
        except ValueError:
            pass_ok = False
    else:
        pass_ok = hmac.compare_digest(
            (submitted_pass or "").encode("utf-8"),
            password.encode("utf-8"),
        )

    return user_ok and pass_ok


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token(submitted_token):
    expected = session.get("csrf_token")
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(expected, submitted_token)


def get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def is_locked_out(client_ip):
    entry = _failed_attempts.get(client_ip)
    if not entry:
        return False
    count, first_ts = entry
    if time.time() - first_ts > _LOCKOUT_SECONDS:
        _failed_attempts.pop(client_ip, None)
        return False
    return count >= _MAX_FAILED_ATTEMPTS


def record_failed_login(client_ip):
    now = time.time()
    entry = _failed_attempts.get(client_ip)
    if not entry or now - entry[1] > _LOCKOUT_SECONDS:
        _failed_attempts[client_ip] = (1, now)
    else:
        _failed_attempts[client_ip] = (entry[0] + 1, entry[1])


def clear_failed_logins(client_ip):
    _failed_attempts.pop(client_ip, None)


def is_authenticated():
    username, _, _, _ = get_auth_config()
    if not session.get("authenticated"):
        return False
    session_user = session.get("username", "")
    return bool(username and session_user and hmac.compare_digest(session_user, username))


def login_required_api(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if not is_authenticated():
            return jsonify({"success": False, "error": "Authentication required"}), 401
        return view_func(*args, **kwargs)
    return wrapper


def normalize_domain(raw_domain):
    if not isinstance(raw_domain, str):
        return ""
    domain = raw_domain.strip().lower().lstrip(".")
    if ":" in domain:
        domain = domain.split(":", 1)[0]
    if domain.startswith("www."):
        domain = domain[4:]
    if not domain:
        return ""
    if not _DOMAIN_RE.match(domain):
        return ""
    parts = domain.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def platform_from_domain(domain):
    if not domain or domain == "unknown":
        return "Unknown"
    label = domain.split(".", 1)[0]
    if not label:
        return "Unknown"
    return label.replace("-", " ").replace("_", " ").title()


def parse_cookies_payload(payload):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, str):
        try:
            parsed = json.loads(payload)
            return parsed if isinstance(parsed, list) else []
        except (ValueError, TypeError):
            return []
    return []


def get_platform_and_domain(cookies):
    if not cookies or not isinstance(cookies, list):
        return "Unknown", ""

    counts = {}
    for cookie in cookies:
        if not isinstance(cookie, dict):
            continue
        root = normalize_domain(cookie.get("domain", ""))
        if root:
            counts[root] = counts.get(root, 0) + 1

    if not counts:
        return "Unknown", ""

    top_domain = max(counts, key=counts.get)
    return platform_from_domain(top_domain), top_domain


def get_platform_from_cookies(cookies):
    platform, _ = get_platform_and_domain(cookies)
    return platform


def verify_capture_api_key():
    expected_key = os.environ.get("CAPTURE_API_KEY", "").strip()
    if not expected_key:
        # Optional so existing senders keep working until CAPTURE_API_KEY is configured
        return True

    provided = request.headers.get("X-API-Key", "").strip()
    if not provided:
        auth_header = request.headers.get("Authorization", "").strip()
        if auth_header.lower().startswith("bearer "):
            provided = auth_header[7:].strip()

    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected_key.encode("utf-8"))


def fetch_grouped_captures(limit=1000):
    conn = get_db_connection()
    if not conn:
        raise RuntimeError("Database URL not configured")

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, platform, payload, created_at
                FROM captures
                ORDER BY created_at DESC, id DESC
                LIMIT %s;
                """,
                (limit,),
            )
            rows = cur.fetchall()
            cur.execute("SELECT COUNT(*) FROM captures;")
            total_captures_db = cur.fetchone()[0]
    finally:
        conn.close()

    groups = {}
    total_latest_cookies = 0
    latest_overall_iso = None

    for row_id, stored_platform, raw_payload, created_at in rows:
        cookies = parse_cookies_payload(raw_payload)
        inferred_platform, canonical_domain = get_platform_and_domain(cookies)

        if canonical_domain:
            group_key = canonical_domain
            display_platform = platform_from_domain(canonical_domain)
        else:
            fallback_name = (stored_platform or "Unknown").strip() or "Unknown"
            safe_slug = _SAFE_LABEL_RE.sub("", fallback_name.lower()) or "unknown"
            group_key = safe_slug
            display_platform = fallback_name

        created_iso = created_at.isoformat() if created_at else None
        if latest_overall_iso is None and created_iso:
            latest_overall_iso = created_iso

        cookie_count = len(cookies)
        entry_meta = {
            "id": row_id,
            "created_at": created_iso,
            "cookie_count": cookie_count,
            "stored_platform": stored_platform or "Unknown",
        }

        if group_key not in groups:
            groups[group_key] = {
                "domain": canonical_domain or group_key,
                "has_valid_domain": bool(canonical_domain),
                "platform": display_platform,
                "latest": entry_meta,
                "capture_count": 1,
                "history": [entry_meta],
            }
            total_latest_cookies += cookie_count
        else:
            groups[group_key]["capture_count"] += 1
            groups[group_key]["history"].append(entry_meta)

    domains_list = list(groups.values())
    return {
        "domains": domains_list,
        "stats": {
            "total_domains": len(domains_list),
            "total_captures": total_captures_db,
            "scanned_captures": len(rows),
            "total_latest_cookies": total_latest_cookies,
            "last_updated": latest_overall_iso,
        },
    }


@app.before_request
def setup_csp_nonce():
    g.csp_nonce = secrets.token_urlsafe(16)


@app.after_request
def add_security_headers(response):
    nonce = getattr(g, "csp_nonce", "")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

    if request.path.startswith("/static/"):
        response.headers["Cache-Control"] = "public, max-age=86400"
    elif request.path != "/capture":
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"

    if response.mimetype == "text/html":
        response.headers["Content-Security-Policy"] = (
            f"default-src 'self'; "
            f"img-src 'self' data: https://www.google.com https://*.gstatic.com; "
            f"style-src 'self' 'nonce-{nonce}'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            f"connect-src 'self'; "
            f"frame-ancestors 'none'; "
            f"base-uri 'self'; "
            f"form-action 'self';"
        )
    return response


@app.route("/", methods=["GET"])
def home():
    if not is_authenticated():
        csrf_token = get_csrf_token()
        return render_template(
            "login.html",
            csrf_token=csrf_token,
            csp_nonce=g.csp_nonce,
            error=None,
            missing_env=get_missing_env_vars(),
            capture_key_set=bool(os.environ.get("CAPTURE_API_KEY", "").strip()),
        )

    csrf_token = get_csrf_token()
    return render_template(
        "dashboard.html",
        csrf_token=csrf_token,
        csp_nonce=g.csp_nonce,
        username=session.get("username", ""),
        capture_key_set=bool(os.environ.get("CAPTURE_API_KEY", "").strip()),
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return redirect(url_for("home"))

    if not is_auth_configured():
        return render_template(
            "login.html",
            csrf_token=get_csrf_token(),
            csp_nonce=g.csp_nonce,
            error="Server credentials or SECRET_KEY are not configured in environment variables.",
            missing_env=get_missing_env_vars(),
            capture_key_set=bool(os.environ.get("CAPTURE_API_KEY", "").strip()),
        ), 503

    client_ip = get_client_ip()
    if is_locked_out(client_ip):
        return render_template(
            "login.html",
            csrf_token=get_csrf_token(),
            csp_nonce=g.csp_nonce,
            error="Too many failed attempts. Please wait a few minutes and try again.",
            missing_env=get_missing_env_vars(),
            capture_key_set=bool(os.environ.get("CAPTURE_API_KEY", "").strip()),
        ), 429

    csrf_token = request.form.get("csrf_token", "")
    if not verify_csrf_token(csrf_token):
        return render_template(
            "login.html",
            csrf_token=get_csrf_token(),
            csp_nonce=g.csp_nonce,
            error="Session expired or invalid CSRF token. Please try again.",
            missing_env=get_missing_env_vars(),
            capture_key_set=bool(os.environ.get("CAPTURE_API_KEY", "").strip()),
        ), 400

    submitted_user = request.form.get("username", "")
    submitted_pass = request.form.get("password", "")

    if verify_credentials(submitted_user, submitted_pass):
        clear_failed_logins(client_ip)
        session.clear()
        session.permanent = True
        session["authenticated"] = True
        session["username"] = os.environ.get("ADMIN_USERNAME", "").strip()
        session["csrf_token"] = secrets.token_hex(32)
        return redirect(url_for("home"))

    record_failed_login(client_ip)
    time.sleep(0.35)
    return render_template(
        "login.html",
        csrf_token=get_csrf_token(),
        csp_nonce=g.csp_nonce,
        error="Invalid username or password.",
        missing_env=get_missing_env_vars(),
        capture_key_set=bool(os.environ.get("CAPTURE_API_KEY", "").strip()),
    ), 401


@app.route("/logout", methods=["POST"])
def logout():
    csrf_token = request.form.get("csrf_token", "")
    if is_authenticated() and not verify_csrf_token(csrf_token):
        return jsonify({"success": False, "error": "Invalid CSRF token"}), 400
    session.clear()
    return redirect(url_for("home"))


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "running",
        "service": "Capture API",
    })


@app.route("/api/captures", methods=["GET"])
@login_required_api
def list_captures():
    try:
        result = fetch_grouped_captures(limit=1000)
        return jsonify({"success": True, **result})
    except RuntimeError:
        return jsonify({"success": False, "error": "Database URL not configured"}), 500
    except Exception:
        logger.exception("Failed to fetch grouped captures")
        return jsonify({"success": False, "error": "Failed to load captures from database"}), 500


@app.route("/api/captures/<int:capture_id>", methods=["GET"])
@login_required_api
def get_capture_detail(capture_id):
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({"success": False, "error": "Database URL not configured"}), 500

        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, platform, payload, created_at
                FROM captures
                WHERE id = %s;
                """,
                (capture_id,),
            )
            row = cur.fetchone()

        if not row:
            return jsonify({"success": False, "error": "Capture not found"}), 404

        row_id, stored_platform, raw_payload, created_at = row
        cookies = parse_cookies_payload(raw_payload)
        inferred_platform, canonical_domain = get_platform_and_domain(cookies)
        display_platform = platform_from_domain(canonical_domain) if canonical_domain else (stored_platform or "Unknown")

        return jsonify({
            "success": True,
            "id": row_id,
            "platform": display_platform,
            "domain": canonical_domain or (stored_platform or "unknown").lower(),
            "has_valid_domain": bool(canonical_domain),
            "created_at": created_at.isoformat() if created_at else None,
            "cookie_count": len(cookies),
            "payload": cookies,
        })
    except Exception:
        logger.exception("Failed to fetch capture %s", capture_id)
        return jsonify({"success": False, "error": "Failed to load capture details"}), 500
    finally:
        if conn:
            conn.close()


@app.route("/api/captures/clear", methods=["POST"])
@login_required_api
def clear_all_captures():
    csrf_token = request.headers.get("X-CSRF-Token", "").strip()
    if not csrf_token:
        body = request.get_json(silent=True)
        if isinstance(body, dict):
            csrf_token = str(body.get("csrf_token", "")).strip()
    if not verify_csrf_token(csrf_token):
        return jsonify({"success": False, "error": "Invalid CSRF token"}), 400

    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({"success": False, "error": "Database URL not configured"}), 500

        with conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM captures;")
                deleted_count = cur.rowcount

        return jsonify({
            "success": True,
            "deleted": max(0, deleted_count),
        })
    except Exception:
        logger.exception("Failed to clear captures table")
        return jsonify({"success": False, "error": "Failed to clear database"}), 500
    finally:
        if conn:
            conn.close()


@app.route("/capture", methods=["POST"])
def capture():
    if not verify_capture_api_key():
        return jsonify({"success": False, "error": "Unauthorized"}), 401

    data = request.get_json(silent=True)

    if data is None:
        return jsonify({"error": "Invalid JSON"}), 400

    if not isinstance(data, list):
        return jsonify({"error": "Payload must be a JSON array"}), 400

    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({"error": "Database URL not configured"}), 500

        platform = get_platform_from_cookies(data)
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO captures (platform, payload)
                    VALUES (%s, %s)
                    RETURNING id, created_at;
                    """,
                    (platform, Json(data)),
                )
                row = cur.fetchone()

        return jsonify({
            "success": True,
            "id": row[0],
            "platform": platform,
            "created_at": row[1].isoformat(),
        })

    except Exception:
        logger.exception("Failed to store capture")
        return jsonify({
            "success": False,
            "error": "Database error while saving capture",
        }), 500

    finally:
        if conn:
            conn.close()


if __name__ == "__main__":
    app.run(debug=False)
