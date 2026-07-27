import os
import json
from flask import Flask, request, jsonify
import psycopg2
from psycopg2.extras import Json
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

DATABASE_URL = os.environ.get("DATABASE_URL")


def get_db_connection():
    if not DATABASE_URL:
        return None
    return psycopg2.connect(DATABASE_URL)


def get_platform_from_cookies(cookies):
    if not cookies:
        return "Unknown"

    # Count occurrences of each domain
    domains = {}

    for cookie in cookies:
        domain = cookie.get("domain", "").lower().lstrip(".")
        if domain:
            domains[domain] = domains.get(domain, 0) + 1

    if not domains:
        return "Unknown"

    # Most common domain
    domain = max(domains, key=domains.get)

    # Remove www.
    if domain.startswith("www."):
        domain = domain[4:]

    # Platform name = first part of domain
    return domain.split(".")[0].capitalize()




@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": "running",
        "service": "Capture API"
    })


# @app.route("/capture", methods=["POST"])
# def capture():

#     data = request.get_json()

#     if data is None:
#         return jsonify({"error": "Invalid JSON"}), 400

#     if not isinstance(data, list):
#         return jsonify({"error": "Payload must be a JSON array"}), 400

#     conn = get_db_connection()

#     if not conn:
#         return jsonify({"error": "Database URL not configured"}), 500

#     try:
#         platform = get_platform_from_cookies(data)
#         with conn:
#             with conn.cursor() as cur:

#                 # cur.execute(
#                 #     """
#                 #     INSERT INTO captures (payload)
#                 #     VALUES (%s , %s)
#                 #     RETURNING id, created_at;
#                 #     """,
#                 #     (platform,Json(data))
#                 # )
#                 cur.execute(
#                     """
#                     INSERT INTO captures (platform, payload)
#                     VALUES (%s, %s)
#                     RETURNING id, created_at;
#                     """,
#                     (platform, Json(data))
#                 )

#                 row = cur.fetchone()

#         return jsonify({
#             "success": True,
#             "id": row[0],
#             "platform": platform,
#             "created_at": row[1].isoformat()
#         })

#     except Exception as e:

#         return jsonify({
#             "success": False,
#             "error": str(e)
#         }), 500

#     finally:

#         if conn:
#             conn.close()

@app.route("/capture", methods=["POST"])
def capture():

    print("Capture endpoint hit")

    data = request.get_json()
    print("Received:", data)

    if data is None:
        return jsonify({"error": "Invalid JSON"}), 400

    platform = get_platform_from_cookies(data)
    print("Platform:", platform)

    conn = get_db_connection()
    print("Database connected:", conn is not None)

    try:
        with conn:
            with conn.cursor() as cur:

                print("Executing SQL...")

                cur.execute(
                    """
                    INSERT INTO captures (platform, payload)
                    VALUES (%s, %s)
                    RETURNING id, created_at;
                    """,
                    (platform, Json(data))
                )

                print("SQL executed")

                row = cur.fetchone()
                print("Row:", row)

        return jsonify({"success": True})

    except Exception:
        import traceback
        traceback.print_exc()
        raise


if __name__ == "__main__":
    app.run()
