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


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": "running",
        "service": "Capture API"
    })


@app.route("/capture", methods=["POST"])
def capture():

    data = request.get_json()

    if data is None:
        return jsonify({"error": "Invalid JSON"}), 400

    if not isinstance(data, list):
        return jsonify({"error": "Payload must be a JSON array"}), 400

    conn = get_db_connection()

    if not conn:
        return jsonify({"error": "Database URL not configured"}), 500

    try:

        with conn:
            with conn.cursor() as cur:

                cur.execute(
                    """
                    INSERT INTO captures (payload)
                    VALUES (%s)
                    RETURNING id, created_at;
                    """,
                    (Json(data),)
                )

                row = cur.fetchone()

        return jsonify({
            "success": True,
            "id": row[0],
            "created_at": row[1].isoformat()
        })

    except Exception as e:

        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

    finally:

        if conn:
            conn.close()


if __name__ == "__main__":
    app.run()