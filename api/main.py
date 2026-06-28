import os
from flask import Flask, request, jsonify
import psycopg2

app = Flask(__name__)

DATABASE_URL = os.environ.get("DATABASE_URL")

def get_db_connection():
    if not DATABASE_URL:
        return None
    return psycopg2.connect(DATABASE_URL)

@app.route("/lookup", methods=["GET"])
def lookup_hash():
    hash_value = request.args.get("hash_value")
    if not hash_value:
        return jsonify({"error": "Missing hash_value parameter"}), 400
        
    conn = get_db_connection()
    if not conn:
        return jsonify({"error": "Database URL not configured"}), 500
        
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT plain_text, algo FROM hash_cache WHERE hash_value = %s;", 
                    (hash_value,)
                )
                result = cur.fetchone()
                if result:
                    return jsonify({"found": True, "plain_text": result[0], "algo": result[1]})
                return jsonify({"found": False})
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if conn:
            conn.close()

@app.route("/store", methods=["POST"])
def store_hash():
    data = request.get_json()
    if not data or not all(k in data for k in ("hash_value", "algo", "plain_text")):
        return jsonify({"error": "Invalid payload data"}), 400
        
    conn = get_db_connection()
    if not conn:
        return jsonify({"error": "Database URL not configured"}), 500
        
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO hash_cache (hash_value, algo, plain_text) 
                    VALUES (%s, %s, %s)
                    ON CONFLICT (hash_value) DO NOTHING;
                    """,
                    (data["hash_value"], data["algo"], data["plain_text"])
                )
        return jsonify({"status": "success"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if conn:
            conn.close()