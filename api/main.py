import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import psycopg

app = FastAPI(title="Hash DB Cache Server")

# Add this alias right under app so Vercel can't miss it
handler = app


# Grab the Neon connection string from environment variables
DATABASE_URL = os.environ.get("DATABASE_URL")

def get_db_connection():
    if not DATABASE_URL:
        raise HTTPException(status_code=500, detail="Database URL not configured.")
    # Psycopg 3 syntax to connect directly to Postgres
    return psycopg.connect(DATABASE_URL)

class HashStoreRequest(BaseModel):
    hash_value: str
    algo: str
    plain_text: str

@app.get("/lookup")
def lookup_hash(hash_value: str):
    """Checks Neon DB if the hash has already been decoded/verified."""
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT plain_text, algo FROM hash_cache WHERE hash_value = %s;", 
                    (hash_value,)
                )
                result = cur.fetchone()
                if result:
                    return {"found": True, "plain_text": result[0], "algo": result[1]}
                return {"found": False}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/store")
def store_hash(data: HashStoreRequest):
    """Saves a newly computed hash into Neon DB cache."""
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO hash_cache (hash_value, algo, plain_text) 
                    VALUES (%s, %s, %s)
                    ON CONFLICT (hash_value) DO NOTHING;
                    """,
                    (data.hash_value, data.algo, data.plain_text)
                )
                conn.commit()
        return {"status": "success"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))