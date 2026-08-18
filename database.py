import os
from dotenv import load_dotenv
from supabase import create_client
from werkzeug.security import generate_password_hash

load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_SECRET_KEY = os.getenv("SUPABASE_SECRET_KEY")

if not SUPABASE_URL or not SUPABASE_SECRET_KEY:
    raise RuntimeError("Supabase configuration missing in .env")

db = create_client(SUPABASE_URL, SUPABASE_SECRET_KEY)

def get_settings():
    try:
        res = db.table("settings").select("*").execute()
        data = res.data or []
        settings = {}
        for row in data:
            key = row.get("key")
            val = row.get("value")
            if key:
                settings[key] = val
        return settings
    except Exception:
        return {}

def set_settings(new_settings):
    try:
        for key, value in new_settings.items():
            if isinstance(value, list):
                import json
                value = json.dumps(value, ensure_ascii=False)
            else:
                value = str(value)
            
            existing = db.table("settings").select("key").eq("key", key).execute().data
            if existing:
                db.table("settings").update({"value": value}).eq("key", key).execute()
            else:
                db.table("settings").insert({"key": key, "value": value}).execute()
    except Exception as e:
        print(f"Error saving settings: {e}")

def seed_admin():
    try:
        rows = db.table("users").select("*").eq("username", "admin").execute().data or []
        if not rows:
            db.table("users").insert({
                "username": "admin",
                "password_hash": generate_password_hash("admin123"),
                "role": "admin"
            }).execute()
    except Exception as e:
        print(f"Error seeding admin: {e}")