import os

# Vercel serverless temporary database
os.environ.setdefault("DB_PATH", "/tmp/scamshield.db")

from app import app

# Vercel uses this Flask application
