# config.py
import os

class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "change_this_secret")
    DATABASE_URL = os.environ.get("DATABASE_URL", "")
    if not DATABASE_URL:
        SQLALCHEMY_DATABASE_URI = "sqlite:///salamchat.db"
    else:
        SQLALCHEMY_DATABASE_URI = DATABASE_URL.replace("postgres://", "postgresql://", 1)
    SQLALCHEMY_TRACK_MODIFICATIONS = False
