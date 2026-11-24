import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "secureid_enterprise_secret_key_2026_super_secure")
    JWT_EXPIRATION_HOURS = int(os.getenv("JWT_EXPIRATION_HOURS", "24"))
    
    # Database mode: 'sqlite' or 'mysql'
    # Default to sqlite for seamless zero-setup, configurable to MySQL for enterprise deployment
    DB_TYPE = os.getenv("DB_TYPE", "sqlite")
    
    # SQLite Configuration
    SQLITE_PATH = os.getenv("SQLITE_PATH", os.path.join(BASE_DIR, "secureid.db"))
    
    # MySQL Configuration (used if DB_TYPE='mysql')
    MYSQL_HOST = os.getenv("MYSQL_HOST", "localhost")
    MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306"))
    MYSQL_USER = os.getenv("MYSQL_USER", "root")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
    MYSQL_DATABASE = os.getenv("MYSQL_DATABASE", "secureid_governance")
    
    # CORS
    CORS_ORIGINS = os.getenv("CORS_ORIGINS", "*")
    
    # IGA & Risk Engine Thresholds
    EXCESSIVE_PERMISSIONS_THRESHOLD = int(os.getenv("EXCESSIVE_PERMISSIONS_THRESHOLD", "8"))
    INACTIVE_ACCOUNT_DAYS_THRESHOLD = int(os.getenv("INACTIVE_ACCOUNT_DAYS_THRESHOLD", "60"))
    DORMANT_ACCESS_DAYS_THRESHOLD = int(os.getenv("DORMANT_ACCESS_DAYS_THRESHOLD", "90"))
