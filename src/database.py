import sqlite3
import os
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "phishshield.db")

# Fixed Single Admin Credentials
ADMIN_USERNAME = "admin"
ADMIN_EMAIL = "admin@phishshield.ai"
ADMIN_PASSWORD = "admin"  # Single fixed admin password

def get_db_connection():
    """Returns a SQLite database connection with row factory enabled."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initializes the SQLite database, adds is_admin column, and seeds the single Admin account."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        )
    """)
    
    # Check if is_admin column exists (migration helper if table previously existed)
    cursor.execute("PRAGMA table_info(users)")
    columns = [col[1] for col in cursor.fetchall()]
    if "is_admin" not in columns:
        try:
            cursor.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER DEFAULT 0")
        except Exception:
            pass
            
    # Seed or ensure the single fixed Admin account exists
    cursor.execute("SELECT id FROM users WHERE username = ? OR email = ?", (ADMIN_USERNAME, ADMIN_EMAIL))
    admin_user = cursor.fetchone()
    admin_pwd_hash = generate_password_hash(ADMIN_PASSWORD)
    now = datetime.now(timezone.utc).isoformat()
    
    if not admin_user:
        cursor.execute(
            "INSERT INTO users (username, email, password_hash, is_admin, created_at) VALUES (?, ?, ?, 1, ?)",
            (ADMIN_USERNAME, ADMIN_EMAIL, admin_pwd_hash, now)
        )
        print(f"[DB] Seeded fixed single Admin account: {ADMIN_USERNAME} / {ADMIN_PASSWORD}")
    else:
        # Ensure username, email, password, and is_admin are set correctly for admin
        cursor.execute("UPDATE users SET is_admin = 1, username = ?, email = ?, password_hash = ? WHERE id = ?", (ADMIN_USERNAME, ADMIN_EMAIL, admin_pwd_hash, admin_user["id"]))
        
    conn.commit()
    conn.close()
    print(f"[DB] SQLite database initialized successfully at: {DB_PATH}")

def register_user(username: str, email: str, password: str) -> tuple[bool, str]:
    """Registers a new regular user with hashed password (no admin registration allowed)."""
    username = username.strip()
    email = email.strip().lower()
    
    if not username or len(username) < 3:
        return False, "Username must be at least 3 characters long."
    if username.lower() == "admin" or username.lower() == "administrator":
        return False, "Admin registration is restricted. Only standard users may register."
    if not email or "@" not in email:
        return False, "Please enter a valid email address."
    if not password or len(password) < 6:
        return False, "Password must be at least 6 characters long."
        
    pwd_hash = generate_password_hash(password)
    now = datetime.now(timezone.utc).isoformat()
    
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, email, password_hash, is_admin, created_at) VALUES (?, ?, ?, 0, ?)",
            (username, email, pwd_hash, now)
        )
        conn.commit()
        conn.close()
        return True, "Account registered successfully! Please sign in."
    except sqlite3.IntegrityError as e:
        error_msg = str(e)
        if "users.username" in error_msg or "UNIQUE constraint failed: users.username" in error_msg:
            return False, "Username is already taken. Please choose another."
        elif "users.email" in error_msg or "UNIQUE constraint failed: users.email" in error_msg:
            return False, "An account with this email already exists."
        return False, "Registration failed due to a database constraint."
    except Exception as e:
        return False, f"Unexpected error during registration: {str(e)}"

def authenticate_user(identifier: str, password: str) -> tuple[bool, dict | None, str]:
    """
    Authenticates a user by username or email and verifies password hash.
    Returns: (is_authenticated: bool, user_dict: dict | None, message: str)
    """
    identifier = identifier.strip()
    if not identifier or not password:
        return False, None, "Please provide both identifier and password."
        
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Search by username or email
        cursor.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identifier, identifier.lower())
        )
        user = cursor.fetchone()
        
        if not user:
            conn.close()
            return False, None, "Invalid username or password."
            
        if check_password_hash(user["password_hash"], password):
            now = datetime.now(timezone.utc).isoformat()
            cursor.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, user["id"]))
            conn.commit()
            
            user_data = {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "is_admin": bool(user["is_admin"]),
                "created_at": user["created_at"]
            }
            conn.close()
            return True, user_data, "Login successful!"
        else:
            conn.close()
            return False, None, "Invalid username or password."
    except Exception as e:
        return False, None, f"Authentication error: {str(e)}"

def get_user_by_id(user_id: int) -> dict | None:
    """Fetches user details by user ID including admin status."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, email, is_admin, created_at, last_login FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        conn.close()
        if user:
            res = dict(user)
            res["is_admin"] = bool(res.get("is_admin", 0))
            return res
        return None
    except Exception:
        return None

if __name__ == "__main__":
    init_db()
