import hashlib
import hmac
import math
import os
import re
import secrets
import sqlite3
import string

DB_NAME = "password_history.db"

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "monkey",
    "letmein", "dragon", "111111", "baseball", "iloveyou", "trustno1",
    "sunshine", "master", "welcome", "shadow", "ashley", "football",
    "jesus", "michael", "ninja", "mustang", "password1", "admin", "admin123"
}


# --- Database & Cryptography Functions ---

def init_db():
    """Initialize SQLite database to store salted password hashes."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            salt BLOB NOT NULL,
            pw_hash BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    return conn


def hash_password(password: str, salt: bytes = None) -> tuple[bytes, bytes]:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    if salt is None:
        salt = os.urandom(16)
    pw_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return salt, pw_hash


def is_password_reused(conn: sqlite3.Connection, username: str, password: str) -> bool:
    """Check if the password matches any previously saved hash for the user."""
    cursor = conn.cursor()
    cursor.execute("SELECT salt, pw_hash FROM password_history WHERE username = ?", (username,))
    for salt, stored_hash in cursor.fetchall():
        _, candidate_hash = hash_password(password, salt)
        if hmac.compare_digest(stored_hash, candidate_hash):
            return True
    return False


def save_password(conn: sqlite3.Connection, username: str, password: str):
    """Store the salted password hash in the database."""
    salt, pw_hash = hash_password(password)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO password_history (username, salt, pw_hash) VALUES (?, ?, ?)",
        (username, salt, pw_hash)
    )
    conn.commit()


# --- Password Analysis Functions ---

def calculate_entropy(password: str) -> float:
    """Estimate password entropy in bits based on character pool size."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 32
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def has_sequential_chars(password: str, seq_len: int = 3) -> bool:
    """Detect sequential characters like 'abc' or '123'."""
    lower = password.lower()
    for i in range(len(lower) - seq_len + 1):
        chunk = lower[i:i + seq_len]
        if all(ord(chunk[j + 1]) - ord(chunk[j]) == 1 for j in range(seq_len - 1)):
            return True
    return False


def analyze_password(password: str) -> dict:
    """Evaluate password length, complexity, and uniqueness."""
    score = 0
    feedback = []

    # 1. Length check
    length = len(password)
    if length >= 12:
        score += 30
    elif length >= 8:
        score += 15
        feedback.append("Use at least 12 characters for stronger security.")
    else:
        feedback.append("Password is too short (minimum 8 characters, 12+ recommended).")

    # 2. Complexity checks
    if re.search(r"[a-z]", password):
        score += 10
    else:
        feedback.append("Add lowercase letters (a-z).")

    if re.search(r"[A-Z]", password):
        score += 15
    else:
        feedback.append("Add uppercase letters (A-Z).")

    if re.search(r"\d", password):
        score += 15
    else:
        feedback.append("Add numbers (0-9).")

    if re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=/\\\[\]~`]", password):
        score += 15
    else:
        feedback.append("Add special characters (e.g., !, @, #, $, %).")

    # 3. Uniqueness & pattern checks
    if password.lower() in COMMON_PASSWORDS:
        score = min(score, 10)
        feedback.append("This is a commonly breached password. Avoid dictionary/common passwords.")
    else:
        score += 15

    if re.search(r"(.)\1{2,}", password):
        score = max(0, score - 15)
        feedback.append("Avoid repeating the same character 3 or more times in a row.")

    if has_sequential_chars(password):
        score = max(0, score - 15)
        feedback.append("Avoid sequential characters like '123' or 'abc'.")

    # Rating classification
    if score >= 85:
        rating = "Very Strong"
    elif score >= 65:
        rating = "Strong"
    elif score >= 40:
        rating = "Moderate"
    else:
        rating = "Weak"

    return {
        "score": score,
        "rating": rating,
        "entropy": calculate_entropy(password),
        "feedback": feedback,
    }


# --- Password Generator ---

def suggest_strong_password(length: int = 16) -> str:
    """Generate a cryptographically secure random password."""
    length = max(length, 12)
    special_chars = "!@#$%^&*()-_=+?"
    all_chars = string.ascii_lowercase + string.ascii_uppercase + string.digits + special_chars

    # Guarantee at least one character from each category
    chars = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(special_chars),
    ]
    chars += [secrets.choice(all_chars) for _ in range(length - 4)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# --- Main CLI ---

def main():
    conn = init_db()
    print("=== Password Strength Analyzer ===")

    while True:
        print("\n1. Analyze & Check Password")
        print("2. Generate Strong Password Suggestions")
        print("3. Exit")
        choice = input("Choose an option (1-3): ").strip()

        if choice == "1":
            username = input("Enter username (for reuse check): ").strip() or "default_user"
            password = input("Enter password to evaluate: ")

            result = analyze_password(password)
            reused = is_password_reused(conn, username, password)

            print("\n--- Analysis Report ---")
            print(f"Strength Rating : {result['rating']} ({result['score']}/100)")
            print(f"Estimated Entropy: {result['entropy']} bits")
            print(f"Previously Used : {'YES (Do not reuse!)' if reused else 'No'}")

            if result["feedback"]:
                print("\nSuggestions to Improve:")
                for tip in result["feedback"]:
                    print(f"  - {tip}")

            if result["score"] < 65 or reused:
                print("\nRecommended Strong Alternatives:")
                for _ in range(3):
                    print(f"  * {suggest_strong_password(16)}")

            if not reused and result["score"] >= 65:
                save_choice = input("\nSave this password hash to history? (y/n): ").strip().lower()
                if save_choice == "y":
                    save_password(conn, username, password)
                    print("Password hash saved securely.")

        elif choice == "2":
            try:
                length = int(input("Desired length (min 12, default 16): ").strip() or "16")
            except ValueError:
                length = 16
            print("\nGenerated Strong Passwords:")
            for _ in range(3):
                print(f"  * {suggest_strong_password(length)}")

        elif choice == "3":
            print("Exiting. Stay secure!")
            break
        else:
            print("Invalid option. Please choose 1, 2, or 3.")

    conn.close()


if __name__ == "__main__":
    main()