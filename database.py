import sqlite3
import datetime
import requests
import logging

DB_FILE = "honeypot.db"

# Configure logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("honeypot_db")

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    # Create logs table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT,
        username TEXT,
        password TEXT,
        timestamp TEXT,
        country TEXT,
        city TEXT,
        latitude REAL,
        longitude REAL
    )
    """)
    
    # Create commands table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS commands (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        log_id INTEGER,
        command TEXT,
        timestamp TEXT,
        FOREIGN KEY (log_id) REFERENCES logs (id)
    )
    """)

    # Create malware_downloads table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS malware_downloads (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        log_id INTEGER,
        url TEXT,
        file_path TEXT,
        sha256 TEXT,
        timestamp TEXT,
        FOREIGN KEY (log_id) REFERENCES logs (id)
    )
    """)
    
    conn.commit()
    conn.close()
    logger.info("Database initialized successfully.")

def get_geo_info(ip):
    """
    Fetches geolocation information for an IP address using ip-api.com.
    Handles local IPs and errors gracefully.
    """
    # Check if IP is local/loopback
    if ip in ("127.0.0.1", "localhost", "::1") or ip.startswith("192.168.") or ip.startswith("10."):
        return {
            "country": "Local Network",
            "city": "Intranet",
            "lat": 41.0082,  # Default to Istanbul coords for local testing visual fun
            "lon": 28.9784
        }
        
    try:
        url = f"http://ip-api.com/json/{ip}"
        response = requests.get(url, timeout=3)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country", "Unknown"),
                    "city": data.get("city", "Unknown"),
                    "lat": data.get("lat", 0.0),
                    "lon": data.get("lon", 0.0)
                }
    except Exception as e:
        logger.error(f"Error fetching geo IP info for {ip}: {e}")
        
    return {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0}

def save_login_attempt(ip, username, password):
    geo = get_geo_info(ip)
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    cursor.execute("""
    INSERT INTO logs (ip_address, username, password, timestamp, country, city, latitude, longitude)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (ip, username, password, timestamp, geo["country"], geo["city"], geo["lat"], geo["lon"]))
    
    log_id = cursor.lastrowid
    conn.commit()
    conn.close()
    
    logger.info(f"Saved login attempt: IP={ip}, User={username}, Pass={password}, Country={geo['country']}")
    return log_id

def save_command(log_id, command):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    cursor.execute("""
    INSERT INTO commands (log_id, command, timestamp)
    VALUES (?, ?, ?)
    """, (log_id, command, timestamp))
    
    conn.commit()
    conn.close()
    logger.info(f"Saved command for log_id {log_id}: {command}")

def get_stats():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Total attempts
    cursor.execute("SELECT COUNT(*) FROM logs")
    total_attempts = cursor.fetchone()[0]
    
    # Unique IPs
    cursor.execute("SELECT COUNT(DISTINCT ip_address) FROM logs")
    unique_ips = cursor.fetchone()[0]
    
    # Total commands run
    cursor.execute("SELECT COUNT(*) FROM commands")
    total_commands = cursor.fetchone()[0]

    # Total malware downloads
    cursor.execute("SELECT COUNT(*) FROM malware_downloads")
    total_malware = cursor.fetchone()[0]
    
    conn.close()
    return {
        "total_attempts": total_attempts,
        "unique_ips": unique_ips,
        "total_commands": total_commands,
        "total_malware": total_malware
    }

def get_recent_logs(limit=50):
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute("""
    SELECT id, ip_address, username, password, timestamp, country, city, latitude, longitude
    FROM logs
    ORDER BY id DESC
    LIMIT ?
    """, (limit,))
    
    rows = cursor.fetchall()
    conn.close()
    
    return [dict(row) for row in rows]

def get_top_credentials(limit=10):
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Top Usernames
    cursor.execute("""
    SELECT username, COUNT(*) as count 
    FROM logs 
    GROUP BY username 
    ORDER BY count DESC 
    LIMIT ?
    """, (limit,))
    top_usernames = [dict(row) for row in cursor.fetchall()]
    
    # Top Passwords
    cursor.execute("""
    SELECT password, COUNT(*) as count 
    FROM logs 
    GROUP BY password 
    ORDER BY count DESC 
    LIMIT ?
    """, (limit,))
    top_passwords = [dict(row) for row in cursor.fetchall()]
    
    conn.close()
    return {
        "usernames": top_usernames,
        "passwords": top_passwords
    }

def get_top_commands(limit=10):
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute("""
    SELECT command, COUNT(*) as count 
    FROM commands 
    GROUP BY command 
    ORDER BY count DESC 
    LIMIT ?
    """, (limit,))
    
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def get_geo_data():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute("""
    SELECT country, city, latitude, longitude, COUNT(*) as count
    FROM logs
    WHERE latitude != 0.0 AND longitude != 0.0
    GROUP BY country, city, latitude, longitude
    ORDER BY count DESC
    """)
    
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def save_malware(log_id, url, file_path, sha256):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    cursor.execute("""
    INSERT INTO malware_downloads (log_id, url, file_path, sha256, timestamp)
    VALUES (?, ?, ?, ?, ?)
    """, (log_id, url, file_path, sha256, timestamp))
    
    conn.commit()
    conn.close()
    logger.info(f"Saved malware download: URL={url}, SHA256={sha256}")

def get_recent_malware(limit=10):
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute("""
    SELECT m.id, m.log_id, m.url, m.file_path, m.sha256, m.timestamp, l.ip_address 
    FROM malware_downloads m
    JOIN logs l ON m.log_id = l.id
    ORDER BY m.id DESC
    LIMIT ?
    """, (limit,))
    
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

if __name__ == "__main__":
    init_db()
