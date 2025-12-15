import random
import time
from datetime import datetime, timedelta

# Config
OUTPUT_FILE = "logs_sample/access.log"
NUM_LOGS = 1000
START_TIME = datetime.now() - timedelta(days=1)

# Simulation Data
IPS = {
    "normal": ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.15", "172.16.0.5"],
    "attacker": ["45.33.22.11", "203.0.113.5", "185.100.20.1", "5.5.5.5"]
}

URLS = {
    "normal": [
        "/index.html", "/about.html", "/contact.html", "/products.php?id=1", 
        "/products.php?id=2", "/style.css", "/js/app.js", "/images/logo.png"
    ],
    "sqli": [
        "/products.php?id=1 OR 1=1", "/login.php?user=admin'--", 
        "/search.php?q=test UNION SELECT 1,2,3"
    ],
    "xss": [
        "/search.php?q=<script>alert(1)</script>", "/guestbook.php?comment=<img src=x onerror=alert(1)>"
    ],
    "lfi": [
        "/etc/passwd", "/windows/win.ini", "../../../etc/shadow", "/proc/self/environ"
    ]
}

METHODS = ["GET", "POST"]
STATUS_CODES = [200, 404, 500, 301]

def generate_log_line(timestamp):
    # Probability to be an attack
    is_attack = random.random() < 0.10
    
    if is_attack:
        ip = random.choice(IPS["attacker"])
        attack_type = random.choice(["sqli", "xss", "lfi"])
        url = random.choice(URLS[attack_type])
        status = random.choice([200, 403, 500])
        size = random.randint(100, 5000)
    else:
        ip = random.choice(IPS["normal"])
        url = random.choice(URLS["normal"])
        status = random.choice([200, 200, 200, 200, 404])
        size = random.randint(500, 15000)

    method = "POST" if "login" in url or "search" in url else "GET"
    
    # Date format: 10/Oct/2000:13:55:36 -0700
    date_str = timestamp.strftime("%d/%b/%Y:%H:%M:%S -0600")
    
    return f'{ip} - - [{date_str}] "{method} {url} HTTP/1.1" {status} {size}'

def generate_brute_force_burst(timestamp):
    """Generates a burst of failed login attempts from the same IP."""
    logs = []
    ip = "192.168.66.6"
    target = "/admin/login"
    
    burst_size = random.randint(5, 12)
    for _ in range(burst_size):
        timestamp += timedelta(seconds=random.randint(1, 3))
        date_str = timestamp.strftime("%d/%b/%Y:%H:%M:%S -0600")
        logs.append(f'{ip} - - [{date_str}] "POST {target} HTTP/1.1" 401 120')
    
    return logs, timestamp

if __name__ == "__main__":
    print(f"Generating {NUM_LOGS} logs in {OUTPUT_FILE}...")
    
    current_time = START_TIME
    all_logs = []

    while len(all_logs) < NUM_LOGS:
        # 5% chance to generate a brute-force burst
        if random.random() < 0.05:
            burst_logs, current_time = generate_brute_force_burst(current_time)
            all_logs.extend(burst_logs)
        else:
            # Normal traffic or single attack log
            current_time += timedelta(seconds=random.randint(1, 60))
            all_logs.append(generate_log_line(current_time))

    with open(OUTPUT_FILE, "w") as f:
        f.write("\n".join(all_logs))
    
    print("Generation complete")