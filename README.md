# ShieldSentry: A Stateful SSH Honeypot & Interactive Dashboard

ShieldSentry is an SSH honeypot built in Python that captures and logs malicious SSH traffic, brute-force attempts, and automated scanner activity. Unlike simple static honeypots, ShieldSentry provides an interactive, stateful in-memory Linux filesystem sandbox for sessions and downloads payloads (such as malware drops) for offline hash analysis.

## Features

- **Interactive Shell Sandbox:** Authenticated sessions land in an in-memory virtual filesystem. Attackers can run basic Unix commands (`ls`, `cd`, `pwd`, `mkdir`, `touch`, `rm`, `cat`, and `echo`) with persistent session state.
- **Malware Capture:** Intercepts `wget` and `curl` commands, downloads the payload asynchronously in a background thread, and stores it securely on the host under `captured_malware/` for analysis.
- **SHA-256 Extraction:** Computes file hashes dynamically on download to cross-reference with security databases.
- **Web Dashboard:** A dark-themed management console serving:
  - Real-time intrusion logs (IP, credentials used, timestamps).
  - Geolocation tracking plotted on an interactive map (Leaflet.js).
  - Bar charts tracking credential trends (Chart.js).
  - List of downloaded malware payloads and their hash profiles.

## Project Structure

- `app.py`: FastAPI server running the web dashboard and REST API.
- `honeypot.py`: Core SSH listener implementation using Paramiko.
- `filesystem.py`: In-memory virtual Linux filesystem state machine.
- `database.py`: SQLite wrapper handles storage for connections, command history, and malware logs.
- `config.json`: Configuration file for port bindings and download parameters.
- `templates/` & `static/`: HTML dashboard layout, glassmorphic CSS styling, and charting logic.

## Setup & Running

### Prerequisites
- Python 3.10+
- pip

### 1. Installation
Clone the repository and install dependencies:
```bash
git clone https://github.com/hasanteker/ssh-honeypot.git
cd ssh-honeypot
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Execution
Start both the web dashboard (Port 8000) and the SSH honeypot listener (Port 2222):
```bash
python3 app.py
```

### 3. Testing
To simulate an intrusion connection:
```bash
ssh root@localhost -p 2222
```
(Log in using any password. Run shell commands or test payload downloads using `wget`). Open `http://localhost:8000` to monitor the logs.

## Security Disclaimer
This software is built for security research and monitoring. Exposing this application directly to public interfaces carries risks. It is recommended to deploy ShieldSentry inside a Docker container or sandboxed Virtual Machine.

## License
This project is licensed under the MIT License.
