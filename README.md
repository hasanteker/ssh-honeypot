# ShieldSentry: Medium-Interaction SSH Honeypot & Threat Analyzer

ShieldSentry is a **Medium-Interaction SSH Honeypot** and security analysis application designed to capture automated botnet activities, brute-force credential scanning patterns, and drop files (malware samples) in an in-memory virtual filesystem sandbox. It provides a real-time monitoring web dashboard to analyze cyber threat activities.

This project is tailored for portfolio display, showcasing concepts of network programming, cryptography, concurrent threading, database schema management, and application security.

---

## 🚀 Key Features

* **Stateful In-Memory Virtual Linux Filesystem:**
  * When attackers authenticate, they interact with a mock Linux shell environment rather than static responses.
  * They can execute standard shell commands: `cd`, `ls`, `pwd`, `mkdir`, `touch`, `rm`, `cat`, and `echo "content" > file.txt`.
  * The filesystem state (current working directory, directory tree, newly created files) persists throughout their session.
  * Moniker prompt dynamically reflects their directory path (e.g., `root@ubuntu:~/siber_lab#`).
* **Secure Malware Capture & SHA-256 Analysis:**
  * If attackers execute `wget` or `curl` commands to retrieve payloads, the honeypot intercepts the request and downloads the file in a background thread.
  * Downloaded payloads are safely stored under the `captured_malware/` host directory without executing them, protecting the host machine.
  * The file's SHA-256 hash is computed dynamically and saved to the database.
* **Premium Cyber Threat Dashboard (FastAPI & Modern Vanilla CSS):**
  * **Live Threat Feed:** Displays real-time logging of attacker connections, timestamps, and credential combos.
  * **Interactive GeoIP Map (Leaflet.js):** Resolves IP addresses into country/city coordinates and plots them using glowing red pulse markers.
  * **Visual Trend Charts (Chart.js):** Displays real-time bar graphs of top attempted usernames and passwords.
  * **Captured Malware Table:** Lists downloaded payloads with source URL, saved filename, and full SHA-256 hash.
  * **System Status Indicator:** A pulsing green dot indicating the active status of the honeypot listener.

---

## 🛠️ Tech Stack

* **Server & Networking:** Python, Paramiko (SSH server protocol implementation)
* **Web API & Dashboard:** FastAPI, Uvicorn, Jinja2 Templates
* **Database:** SQLite3
* **Frontend:** Modern Vanilla HTML & CSS (Glassmorphism & Cyberpunk Theme), JavaScript, Leaflet.js, Chart.js
* **Geolocation:** IP-API (Free Geolocation JSON API)

---

## 📂 Directory Structure

```
ssh-honeypot/
├── README.md               # Project documentation
├── config.json             # Port and file size configurations
├── .gitignore              # Files excluded from git tracking
├── database.py             # SQLite database schemas and logging handlers
├── filesystem.py           # In-memory virtual Linux filesystem simulator
├── honeypot.py             # SSH protocol server and command parser
├── app.py                  # API endpoints and FastAPI dashboard server
├── captured_malware/       # Folder for downloaded malware payloads (git ignored)
├── templates/
│   └── index.html          # Web UI dashboard template
└── static/
    ├── css/
    │   └── style.css       # Custom glassmorphic CSS styling
    └── js/
        └── app.js          # Charting, mapping, and poller JS script
```

---

## 🔧 Installation and Setup

### Prerequisites
* Python 3.10 or higher
* Pip (Python Package Manager)

### Step 1: Clone the Repository and Navigate to Directory
```bash
git clone https://github.com/hasanteker/ssh-honeypot.git
cd ssh-honeypot
```

### Step 2: Create a Virtual Environment and Install Dependencies
```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment (macOS/Linux)
source venv/bin/activate

# Install required libraries
pip install -r requirements.txt
```

### Step 3: Run the Application
```bash
python3 app.py
```
*This command starts both the **FastAPI Dashboard Server** (Port: 8000) and the **SSH Honeypot Server** (Port: 2222) concurrently.*

---

## 🎯 Testing and Simulation

### 1. View the Threat Dashboard
Open your web browser and navigate to:
```
http://localhost:8000
```
You should see the ShieldSentry dashboard running with active signals.

### 2. Simulate an Attack Connection
Open a new terminal window and connect to the honeypot:
```bash
ssh root@localhost -p 2222
```
*You can type any password to successfully log in.*

### 3. Test Interactive Sandbox Commands
Type the following sequence in the virtual terminal and observe the live dashboard feed update in real-time:
```bash
pwd
ls
mkdir siber_lab
cd siber_lab
touch backdoor.sh
echo "wget http://example.com/malicious_payload.exe" > backdoor.sh
cat backdoor.sh
ls
# Test malware capture (safely downloads file and logs hash)
wget https://raw.githubusercontent.com/paramiko/paramiko/main/README.rst
ls
exit
```

---

## ⚠️ Safety Warning (Disclaimer)
This application is designed for educational, research, and portfolio demonstration purposes. Deploying honeypots on public networks involves inherent risks. For production-facing environments, it is strongly advised to deploy this application within an isolated **Docker container** or a dedicated sandboxed **Virtual Machine (VM)**.
