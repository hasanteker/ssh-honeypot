from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from contextlib import asynccontextmanager
import threading
import uvicorn
import database
import honeypot
import os

# Load configs from honeypot's config loader
config = honeypot.config
honeypot_port = config.get("honeypot_port", 2222)
api_host = config.get("api_host", "0.0.0.0")
api_port = config.get("api_port", 8000)

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize DB
    database.init_db()
    
    # We only start the honeypot thread if we are in the main process (to avoid double-runs during reloads)
    if os.environ.get("RUN_MAIN") != "true":
        honeypot_thread = threading.Thread(
            target=honeypot.start_honeypot, 
            args=(honeypot_port,), 
            daemon=True
        )
        honeypot_thread.start()
        print(f"--- Started SSH Honeypot on port {honeypot_port} ---")
    
    yield
    print("--- Shutting down ShieldSentry ---")

app = FastAPI(title="ShieldSentry Dashboard", lifespan=lifespan)

# Ensure directories exist
os.makedirs("static/css", exist_ok=True)
os.makedirs("static/js", exist_ok=True)
os.makedirs("templates", exist_ok=True)

app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

@app.get("/", response_class=HTMLResponse)
async def read_root(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")

@app.get("/api/stats")
async def get_stats():
    return database.get_stats()

@app.get("/api/recent")
async def get_recent():
    return database.get_recent_logs(50)

@app.get("/api/top-credentials")
async def get_top_credentials():
    return database.get_top_credentials(10)

@app.get("/api/commands")
async def get_commands():
    return database.get_top_commands(10)

@app.get("/api/geo-data")
async def get_geo_data():
    return database.get_geo_data()

@app.get("/api/malware")
async def get_malware():
    return database.get_recent_malware(20)

if __name__ == "__main__":
    uvicorn.run("app:app", host=api_host, port=api_port, reload=False)
