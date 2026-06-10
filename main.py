import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from api.detect import router as detect_router
from api.correlate import router as correlate_router
from api.response import router as response_router

# DB Schema init
from database.postgres import init_schema
from services.inference import init_inference_service

app = FastAPI(
    title="CyberSentinel (SentinelQ) API",
    description="Ransomware detection & response platform backend for Smart Ports.",
    version="1.0.0"
)

# Enable CORS for frontend connectivity
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static folder
os.makedirs("static", exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")

# Startup events
@app.on_event("startup")
def startup_event():
    print("[Startup] Initialising database schemas and preprocessors...")
    try:
        init_schema()
    except Exception as e:
        print(f"[Startup Warning] PostgreSQL schema initialization failed: {e}")
        
    try:
        init_inference_service()
    except Exception as e:
        print(f"[Startup Error] XGBoost/LabelEncoder initialization failed: {e}")

# Include API Routers
app.include_router(detect_router)
app.include_router(correlate_router)
app.include_router(response_router)

@app.get("/", response_class=HTMLResponse)
def home():
    template_path = os.path.join("templates", "index.html")
    if os.path.exists(template_path):
        with open(template_path, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse(content="<h3>templates/index.html is missing</h3>")
