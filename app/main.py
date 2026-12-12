"""
Kingdom Keychain - Main FastAPI Application
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.database import init_database
from app.routers import auth, items, import_export

app = FastAPI(
    title="Kingdom Keychain",
    description="Zero-knowledge password manager for the Zumieo Kingdom",
    version="0.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/static", StaticFiles(directory="frontend"), name="static")

app.include_router(auth.router)
app.include_router(items.router)
app.include_router(import_export.router)


@app.on_event("startup")
async def startup_event():
    init_database()
    print("Kingdom Keychain started successfully")


@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "kingdom-keychain"}


@app.get("/")
async def root():
    return FileResponse("frontend/index.html")


@app.get("/api/status")
async def status():
    return {
        "service": "Kingdom Keychain",
        "version": "0.1.0",
        "status": "encryption + import ready"
    }