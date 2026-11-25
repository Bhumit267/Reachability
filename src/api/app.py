"""FastAPI application factory and static asset mounting."""

from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from src.api.routes import router

STATIC_DIR = Path(__file__).resolve().parent.parent.parent / "static"


def create_app() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    app = FastAPI(
        title="Reachability — Autonomous Graph-Native Incident Command",
        description="Next-generation CVE reachability analysis, attack path triage, and autonomous containment.",
        version="2.0.0",
        docs_url="/docs",
        redoc_url="/redoc"
    )

    # Enable CORS for local client development
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Attach core REST API
    app.include_router(router)

    # Serve interactive static frontend
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        index_file = STATIC_DIR / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        return {"status": "online", "message": "Reachability API ready. Visit /docs for OpenAPI specifications."}

    return app


app = create_app()
