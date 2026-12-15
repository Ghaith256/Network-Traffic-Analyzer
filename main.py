from contextlib import asynccontextmanager
from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from business import sniffer, state
from business.detectors import traffic_spike


@asynccontextmanager
async def lifespan(app: FastAPI):
    print("[Application] Starting...")
    sniffer.start()
    traffic_spike.start()
    try:
        yield
    finally:
        print("[Application] Shutting down...")
        traffic_spike.stop()
        sniffer.stop()


app = FastAPI(
    title="Network Traffic Analyzer API",
    description="Live network traffic capture and analysis backend.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
    allow_methods=["GET"],
    allow_headers=["*"],
)


@app.get("/api/status")
def get_status():
    snapshot = state.get_snapshot()
    return {
        "sniffer_running": snapshot["sniffer_running"],
        "sniffer_error": snapshot["sniffer_error"],
    }


@app.get("/api/stats")
def get_stats():
    snapshot = state.get_snapshot()
    return {
        "total_packets": snapshot["total_packets"],
        "total_bytes": snapshot["total_bytes"],
        "tcp_packets": snapshot["tcp_packets"],
        "non_tcp_packets": snapshot["non_tcp_packets"],
        "sniffer_running": snapshot["sniffer_running"],
    }


@app.get("/api/packets")
def get_packets(limit: int = Query(default=50, ge=1, le=500)):
    snapshot = state.get_snapshot()
    packets = snapshot["recent_packets"]
    sliced = packets[-limit:]
    return {
        "count": len(sliced),
        "packets": sliced,
    }

@app.get("/api/flows")
def get_flows(limit: int = Query(default=50, ge=1, le=500)):
    snapshot = state.get_snapshot()
    flows = snapshot["flows"]
    sliced = flows[:limit]
    return {
        "count": len(sliced),
        "total_active": len(flows),
        "flows": sliced,
    }
