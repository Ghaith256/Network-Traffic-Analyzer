import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from business import sniffer, state, alerts, top_talkers, persistence
from business.detectors import traffic_spike

@asynccontextmanager
async def lifespan(app: FastAPI):
    print("[Application] Starting...")
    replay_path = os.environ.get("REPLAY_PCAP", "")

    if replay_path == "":
        persistence.start()
        sniffer.start()
    else:
        print(f"[Replay] Persistence disabled for offline replay: {replay_path}")
        persistence.prepare_database()
        sniffer.start_replay(replay_path)

    traffic_spike.start()
    try:
        yield
    finally:
        print("[Application] Shutting down...")
        traffic_spike.stop()
        sniffer.stop()
        if replay_path == "":
            persistence.stop()



app = FastAPI(
    title="Network Traffic Analyzer API",
    description="Live network traffic capture and analysis backend.",
    version="1.1.0",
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
    packets = state.get_recent_packets(limit)
    return {
        "count": len(packets),
        "packets": packets,
    }


@app.get("/api/flows")
def get_flows(limit: int = Query(default=50, ge=1, le=500)):
    total_active, flows = state.get_flows(limit)
    return {
        "count": len(flows),
        "total_active": total_active,
        "flows": flows,
    }


@app.get("/api/alerts")
def get_alerts(limit: int = Query(default=50, ge=1, le=200)):
    items = alerts.get_recent_alerts(limit)
    return {
        "count": len(items),
        "alerts": items,
    }


@app.get("/api/top-talkers")
def get_top_talkers(limit: int = Query(default=10, ge=1, le=100)):
    total_sources, talkers = top_talkers.get_top_talkers(limit)
    return {
        "count": len(talkers),
        "total_sources": total_sources,
        "talkers": talkers,
    }


@app.get("/api/history/packets")
def get_packet_history(limit: int = Query(default=100, ge=1, le=1000)):
    packets = persistence.get_packet_history(limit)
    return {
        "count": len(packets),
        "packets": packets,
    }


@app.get("/api/history/flows")
def get_flow_history(limit: int = Query(default=100, ge=1, le=1000)):
    flows = persistence.get_flow_history(limit)
    return {
        "count": len(flows),
        "flows": flows,
    }


app.mount("/static", StaticFiles(directory="presentation/static"), name="static")


@app.get("/")
def serve_dashboard():
    return FileResponse("presentation/templates/index.html")