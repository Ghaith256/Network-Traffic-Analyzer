from contextlib import asynccontextmanager

from fastapi import FastAPI

from business import sniffer

@asynccontextmanager
async def lifespan(app: FastAPI):

    print("[Application] Starting...")

    sniffer.start()

    try:
        yield

    finally:
        print("[Application] Shutting down...")

        sniffer.stop()

app = FastAPI(
    title="Network Traffic Analyzer",
    description="Live network traffic monitoring and analysis.",
    version="1.0.0",
    lifespan=lifespan
)