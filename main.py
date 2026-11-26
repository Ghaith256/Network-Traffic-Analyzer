from fastapi import FastAPI

app = FastAPI(title="Network Traffic Analyzer")


@app.get("/")
def root():
    return {"status": "ok", "project": "Network Traffic Analyzer"}