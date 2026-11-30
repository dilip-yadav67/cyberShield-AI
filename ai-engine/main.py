"""CyberShield AI engine: Isolation Forest anomaly scoring.
Run: uvicorn main:app --port 8000 --reload
"""
import numpy as np
from fastapi import FastAPI
from pydantic import BaseModel
from sklearn.ensemble import IsolationForest

app = FastAPI(title="CyberShield AI Engine")

# Features: [failed_attempts, hour_of_day, new_device(0/1), ip_reputation(0-100), requests_per_min]
rng = np.random.default_rng(42)
normal = np.column_stack([
    np.where(rng.random(2000) < 0.06, rng.integers(2, 6, 2000), rng.poisson(0.5, 2000)),  # mostly 0-1 failed logins, sometimes a few typos
    rng.normal(13, 3, 2000) % 24,      # office hours
    rng.binomial(1, 0.05, 2000),       # rarely new device
    rng.uniform(0, 20, 2000),          # clean IPs
    rng.normal(30, 10, 2000).clip(1),  # normal traffic
])
model = IsolationForest(n_estimators=200, contamination=0.05, random_state=42).fit(normal)
_s = -model.score_samples(normal)
LO, HI = float(_s.min()), float(np.percentile(_s, 99.9))

class Event(BaseModel):
    failed_attempts: float = 0
    hour: float = 12
    new_device: int = 0
    ip_reputation: float = 0
    requests_per_min: float = 30

def severity(score: int) -> str:
    return "Critical" if score >= 85 else "High" if score >= 60 else "Medium" if score >= 30 else "Low"

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/score")
def score(e: Event):
    x = np.array([[e.failed_attempts, e.hour, e.new_device, e.ip_reputation, e.requests_per_min]])
    raw = float(-model.score_samples(x)[0])
    s = int(np.clip((raw - LO) / (HI - LO + 1e-9), 0, 1) * 100)
    # Blend with known-bad IP reputation so a listed IP always raises severity
    s = int(min(100, max(s, e.ip_reputation * 0.9)))
    return {"score": s, "severity": severity(s), "is_anomaly": bool(model.predict(x)[0] == -1)}
