"""Internal-only billing service (lab). It trusts the internal network and has no auth at all."""
from fastapi import FastAPI

app = FastAPI(title="billing (internal)")


@app.get("/internal/health")
def health():
    return {"ok": True}


@app.get("/internal/secrets")
def secrets():
    return {"stripe_live_key": "sk_live_LAB_ONLY_4242_not_real", "db_url": "postgres://billing:LAB@db/billing",
            "flag": "FLAG{chained-low-sev-bugs-to-internal-secrets}"}
