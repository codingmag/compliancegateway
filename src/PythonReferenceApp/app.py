"""A small, mock-only Python target for exercising the compliance scanner."""

import hmac
import json
import logging
import os
import time
import uuid

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

app = FastAPI()
security = HTTPBasic(auto_error=False)
logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("reference")


class SummaryRequest(BaseModel):
    text: str


def authenticate(credentials: HTTPBasicCredentials = Depends(security)) -> None:
    expected_user = os.getenv("APP_AUTH_USER", "")
    expected_pass = os.getenv("APP_AUTH_PASS", "")
    supplied_user = credentials.username if credentials else ""
    supplied_pass = credentials.password if credentials else ""
    user_ok = hmac.compare_digest(supplied_user.encode(), expected_user.encode())
    pass_ok = hmac.compare_digest(supplied_pass.encode(), expected_pass.encode())
    if not expected_user or not expected_pass or not (user_ok and pass_ok):
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Basic"})


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/summarize")
def summarize(body: SummaryRequest, _: None = Depends(authenticate)):
    start = time.monotonic()
    text = body.text.strip()
    if not text or len(text) > 2000:
        raise HTTPException(status_code=400, detail="Text must contain 1–2000 characters.")
    request_id = str(uuid.uuid4())
    # The mock deliberately does not send input to an LLM or an external service.
    result = {"summary": text[:100], "model": "mock", "request_id": request_id}
    logger.info(json.dumps({"request_id": request_id, "route": "/summarize", "status_code": 200,
                            "latency_ms": round((time.monotonic() - start) * 1000, 2), "model": "mock"}))
    return result
