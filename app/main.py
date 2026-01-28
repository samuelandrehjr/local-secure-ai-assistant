from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from typing import Any, Dict


from app.config import load_settings
from app.crypto import CryptoBox, CryptoError
from app.storage import EncryptedSQLiteStore, StorageConfig
from app.ollama_client import ollama_run, OllamaError


app = FastAPI(title="Local Secure AI Assistant", version="0.1.0")

settings = load_settings()
box = CryptoBox.from_env()
store = EncryptedSQLiteStore(StorageConfig(db_path=settings.db_path), box=box)


class EncryptedPayload(BaseModel):
    ciphertext: str = Field(..., description="JSON envelope string produced by CryptoBox.encrypt_json")


class EncryptedResponse(BaseModel):
    ciphertext: str


def _decrypt(ciphertext: str, aad: Dict[str, Any]) -> Dict[str, Any]:
    try:
        return box.decrypt_json(ciphertext, aad=aad)
    except CryptoError:
        # Do not leak details (tag failure, malformed JSON, etc.)
        raise HTTPException(status_code=400, detail="Invalid encrypted payload")


def _encrypt(data: Dict[str, Any], aad: Dict[str, Any]) -> str:
    return box.encrypt_json(data, aad=aad)


@app.get("/health")
async def health() -> Dict[str, Any]:
    return {
        "ok": True,
        "db_path": str(settings.db_path),
        "model_general": settings.model_general,
        "model_coder": settings.model_coder,
    }


@app.post("/chat", response_model=EncryptedResponse)
async def chat(payload: EncryptedPayload) -> EncryptedResponse:
    aad = {"purpose": "chat", "v": 1}
    req = _decrypt(payload.ciphertext, aad=aad)

    user_text = req.get("message", "")
    if not isinstance(user_text, str) or not user_text.strip():
        raise HTTPException(status_code=422, detail="Missing 'message'")

    system = req.get("system")
    if system is not None and not isinstance(system, str):
        raise HTTPException(status_code=422, detail="'system' must be a string")

    # Log encrypted request at rest
    store.add_event("chat_request", {"message": user_text, "system": system}, aad=aad)

    try:
        out = ollama_run(settings.model_general, prompt=user_text, system=system)
        response_text = out.get("response", "")
    except OllamaError as e:
        print(f"[ollama_error] {e}")
        raise HTTPException(status_code=502, detail="Model inference failed")

    # Log encrypted response at rest
    store.add_event("chat_response", {"response": response_text}, aad=aad)

    return EncryptedResponse(ciphertext=_encrypt({"response": response_text}, aad=aad))


@app.post("/code_assist", response_model=EncryptedResponse)
async def code_assist(payload: EncryptedPayload) -> EncryptedResponse:
    aad = {"purpose": "code_assist", "v": 1}
    req = _decrypt(payload.ciphertext, aad=aad)

    user_request = req.get("user_request", "")
    files = req.get("files", [])
    model = req.get("model", settings.model_coder)

    if not isinstance(user_request, str) or not user_request.strip():
        raise HTTPException(status_code=422, detail="Missing 'user_request'")
    if not isinstance(files, list):
        raise HTTPException(status_code=422, detail="'files' must be a list")
    if not isinstance(model, str) or not model.strip():
        raise HTTPException(status_code=422, detail="'model' must be a string")

    # Log encrypted request at rest (plaintext here is only in memory; DB stores ciphertext)
    store.add_event(
        "code_assist_request",
        {"model": model, "files": files, "user_request": user_request},
        aad=aad,
    )

    # Build a compact prompt for coder model
    prompt = (
        "You are a code assistant.\n"
        "Return JSON with keys:\n"
        "- plan: list of strings\n"
        "- patch: unified diff string\n"
        "- tests: list of {path, content}\n\n"
        f"USER_REQUEST:\n{user_request}\n\n"
        "FILES:\n"
    )

    for f in files:
        if not isinstance(f, dict):
            continue
        path = f.get("path", "unknown")
        content = f.get("content", "")
        if not isinstance(path, str):
            path = "unknown"
        if not isinstance(content, str):
            content = ""
        prompt += f"\n---\nFILE: {path}\n{content}\n"

    try:
        out = ollama_run(model, prompt=prompt)
        raw = out.get("response", "")
        raw_stripped = raw.strip()
        if raw_stripped.startswith("```"):
            # remove first fence line
            raw_stripped = raw_stripped.split("\n", 1)[1] if "\n" in raw_stripped else raw_stripped
            # remove trailing fence
            if raw_stripped.rstrip().endswith("```"):
                raw_stripped = raw_stripped.rstrip()[:-3].rstrip()

        raw = raw_stripped

    except OllamaError as e:
        print(f"[ollama_error] {e}")
        raise HTTPException(status_code=502, detail="Model inference failed")

    # Log encrypted response at rest
    store.add_event("code_assist_response", {"raw": raw}, aad=aad)

    return EncryptedResponse(ciphertext=_encrypt({"raw": raw}, aad=aad))
