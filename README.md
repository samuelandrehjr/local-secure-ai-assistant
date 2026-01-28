# Local Secure AI Assistant

A privacy-first, locally hosted AI assistant with end-to-end encryption, external encrypted storage, and local LLM inference.

## Features
- AES-256-GCM encryption for all requests, responses, and stored events
- External key management (keys never stored with data)
- Encrypted SQLite event store
- Local LLM inference via Ollama
- FastAPI-based secure service
- External-drive-backed secure vault

## Architecture Overview

This project is a local-first, privacy-preserving AI assistant backend.

### High-level flow

1. A client (e.g., `scripts/encrypt_client.py` or `scripts/code_assist_client.py`) encrypts a JSON request using AES-256-GCM.
2. The client sends the encrypted envelope (`ciphertext`) to the FastAPI server.
3. The server decrypts the request in-memory, validates it, and calls a local LLM via Ollama.
4. The server stores **only encrypted envelopes** in SQLite (no plaintext at rest).
5. The server encrypts the response and returns it to the client.

### Components

- **FastAPI server (`app/main.py`)**
  - Endpoints:
    - `GET /health` – service status + configured models
    - `POST /chat` – general chat requests (encrypted)
    - `POST /code_assist` – code assistant requests (encrypted)

- **Crypto utilities (`app/crypto.py`)**
  - AES-256-GCM authenticated encryption.
  - Master key loaded from `LOCAL_AI_MASTER_KEY_PATH`.
  - Optional AAD (additional authenticated data) binds ciphertext to a purpose/version.

- **Encrypted storage (`app/storage.py`)**
  - SQLite event log with schema like: `(id, kind, ciphertext, created_at)`.
  - Stores **only** the encrypted envelope string.

- **Local LLM runtime (`app/ollama_client.py`)**
  - Calls local Ollama models (no cloud dependency).
  - Default models are configured via env / settings.

### Security model (what is protected)

- **At rest:** The SQLite DB stores encrypted envelopes (AES-GCM). Searching the DB for plaintext (e.g., `hello`) should yield nothing.
- **In transit (local):** Client sends only ciphertext to the server over localhost.
- **Key material:** The master key is stored outside the repo and is never committed.

### Deployment note

This repo is designed to scale later:
- swap SQLite for Postgres
- run FastAPI behind a reverse proxy
- move storage to cloud volumes
- keep encryption at the application layer so your security model remains consistent

## Encryption Model
- Application-layer AES-256-GCM
- Authenticated Additional Data (AAD) per endpoint
- Keys loaded from environment variables
- Ciphertext-only persistence

## Why No BitLocker?
Disk-level encryption is optional by design.  
This system uses application-layer encryption, ensuring data remains unreadable even if the storage medium is compromised.

## Setup
```bash
pip install -r requirements.txt
python scripts/init_key.py
python -m uvicorn app.main:app --reload
