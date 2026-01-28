from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    # Where encrypted DB/logs live (external drive preferred)
    vault_root: Path

    # Encrypted SQLite DB path
    db_path: Path

    # Default models
    model_general: str
    model_coder: str


def load_settings() -> Settings:
    vault_root = Path(os.environ.get("LOCAL_AI_VAULT_ROOT", r"E:\AI_VAULT"))
    db_path = Path(os.environ.get("LOCAL_AI_DB_PATH", str(vault_root / "data" / "secure_memory.db")))

    return Settings(
        vault_root=vault_root,
        db_path=db_path,
        model_general=os.environ.get("LOCAL_AI_MODEL_GENERAL", "llama3.1:8b-instruct-q4_K_M"),
        model_coder=os.environ.get("LOCAL_AI_MODEL_CODER", "qwen2.5-coder:7b-instruct"),
    )
