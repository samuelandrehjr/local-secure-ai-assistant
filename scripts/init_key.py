from __future__ import annotations

import os
from pathlib import Path
import secrets
import base64

def main() -> None:
    # Store key outside repo
    key_dir = Path(os.environ.get("LOCAL_AI_KEY_DIR", str(Path.home() / ".local_ai_keys")))
    key_dir.mkdir(parents=True, exist_ok=True)

    key_path = key_dir / "master.key"

    if key_path.exists():
        print(f"Key already exists: {key_path}")
        return

    key = secrets.token_bytes(32)  # AES-256
    # Write as base64 text (easy to handle)
    key_path.write_text(base64.urlsafe_b64encode(key).decode("ascii"), encoding="utf-8")
    print(f"Created key: {key_path}")
    print("Set env var LOCAL_AI_MASTER_KEY_PATH to this file path.")

if __name__ == "__main__":
    main()
