from pathlib import Path
import sqlite3

from app.storage import EncryptedSQLiteStore, StorageConfig

db_path = Path("data/secure_memory.db")
store = EncryptedSQLiteStore(StorageConfig(db_path=db_path))

event_id = store.add_event(
    kind="chat_request",
    payload={"user": "sam", "prompt": "hello"},
    aad={"purpose": "chat", "v": 1},
)

print("WROTE EVENT:", event_id)

# Show what's actually in SQLite (ciphertext)
with sqlite3.connect(db_path) as conn:
    ct = conn.execute("SELECT ciphertext FROM events WHERE id = ?", (event_id,)).fetchone()[0]
print("RAW STORED:", ct[:140], "...")

# Now decrypt
event = store.get_event(event_id, aad={"purpose": "chat", "v": 1})
print("DECRYPTED:", event)
