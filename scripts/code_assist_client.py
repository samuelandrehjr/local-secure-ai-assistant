import json
import urllib.request

from app.crypto import CryptoBox

box = CryptoBox.from_env()

aad = {"purpose": "code_assist", "v": 1}

payload = {
    "model": "qwen2.5-coder:7b-instruct",
    "user_request": "Add input validation to this function and write 2 pytest tests.",
    "files": [
        {
            "path": "app/example.py",
            "content": "def add(a, b):\n    return a + b\n",
        }
    ],
}

ciphertext = box.encrypt_json(payload, aad=aad)

req = json.dumps({"ciphertext": ciphertext}).encode("utf-8")
r = urllib.request.Request(
    "http://127.0.0.1:8000/code_assist",
    data=req,
    headers={"Content-Type": "application/json"},
)

with urllib.request.urlopen(r) as resp:
    out = json.loads(resp.read().decode("utf-8"))

plain = box.decrypt_json(out["ciphertext"], aad=aad)
print(plain["raw"])
