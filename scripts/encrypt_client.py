import json
import urllib.request

from app.crypto import CryptoBox

box = CryptoBox.from_env()

aad = {"purpose": "chat", "v": 1}
ciphertext = box.encrypt_json({"message": "Say hello and one sentence about encryption."}, aad=aad)

req = json.dumps({"ciphertext": ciphertext}).encode("utf-8")
r = urllib.request.Request("http://127.0.0.1:8000/chat", data=req, headers={"Content-Type": "application/json"})

with urllib.request.urlopen(r) as resp:
    out = json.loads(resp.read().decode("utf-8"))

plain = box.decrypt_json(out["ciphertext"], aad=aad)
print(plain)
