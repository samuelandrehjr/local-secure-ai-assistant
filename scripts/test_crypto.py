from app.crypto import CryptoBox

box = CryptoBox.from_env()
token = box.encrypt_json({"msg": "hello", "n": 123}, aad={"purpose": "test"})
print("TOKEN:", token)

data = box.decrypt_json(token, aad={"purpose": "test"})
print("DECRYPTED:", data)
