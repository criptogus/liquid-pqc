import jwt
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
shared = ec.ECDH()
token = jwt.encode(payload, key, algorithm="RS256")
digest = hashlib.md5(data)
