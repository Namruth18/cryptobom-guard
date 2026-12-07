"""Modern service. The word md5 or DES in this docstring (legacy md5 checksum, DES) is only prose."""
import hashlib, ssl
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# md5 is forbidden here, sha1 too; rsa is being retired (comments must never be flagged)
MESSAGE = "Use SHA-256 not MD5 for checksums"
description = "destination description"          # contains the letters des but is not DES


def digest(b):
    return hashlib.sha256(b).hexdigest()


def seal(key, nonce, data):
    return AESGCM(key).encrypt(nonce, data, None)


def ctx():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    return c
