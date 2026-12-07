import hashlib, ssl
from Crypto.Cipher import ARC4
from cryptography.hazmat.primitives.asymmetric import rsa

# legacy algorithm list loaded by a plug-in registry
LEGACY_DIGESTS = ["sha1", "md5"]


def fingerprint(data):
    return hashlib.new("md5", data).hexdigest()


def token_sig(data):
    return hashlib.sha1(data).hexdigest()


def session_cipher(key):
    return ARC4.new(key)


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def client_ctx():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)
