import hashlib
import hashlib as hl
from hashlib import md5 as legacy_md5
from cryptography.hazmat.primitives.asymmetric import ec, rsa, x25519
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import algorithms
from Crypto.Cipher import AES

weak_rsa = rsa.generate_private_key(public_exponent=65537, key_size=1024)
strong_rsa = rsa.generate_private_key(65537, 3072)
curve_key = ec.generate_private_key(ec.SECP256R1())
xkey = x25519.X25519PrivateKey.generate()
digest = hashlib.sha256(b"data")
old = hl.new("sha1")
older = legacy_md5(b"x")
cipher = AES.new(b"k" * 16, AES.MODE_ECB)
h = hashes.SHA3_256()
tdes = algorithms.TripleDES(b"k" * 24)
name = f"{digest}"
hashlib.new(name)
