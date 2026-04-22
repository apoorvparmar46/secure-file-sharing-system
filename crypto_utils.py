import base64
import hashlib
import os
from typing import Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


AES_KEY_BYTES = 32
AES_GCM_NONCE_BYTES = 12


def generate_rsa_key_pair() -> Tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return public_pem.decode("utf-8"), private_pem.decode("utf-8")


def encrypt_file(plaintext: bytes, public_key_pem: str) -> Tuple[bytes, str, str]:
    aes_key = os.urandom(AES_KEY_BYTES)
    nonce = os.urandom(AES_GCM_NONCE_BYTES)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    encrypted_payload = nonce + ciphertext
    return encrypted_payload, base64.b64encode(encrypted_key).decode("utf-8"), sha256_hex(plaintext)


def decrypt_file(encrypted_payload: bytes, encrypted_key_b64: str, private_key_pem: str) -> bytes:
    private_key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    encrypted_key = base64.b64decode(encrypted_key_b64)
    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    nonce = encrypted_payload[:AES_GCM_NONCE_BYTES]
    ciphertext = encrypted_payload[AES_GCM_NONCE_BYTES:]
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
