import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_BYTES = 32
SALT_BYTES = 16
NONCE_BYTES = 12

ARGON2_ITERATIONS = 3
ARGON2_MEMORY_KIB = 256 * 1024
ARGON2_PARALLELISM = 4

PRIMITIVES_VERSION = 1


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def generate_key() -> bytes:
    return random_bytes(KEY_BYTES)


def generate_salt() -> bytes:
    return random_bytes(SALT_BYTES)


def derive_key_from_password(password: str, salt: bytes) -> bytes:
    password_as_bytes = password.encode()

    kdf = Argon2id(
        salt=salt,
        length=KEY_BYTES,
        iterations=ARGON2_ITERATIONS,
        lanes=ARGON2_PARALLELISM,
        memory_cost=ARGON2_MEMORY_KIB,
    )

    return kdf.derive(password_as_bytes)


def derive_subkey(key: bytes, info: str) -> bytes:
    info_as_bytes = info.encode()

    hkdf = HKDF(
        algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=info_as_bytes
    )

    return hkdf.derive(key)
