"""
crypto.py  ·  Talha
Cryptographic primitives for Secure-Review (v2).

Implements (OWASP 2025 A04 Cryptographic Failures mitigations):
  - AES-256-GCM authenticated encryption at rest  (Confidentiality)
  - SHA-256 per-version integrity hashing          (Integrity)
  - magic-byte file-type validation                 (Injection / file-upload safety)
  - HKDF key separation: one sub-key per purpose     (no key reuse)
  - ENCRYPTION_KEY loaded from .env (never hardcoded)

Design note: the project plan specifies AES-256-GCM from the `cryptography`
package (NOT Fernet), so we use AESGCM directly with a random 96-bit nonce per
encryption. The nonce is prepended to the ciphertext and reused for decryption.
"""
import os
import hashlib
import hmac
import secrets
from dotenv import load_dotenv

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

load_dotenv()

# 256-bit key (32 bytes). Stored ONLY in .env, never in code.
def _load_key() -> bytes:
    raw = os.getenv("ENCRYPTION_KEY")
    if not raw:
        raise RuntimeError(
            "ENCRYPTION_KEY is not set. Copy .env.example to .env and set a "
            "32-byte hex key (e.g. `python -c \"import secrets;print(secrets.token_hex(32))\"`)."
        )
    # Support both plain hex (64 chars) and a raw 32-char string.
    if len(raw) == 64:
        return bytes.fromhex(raw)
    if len(raw) == 32:
        return raw.encode("utf-8")
    # Fall back to hashing whatever was supplied into exactly 32 bytes.
    return hashlib.sha256(raw.encode("utf-8")).digest()


ENCRYPTION_KEY = _load_key()
_NONCE_BYTES = 12          # 96-bit nonce, the recommended GCM size


# ------------------------------------------------------------------ SHA-256
def sha256_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of `data` (per-version integrity)."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 digest of a file on disk."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ AES-256-GCM
def encrypt_bytes(plaintext: bytes) -> bytes:
    """Encrypt with AES-256-GCM. Returns nonce + ciphertext (self-describing)."""
    nonce = secrets.token_bytes(_NONCE_BYTES)
    ct = AESGCM(ENCRYPTION_KEY).encrypt(nonce, plaintext, None)
    return nonce + ct


def decrypt_bytes(blob: bytes) -> bytes:
    """Decrypt a nonce + ciphertext blob produced by encrypt_bytes()."""
    nonce, ct = blob[:_NONCE_BYTES], blob[_NONCE_BYTES:]
    return AESGCM(ENCRYPTION_KEY).decrypt(nonce, ct, None)


def encrypt_file(src_path: str, dest_path: str) -> str:
    """Read a file, encrypt it, and write the encrypted blob to dest_path.

    Returns the SHA-256 digest of the ORIGINAL plaintext bytes (stored in DB).
    """
    with open(src_path, "rb") as fh:
        plaintext = fh.read()
    blob = encrypt_bytes(plaintext)
    with open(dest_path, "wb") as fh:
        fh.write(blob)
    return sha256_bytes(plaintext)


def decrypt_file(blob_path: str) -> bytes:
    """Read an encrypted blob from disk and return the original plaintext bytes."""
    with open(blob_path, "rb") as fh:
        return decrypt_bytes(fh.read())


# ------------------------------------------------------------------ HMAC (Innovation B)
def hmac_sign(key: bytes, message: str) -> str:
    """HMAC-SHA256 hex signature. Used for content-bound approval tokens."""
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def hmac_verify(key: bytes, message: str, signature: str) -> bool:
    """Constant-time verify of an HMAC signature."""
    return hmac.compare_digest(hmac_sign(key, message), signature)


# ------------------------------------------------------------------ key separation
# One master key lives in .env. We never use the SAME key for two different jobs,
# so we derive a separate sub-key for each purpose with HKDF-SHA256.
# (If one sub-key were ever misused, the others stay independent.)
def derive_subkey(purpose: str) -> bytes:
    """Derive a 32-byte sub-key for one purpose, e.g. "audit-chain"."""
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=f"secure-review:{purpose}".encode("utf-8"),
    ).derive(ENCRYPTION_KEY)


# ------------------------------------------------------------------ magic bytes
# Uploads are checked twice: the extension must be on the allow-list AND the
# first bytes of the file ("magic bytes") must match that type. A renamed
# script.exe -> logo.png is rejected because its bytes do not start like a PNG.
#
# Each type maps to a list of (offset, expected_bytes) signatures; the file is
# accepted if ANY signature matches.
MAGIC_BYTES = {
    # images
    "png":  [(0, b"\x89PNG\r\n\x1a\n")],
    "jpg":  [(0, b"\xff\xd8\xff")],
    "jpeg": [(0, b"\xff\xd8\xff")],
    "gif":  [(0, b"GIF87a"), (0, b"GIF89a")],      # both GIF versions
    "webp": [(8, b"WEBP")],                         # RIFF....WEBP (not WAV/AVI)
    # design files
    "pdf":  [(0, b"%PDF")],
    "ai":   [(0, b"%PDF"), (0, b"%!PS-Adobe")],     # Illustrator = PDF (or old PostScript)
    "psd":  [(0, b"8BPS")],                         # Photoshop
    # video / audio drafts (ISO media: "ftyp" box at byte 4)
    "mp4":  [(4, b"ftyp")],
    "mov":  [(4, b"ftyp"), (4, b"moov"), (4, b"wide"), (4, b"mdat")],
    "mp3":  [(0, b"ID3"), (0, b"\xff\xfb"), (0, b"\xff\xf3"), (0, b"\xff\xf2")],
    # office documents (ZIP container)
    "docx": [(0, b"PK\x03\x04")],
    "xlsx": [(0, b"PK\x03\x04")],
    "pptx": [(0, b"PK\x03\x04")],
    # plain text has no header: checked separately in check_magic()
    "txt":  [],
}

# Deliberately NOT allowed: .svg/.html (can carry JavaScript), .exe/.zip/.js etc.
ALLOWED_EXTENSIONS = {f".{ext}" for ext in MAGIC_BYTES}

MAX_FILE_SIZE = 16 * 1024 * 1024  # 16 MB


def extension_allowed(filename: str) -> bool:
    ext = os.path.splitext(filename)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def check_magic(data: bytes, ext: str) -> bool:
    """Return True if the file's bytes really match the declared type `ext`."""
    ext = ext.lower()
    if ext not in MAGIC_BYTES:
        return False                      # unknown type: fail closed
    if ext == "txt":
        # Text must decode as UTF-8 and contain no NUL bytes (binary files do).
        if b"\x00" in data:
            return False
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return False
        return True
    return any(data[off:off + len(sig)] == sig for off, sig in MAGIC_BYTES[ext])


def allowed_types_label() -> str:
    """Human-readable list for the upload page, e.g. ".ai, .docx, ..."."""
    return ", ".join(sorted(ALLOWED_EXTENSIONS))
