"""X25519 + HKDF-SHA256 + dual-AEAD (AES-256-GCM / ChaCha20-Poly1305) session crypto."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import secrets
import time
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cerberus.selector import (
    CIPHER_AES_256_GCM,
    CIPHER_CHACHA20_POLY1305,
    SUPPORTED_CIPHERS,
    _PROTO_REVISION_TAG,
)

# RFC 5869 static HKDF domain-separation salt bound to protocol revision tag
_HKDF_STATIC_SALT: bytes = hashlib.sha256(
    b"cerberus-hkdf-domain-v1:" + _PROTO_REVISION_TAG.to_bytes(4, "big")
).digest()[:16]

# RFC 7748 small-order X25519 public key encodings (rejected fail-closed)
_LOW_ORDER_X25519_POINTS = frozenset(
    {
        bytes(32),
        b"\x01" + bytes(31),
        bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        bytes.fromhex("ec" + "ff" * 30 + "7f"),
        bytes.fromhex("ed" + "ff" * 30 + "7f"),
        bytes.fromhex("ee" + "ff" * 30 + "7f"),
    }
)


class UntrustedAgentError(PermissionError):
    """Raised when an agent's public key fingerprint is not trusted."""


class SessionExpiredError(PermissionError):
    """Raised when an encrypted session bundle has expired."""


def _validate_identifier(val: str, name: str) -> str:
    if not isinstance(val, str) or not val or len(val) > 128:
        raise ValueError(f"Invalid {name}: must be a non-empty string (<=128 chars)")
    if any(ch in val for ch in ("|", ":", "\r", "\n", "\x00")):
        raise ValueError(f"Invalid {name}: contains forbidden delimiter characters")
    return val


def _decode_raw_x25519_pub(pub_b64: str) -> bytes:
    if not isinstance(pub_b64, str) or not pub_b64.strip():
        raise ValueError("Missing X25519 public key")
    try:
        pub_bytes = base64.b64decode(pub_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("Malformed base64 X25519 public key") from exc
    if len(pub_bytes) != 32:
        raise ValueError(f"Invalid X25519 public key length ({len(pub_bytes)}; expected 32)")
    # Per RFC 7748, X25519 masks bit 255 before ladder evaluation
    masked_bytes = pub_bytes[:31] + bytes([pub_bytes[31] & 0x7F])
    if masked_bytes in _LOW_ORDER_X25519_POINTS:
        raise ValueError("Low-order X25519 public key rejected")
    # Validate curve parsing via cryptography backend
    x25519.X25519PublicKey.from_public_bytes(pub_bytes)
    return pub_bytes


def public_key_fingerprint(pub_b64: str) -> str:
    """Return lowercase SHA-256 hex fingerprint of validated 32-byte raw X25519 public key bytes."""
    pub_bytes = _decode_raw_x25519_pub(pub_b64)
    return hashlib.sha256(pub_bytes).hexdigest()


def generate_x25519_keypair_b64() -> Tuple[str, str, str]:
    """Generate (priv_b64, pub_b64, sha256_fp_hex) for testing or provisioning."""
    priv = x25519.X25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    priv_b64 = base64.b64encode(priv_bytes).decode("ascii")
    pub_b64 = base64.b64encode(pub_bytes).decode("ascii")
    return priv_b64, pub_b64, hashlib.sha256(pub_bytes).hexdigest()


def derive_pub_b64_from_priv_b64(priv_b64: str) -> str:
    if not isinstance(priv_b64, str) or not priv_b64.strip():
        raise ValueError("Missing X25519 private key")
    try:
        priv_bytes = base64.b64decode(priv_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("Malformed base64 X25519 private key") from exc
    if len(priv_bytes) != 32:
        raise ValueError(f"Invalid X25519 private key length ({len(priv_bytes)}; expected 32)")
    priv = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(pub_bytes).decode("ascii")


def _normalize_cipher(cipher: str) -> str:
    norm = cipher.strip().lower()
    if norm not in SUPPORTED_CIPHERS:
        raise ValueError(f"Unsupported AEAD cipher '{cipher}'")
    return norm


def _make_aead(cipher: str, key: bytes) -> Any:
    norm = _normalize_cipher(cipher)
    if norm == CIPHER_CHACHA20_POLY1305:
        return ChaCha20Poly1305(key)
    return AESGCM(key)


def _derive_session_key(
    shared_secret: bytes,
    session_id: str,
    agent_id: str,
    cipher: str = CIPHER_AES_256_GCM,
    ephem_pub_bytes: bytes = b"",
    agent_pub_bytes: bytes = b"",
) -> bytes:
    norm_cipher = _normalize_cipher(cipher)
    safe_agent = _validate_identifier(agent_id, "agent_id")
    safe_session = _validate_identifier(session_id, "session_id")
    info_str = f"cerberus-session-v1|{norm_cipher}|{safe_agent}|{safe_session}"
    if ephem_pub_bytes or agent_pub_bytes:
        pk_digest = hashlib.sha256(ephem_pub_bytes + b"|" + agent_pub_bytes).hexdigest()
        info_str = f"{info_str}|{pk_digest}"
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_STATIC_SALT,
        info=info_str.encode("utf-8"),
    ).derive(shared_secret)


def _validate_expires_at(raw_val: Any) -> int:
    if isinstance(raw_val, bool) or not isinstance(raw_val, int):
        raise PermissionError("Invalid session expires_at field")
    return raw_val


def create_batch_session(
    agent_id: str,
    agent_pub_b64: str,
    trusted_fingerprints: Optional[Mapping[str, str]] = None,
    ttl_seconds: int = 60,
    cipher: str = CIPHER_AES_256_GCM,
) -> Dict[str, Any]:
    """Create an ephemeral X25519 + HKDF-SHA256 session with negotiated AEAD cipher."""
    norm_cipher = _normalize_cipher(cipher)
    safe_agent = _validate_identifier(agent_id, "agent_id")
    if isinstance(ttl_seconds, bool) or int(ttl_seconds) <= 0:
        raise ValueError("ttl_seconds must be a positive integer")

    agent_pub_raw = _decode_raw_x25519_pub(agent_pub_b64)
    fp = hashlib.sha256(agent_pub_raw).hexdigest()
    if trusted_fingerprints is not None:
        expected_fp = trusted_fingerprints.get(safe_agent)
        if (
            not isinstance(expected_fp, str)
            or not expected_fp
            or not secrets.compare_digest(
                fp.encode("utf-8"), expected_fp.strip().lower().encode("utf-8")
            )
        ):
            raise UntrustedAgentError(
                f"Untrusted public key fingerprint for agent '{safe_agent}'"
            )

    agent_pub = x25519.X25519PublicKey.from_public_bytes(agent_pub_raw)
    ephem_priv = x25519.X25519PrivateKey.generate()
    ephem_pub_bytes = ephem_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    session_id = secrets.token_hex(12)
    shared_secret = ephem_priv.exchange(agent_pub)
    if shared_secret == bytes(32):
        raise ValueError("Degenerate X25519 shared secret rejected")

    session_key = _derive_session_key(
        shared_secret,
        session_id,
        safe_agent,
        cipher=norm_cipher,
        ephem_pub_bytes=ephem_pub_bytes,
        agent_pub_bytes=agent_pub_raw,
    )

    return {
        "session_id": session_id,
        "agent_id": safe_agent,
        "cipher": norm_cipher,
        "broker_ephem_pub_b64": base64.b64encode(ephem_pub_bytes).decode("ascii"),
        "agent_pub_b64": base64.b64encode(agent_pub_raw).decode("ascii"),
        "session_key": session_key,
        "expires_at": int(time.time()) + int(ttl_seconds),
    }


def wrap_with_session(session: Mapping[str, Any], payload: Any) -> Dict[str, Any]:
    """Encrypt a scoped payload using the session's negotiated AEAD cipher with bound expiry."""
    expires_at = _validate_expires_at(session["expires_at"])
    if int(time.time()) >= expires_at:
        raise SessionExpiredError("Session has expired prior to wrap")

    safe_agent = _validate_identifier(str(session["agent_id"]), "agent_id")
    safe_session = _validate_identifier(str(session["session_id"]), "session_id")
    cipher = _normalize_cipher(str(session.get("cipher", CIPHER_AES_256_GCM)))
    nonce = os.urandom(12)
    aad = f"{safe_agent}|{safe_session}|{cipher}|{expires_at}".encode("utf-8")
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    aead = _make_aead(cipher, session["session_key"])
    ciphertext = aead.encrypt(nonce, plaintext, aad)

    return {
        "session_id": safe_session,
        "agent_id": safe_agent,
        "cipher": cipher,
        "broker_ephem_pub_b64": session["broker_ephem_pub_b64"],
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "aad_b64": base64.b64encode(aad).decode("ascii"),
        "expires_at": expires_at,
    }


def agent_unwrap_session(
    bundle: Mapping[str, Any],
    agent_priv_b64: str,
    *,
    expected_agent_id: Optional[str] = None,
    allowed_ciphers: Optional[Iterable[str]] = None,
) -> Any:
    """Decrypt a wrapped session bundle (AES-256-GCM or ChaCha20-Poly1305) via X25519 private key."""
    expires_at = _validate_expires_at(bundle.get("expires_at"))
    if int(time.time()) >= expires_at:
        raise SessionExpiredError("Session bundle has expired")

    try:
        if "cipher" not in bundle or not isinstance(bundle["cipher"], str):
            raise PermissionError("Session bundle missing cipher suite")
        cipher = _normalize_cipher(bundle["cipher"])
        if allowed_ciphers is not None:
            allowed_norm = {c.strip().lower() for c in allowed_ciphers}
            if cipher not in allowed_norm:
                raise PermissionError(f"Cipher '{cipher}' rejected by local worker policy")

        safe_agent = _validate_identifier(str(bundle.get("agent_id", "")), "agent_id")
        safe_session = _validate_identifier(str(bundle.get("session_id", "")), "session_id")
        if expected_agent_id is not None and safe_agent != expected_agent_id:
            raise PermissionError(
                f"Bundle agent_id '{safe_agent}' does not match expected '{expected_agent_id}'"
            )

        expected_aad = f"{safe_agent}|{safe_session}|{cipher}|{expires_at}".encode("utf-8")
        aad = base64.b64decode(str(bundle["aad_b64"]).encode("ascii"), validate=True)
        nonce = base64.b64decode(str(bundle["nonce_b64"]).encode("ascii"), validate=True)
        ciphertext = base64.b64decode(
            str(bundle["ciphertext_b64"]).encode("ascii"), validate=True
        )
        priv_raw = base64.b64decode(agent_priv_b64.encode("ascii"), validate=True)

        if len(nonce) != 12:
            raise PermissionError("Invalid AEAD nonce length (expected 12 bytes)")
        if len(priv_raw) != 32:
            raise PermissionError("Invalid X25519 private key length")
        if not secrets.compare_digest(aad, expected_aad):
            raise PermissionError("Session AAD binding mismatch")

        agent_priv = x25519.X25519PrivateKey.from_private_bytes(priv_raw)
        agent_pub_raw = agent_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        ephem_pub_raw = _decode_raw_x25519_pub(str(bundle["broker_ephem_pub_b64"]))
        broker_ephem_pub = x25519.X25519PublicKey.from_public_bytes(ephem_pub_raw)
        shared_secret = agent_priv.exchange(broker_ephem_pub)
        if shared_secret == bytes(32):
            raise PermissionError("Degenerate X25519 shared secret rejected")

        session_key = _derive_session_key(
            shared_secret,
            safe_session,
            safe_agent,
            cipher=cipher,
            ephem_pub_bytes=ephem_pub_raw,
            agent_pub_bytes=agent_pub_raw,
        )

        aead = _make_aead(cipher, session_key)
        plaintext = aead.decrypt(nonce, ciphertext, aad)
        return json.loads(plaintext.decode("utf-8"))
    except SessionExpiredError:
        raise
    except PermissionError:
        raise
    except Exception as exc:
        raise PermissionError("Session bundle verification or decoding failed") from exc
