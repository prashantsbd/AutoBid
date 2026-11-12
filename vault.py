"""
Runner-side credential handling.

Secrets stay as ciphertext until the moment a request body is built. They are
decrypted into bytearrays, spliced into a bytearray JSON body, and both are
zeroed right after the request. CPython cannot guarantee every copy is wiped
(cryptography returns immutable bytes, TLS buffers its own copy), so this keeps
plaintext lifetime and reference count as small as practical.

Format matches encrypt_sheet.py: "enc:v1:rsa:" + base64(JSON envelope),
RSA-OAEP-SHA256 with label "credential:v1:<Field>".
"""

import base64
import json
import os
import uuid
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PREFIX = "enc:v1:rsa:"


class DecryptionError(Exception):
    pass


def load_private_key() -> rsa.RSAPrivateKey:
    raw = os.environ.get("CREDENTIAL_PRIVATE_KEY")
    if not raw:
        raise RuntimeError("CREDENTIAL_PRIVATE_KEY is not set")

    # .env and GitHub Secrets store the PEM on one line with literal "\n"
    pem = raw.replace("\\n", "\n").encode("utf-8")
    passphrase = os.environ.get("CREDENTIAL_PRIVATE_KEY_PASSPHRASE", "")

    key = serialization.load_pem_private_key(
        data=pem, password=passphrase.encode("utf-8") if passphrase else None
    )
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("The private key must be RSA.")
    return key


def wipe(buf: bytearray | None):
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


class Secret:
    """
    Opaque holder: ciphertext (sheet values) or a plain value that is already
    in the process environment (root password, temp password).
    Never prints its content.
    """

    __slots__ = ("_enc", "_field", "_plain")

    def __init__(self, enc: str | None = None, field: str | None = None, plain: str | None = None):
        self._enc = enc
        self._field = field
        self._plain = plain

    @classmethod
    def from_cipher(cls, enc: str | None, field: str) -> "Secret":
        return cls(enc=enc, field=field)

    @classmethod
    def from_plain(cls, value: str) -> "Secret":
        return cls(plain=value)

    def __repr__(self):
        return "<Secret>"

    __str__ = __repr__

    def reveal(self, key: rsa.RSAPrivateKey) -> bytearray:
        """Return a fresh plaintext bytearray. Caller must wipe() it."""
        if self._plain is not None:
            return bytearray(self._plain.encode("utf-8"))

        # No plaintext pass-through: a non-encrypted cell is a data error,
        # and sending garbage as a password risks locking the account.
        if not self._enc or not self._enc.startswith(PREFIX):
            raise DecryptionError(f"{self._field}: missing or unencrypted value")

        try:
            envelope = json.loads(base64.b64decode(self._enc[len(PREFIX):]))
            ciphertext = base64.b64decode(envelope["ciphertext"])
            plain = key.decrypt(
                ciphertext,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=f"credential:v1:{self._field}".encode("utf-8"),
                ),
            )
        except Exception as e:
            # never chain the original exception text; keep only the type
            raise DecryptionError(f"{self._field}: {type(e).__name__}") from None

        out = bytearray(plain)
        del plain
        return out


def reveal_all(key: rsa.RSAPrivateKey, secrets: dict[str, Secret]) -> dict[str, bytearray]:
    """Reveal several secrets; if one fails, wipe the ones already revealed."""
    revealed: dict[str, bytearray] = {}
    try:
        for name, secret in secrets.items():
            revealed[name] = secret.reveal(key)
        return revealed
    except Exception:
        for buf in revealed.values():
            wipe(buf)
        raise


def _json_escape_into(out: bytearray, value: bytearray):
    out.append(0x22)  # "
    for b in value:
        if b == 0x22:
            out += b'\\"'
        elif b == 0x5C:
            out += b"\\\\"
        elif b < 0x20:
            out += b"\\u%04x" % b
        else:
            out.append(b)  # UTF-8 multibyte passes through as-is
    out.append(0x22)


def build_json_body(payload: dict, secrets: dict[str, bytearray]) -> bytearray:
    """
    Serialize payload + secrets to JSON without the secrets ever becoming str.
    Non-secret fields go through json.dumps with placeholder tokens; each token
    is then replaced by the escaped secret bytes.
    """
    tokens = {name: f"__secret_{uuid.uuid4().hex}__" for name in secrets}
    skeleton = json.dumps({**payload, **tokens}).encode("utf-8")

    out = bytearray()
    pos = 0
    for name, token in tokens.items():
        quoted = f'"{token}"'.encode("utf-8")
        idx = skeleton.index(quoted, pos)
        out += skeleton[pos:idx]
        _json_escape_into(out, secrets[name])
        pos = idx + len(quoted)
    out += skeleton[pos:]
    return out
