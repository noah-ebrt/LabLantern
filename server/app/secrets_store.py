import os
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.orm import Session, sessionmaker

from .models import Secret, utcnow

NONCE_LEN = 12


class SecretTampered(Exception):
    """Secret cannot be decrypted: wrong master key or tampered data."""


def load_or_create_master_key(path: Path) -> bytes:
    path = Path(path)
    if path.exists():
        key = path.read_bytes()
        if len(key) != 32:
            raise ValueError(f"Master key {path} has {len(key)} instead of 32 bytes")
        return key
    key = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def migrate_master_key(legacy: Path, target: Path) -> None:
    """Holt den Master key aus dem Daten-Volume (Altbestand) in sein eigenes Volume.
    Der Worker mountet nur das Daten-Volume und darf den Schlüssel nie sehen."""
    legacy, target = Path(legacy), Path(target)
    if legacy == target or not legacy.exists():
        return
    old = legacy.read_bytes()
    if target.exists():
        if target.read_bytes() != old:
            raise ValueError(
                f"two different master keys found ({legacy} und {target}); "
                "resolve manually which one belongs to the database"
            )
    else:
        if len(old) != 32:
            raise ValueError(f"Master key {legacy} has {len(old)} instead of 32 bytes")
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(old)
    legacy.unlink()


def same_target(old_url: str | None, new_url: str) -> bool:
    """Gleiche Gegenstelle (Schema, Host, Port). Nur dann gilt ein gespeichertes Geheimnis ohne neue Eingabe weiter:
    Sonst könnte eine gestohlene Sitzung die Adresse umbiegen und sich das Passwort zuschicken lassen."""
    def target(url: str) -> tuple:
        p = urlsplit(url.strip())
        scheme = p.scheme.lower()
        return scheme, (p.hostname or "").lower(), p.port or {"http": 80, "https": 443}.get(scheme)
    try:
        return bool(old_url) and target(old_url) == target(new_url)
    except ValueError:   # Port außerhalb 0–65535
        return False


def kept_secret_error(store: "SecretStore", name: str, old_url: str | None, new_url: str, what: str) -> str | None:
    """Fehlertext, wenn ein Formular ohne neues Geheimnis gespeichert wird, das gespeicherte aber nicht gelten darf."""
    if not store.meta(name)["set"]:
        return f"{what.capitalize()} required"
    if not same_target(old_url, new_url):
        return f"The address changed: enter the {what} again (a stored {what} is never sent to a new address)"
    return None


def _seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def _open(key: bytes, blob: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except InvalidTag as e:
        raise SecretTampered() from e


class SecretStore:
    """Umschlagverschlüsselung: je Geheimnis ein eigener Datenschlüssel, mit dem Master key
    umhüllt. Der Name geht als AAD ein, damit Einträge nicht vertauscht werden können."""

    def __init__(self, session_factory: sessionmaker[Session], master_key: bytes):
        self._sf = session_factory
        self._master = master_key

    def set(self, name: str, value: str, session: Session | None = None) -> None:
        aad = name.encode()
        dek = os.urandom(32)
        row_values = dict(
            wrapped_dek=_seal(self._master, dek, aad),
            ciphertext=_seal(dek, value.encode(), aad),
            updated_at=utcnow(),
        )
        if session is not None:
            row = session.get(Secret, name)
            if row is None:
                session.add(Secret(name=name, **row_values))
            else:
                for k, v in row_values.items():
                    setattr(row, k, v)
            return
        with self._sf() as s:
            self.set(name, value, session=s)
            s.commit()

    def get(self, name: str, session: Session | None = None) -> str | None:
        """Nur für interne Nutzung. Nie über die API ausgeben."""
        if session is not None:
            row = session.get(Secret, name)
        else:
            with self._sf() as s:
                row = s.get(Secret, name)
        if row is None:
            return None
        aad = name.encode()
        dek = _open(self._master, row.wrapped_dek, aad)
        return _open(dek, row.ciphertext, aad).decode()

    def meta(self, name: str, session: Session | None = None) -> dict:
        if session is not None:
            row = session.get(Secret, name)
        else:
            with self._sf() as s:
                row = s.get(Secret, name)
        if row is None:
            return {"set": False, "updated_at": None}
        return {"set": True, "updated_at": row.updated_at.isoformat()}

    def delete(self, name: str, session: Session | None = None) -> None:
        if session is not None:
            row = session.get(Secret, name)
            if row is not None:
                session.delete(row)
            return
        with self._sf() as s:
            row = s.get(Secret, name)
            if row is not None:
                s.delete(row)
                s.commit()
