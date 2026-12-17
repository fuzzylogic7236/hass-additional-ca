"""Validate a bounded set of local CA files before extending a TLS context."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import os
import re
import ssl
import stat

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding

_MAX_SIZE = 32 * 1024
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,119}\.(?:crt|pem)")
_PIN = re.compile(r"[0-9a-fA-F]{64}")


def validate_options(options: dict) -> None:
    """Each pin is mandatory and independent of the certificate file."""
    if not isinstance(options, dict) or not 1 <= len(options) <= 16:
        raise ValueError("Configure 1 to 16 named roots")
    for alias, entry in options.items():
        if not isinstance(alias, str) or not _NAME.fullmatch(alias):
            raise ValueError("Use a simple lowercase alias")
        if not isinstance(entry, dict) or set(entry) != {"file", "sha256"}:
            raise ValueError("Each root requires exactly file and sha256")
        name, pin = entry["file"], entry["sha256"]
        if not isinstance(name, str) or not _FILE.fullmatch(name):
            raise ValueError("Expected a simple .crt or .pem filename without a path")
        if not isinstance(pin, str) or not _PIN.fullmatch(pin):
            raise ValueError("Expected a quoted 64-digit hexadecimal DER SHA-256 pin")


def _read(directory: int, name: str) -> bytes:
    # Linux openat binds the file to the already opened directory. Reject links
    # at open time and avoid blocking if a FIFO is present instead of a file.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    fd = os.open(name, flags, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("CA must be a regular file with a single link")
        if not 0 < info.st_size <= _MAX_SIZE:
            raise ValueError("CA file size must be between 1 byte and 32 KiB")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(_MAX_SIZE + 1)
        if len(data) != info.st_size:
            raise ValueError("CA file size changed during reading")
        return data
    finally:
        os.close(fd)


def _verified_pem(data: bytes, pin: str) -> str:
    """Only the exact pinned, self-signed root can reach the SSL context."""
    try:
        cert = x509.load_pem_x509_certificate(data)
        pem = cert.public_bytes(Encoding.PEM)
        # PEM wrapping varies across platforms. Compare all non-whitespace
        # bytes to one re-encoded certificate, then load only that encoding.
        if b"".join(data.split()) != b"".join(pem.split()):
            raise ValueError("Expected exactly one PEM certificate")
        digest = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
        if not hmac.compare_digest(digest, pin.lower()):
            raise ValueError("Root fingerprint mismatch")
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        if not constraints.critical or not constraints.value.ca:
            raise ValueError("Expected critical CA basic constraints")
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
        if not usage.value.key_cert_sign:
            raise ValueError("Key usage does not permit certificate signing")
        if not cert.not_valid_before_utc <= datetime.now(timezone.utc) < cert.not_valid_after_utc:
            raise ValueError("Root is outside its validity period")
        cert.verify_directly_issued_by(cert)
    except (InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound,
            x509.DuplicateExtension, x509.UnsupportedGeneralNameType) as exc:
        raise ValueError("Invalid or unsupported self-signed root") from exc
    return pem.decode("ascii")


def install(context: ssl.SSLContext, folder: str, options: dict) -> None:
    """Add only to the existing verified HTTPS client, without OS changes."""
    validate_options(options)
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise RuntimeError("The HTTPS context must verify certificates and hostnames")
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("Secure directory-relative reads require Linux")
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        bundle = "".join(
            _verified_pem(_read(directory, item["file"]), item["sha256"])
            for item in options.values()
        )
    finally:
        os.close(directory)
    # The entire set is validated before the first change to shared trust.
    # Always use the bytes just checked, never reopen an input by pathname.
    context.load_verify_locations(cadata=bundle)
