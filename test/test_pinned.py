"""Run directly with Python or in the pinned Home Assistant image."""

import asyncio
from datetime import datetime, timedelta, timezone
import importlib.util
import ipaddress
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
COMPONENT = ROOT / "custom_components" / "additional_ca"
spec = importlib.util.spec_from_file_location("trust", COMPONENT / "trust.py")
trust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trust)
PEM = serialization.Encoding.PEM


def issue(*, ca=True, issuer=None, expired=False, sign=True, critical=True):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test CA" if ca else "Server")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer[1].subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=2))
        .not_valid_after(now + timedelta(days=-1 if expired else 3))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical)
        .add_extension(x509.KeyUsage(True, False, False, False, False, ca and sign, ca, False, False), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
    )
    signer = issuer[0] if issuer else key
    builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False)
    if not ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False
        )
    return key, builder.sign(signer, hashes.SHA256())


def pin(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


class Checks(unittest.TestCase):
    def setUp(self):
        self.ca = issue()
        self.pem = self.ca[1].public_bytes(PEM)
        self.pin = pin(self.ca[1])

    def test_pin_and_crlf(self):
        self.assertEqual(trust._verified_pem(self.pem.replace(b"\n", b"\r\n"), self.pin.upper()), self.pem.decode())

    def test_windows_pem_wrapping(self):
        lines = self.pem.splitlines()
        encoded = b"".join(lines[1:-1])
        wrapped = [encoded[n:n + 76] for n in range(0, len(encoded), 76)]
        data = b"\r\n".join([lines[0], *wrapped, lines[-1]])
        self.assertEqual(trust._verified_pem(data, self.pin), self.pem.decode())
        with self.assertRaises(ValueError):
            trust._verified_pem(data + b"\n" + self.pem, self.pin)

    def test_reject_substitution_and_extra_material(self):
        for data in (b"", b"bad", self.pem * 2, self.pem + b"extra", issue()[1].public_bytes(PEM)):
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                trust._verified_pem(data, self.pin)

    def test_requires_valid_self_signed_ca(self):
        for _, cert in (issue(ca=False), issue(expired=True), issue(sign=False),
                        issue(critical=False), issue(issuer=self.ca)):
            with self.assertRaises(ValueError):
                trust._verified_pem(cert.public_bytes(PEM), pin(cert))

    def test_strict_configuration(self):
        good = {"file": "office-root.crt", "sha256": self.pin}
        trust.validate_options({"office": good})
        for bad in ({}, {"office": "root.pem"}, {"office": {"file": "root.crt"}},
                    {"bad/name": good}, {"root": dict(good, sha256="x"*64)},
                    {"root": dict(good, extra=True)}, {"root": dict(good, sha256=0)}):
            with self.assertRaises(ValueError):
                trust.validate_options(bad)
        for filename in ("../root.crt", "/root.crt", "extra/a.crt", "bad\\name.crt",
                         ".hidden.crt", "file.key", "test.crt\n", "root.crt\x00"):
            with self.assertRaises(ValueError):
                trust.validate_options({"root": dict(good, file=filename)})

    def test_reject_unverified_context(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        with self.assertRaises(RuntimeError):
            trust.install(context, "unused", {"office": {"file": "root.crt", "sha256": self.pin}})


@unittest.skipUnless(sys.platform == "linux", "Requires Linux directory descriptors")
class FileChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "additional_ca"
        self.folder.mkdir()
        self.root = self.folder / "root.crt"
        self.cert = issue()[1]
        self.root.write_bytes(self.cert.public_bytes(PEM))
        self.options = {"root": {"file": "root.crt", "sha256": pin(self.cert)}}
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    def test_verified_context_and_unrelated_files(self):
        other = self.folder / "other.crt"
        other.write_bytes(b"unmanaged")
        for _ in range(2):
            trust.install(self.ctx, self.folder, self.options)
        self.assertEqual(self.ctx.get_ca_certs(binary_form=True), [self.cert.public_bytes(serialization.Encoding.DER)])
        self.assertEqual(other.read_bytes(), b"unmanaged")
        self.assertEqual(self.ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(self.ctx.check_hostname)

    def test_mixed_configuration_never_partially_loads(self):
        self.options["second"] = {"file": "root.crt", "sha256": "0" * 64}
        with self.assertRaises(ValueError):
            trust.install(self.ctx, self.folder, self.options)
        self.assertEqual(self.ctx.cert_store_stats()["x509"], 0)

    def test_links_fifo_and_size(self):
        alias = self.folder.parent / "alias"
        alias.symlink_to(self.folder, target_is_directory=True)
        with self.assertRaises(OSError):
            trust.install(self.ctx, alias, self.options)
        other = self.root.rename(self.folder / "other.crt")
        for make in (lambda: self.root.symlink_to(other), lambda: self.root.hardlink_to(other),
                     lambda: os.mkfifo(self.root), lambda: self.root.write_bytes(b"x" * 33000)):
            make()
            with self.assertRaises((OSError, ValueError)):
                trust.install(self.ctx, self.folder, self.options)
            self.root.unlink()
        with self.assertRaises(FileNotFoundError):
            trust.install(self.ctx, self.folder, self.options)
        self.assertEqual(self.ctx.cert_store_stats()["x509"], 0)


@unittest.skipUnless(os.environ.get("TEST_HOMEASSISTANT") == "1", "Run in HA image")
class CoreTest(unittest.IsolatedAsyncioTestCase):
    async def test_real_ha_connector(self):
        from unittest.mock import patch

        import aiohttp
        from homeassistant import loader
        from homeassistant.config_entries import ConfigEntries
        from homeassistant.core import HomeAssistant
        from homeassistant.helpers.aiohttp_client import async_create_clientsession
        from homeassistant.setup import async_setup_component
        from homeassistant.util.ssl import get_default_context
        import shutil

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp)
            shutil.copytree(COMPONENT, cfg / "custom_components/additional_ca")
            sys.path.insert(0, tmp)
            self.addCleanup(sys.path.remove, tmp)
            ca = issue()
            key, cert = issue(ca=False, issuer=ca)
            (cfg / "additional_ca").mkdir()
            (cfg / "additional_ca/root.crt").write_bytes(ca[1].public_bytes(PEM))
            config = {"additional_ca": {"root": {"file": "root.crt", "sha256": pin(ca[1])}}}
            (cfg / "server.crt").write_bytes(cert.public_bytes(PEM))
            (cfg / "server.key").write_bytes(key.private_bytes(
                PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.load_cert_chain(cfg / "server.crt", cfg / "server.key")

            async def reply(reader, writer):
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
                await writer.drain()
                writer.close()

            listener = await asyncio.start_server(reply, "127.0.0.1", 0, ssl=server_ctx)
            port = listener.sockets[0].getsockname()[1]
            url = f"https://127.0.0.1:{port}/"
            hass = HomeAssistant(tmp)
            hass.config.skip_pip = True
            loader.async_setup(hass)
            hass.config_entries = ConfigEntries(hass, config)
            try:
                before = set(get_default_context().get_ca_certs(binary_form=True))
                # Only loopback is available. Skip multicast discovery while
                # retaining the actual HA connector, SSL context and handshake.
                with patch("homeassistant.helpers.aiohttp_client._async_get_or_create_resolver",
                           return_value=aiohttp.ThreadedResolver()):
                    session = async_create_clientsession(hass)
                with self.assertRaises(aiohttp.ClientConnectorCertificateError):
                    await session.get(url, ssl=True)
                self.assertTrue(await async_setup_component(hass, "additional_ca", config))
                after = set(get_default_context().get_ca_certs(binary_form=True))
                self.assertEqual(after, before | {ca[1].public_bytes(serialization.Encoding.DER)})
                for client in (session, async_create_clientsession(hass)):
                    async with client.get(url, ssl=True) as response:
                        self.assertEqual(await response.text(), "ok")
                with self.assertRaises(aiohttp.ClientConnectorCertificateError):
                    await session.get(url, ssl=True, server_hostname="different.invalid")
                self.assertNotIn(ca[1].public_bytes(serialization.Encoding.DER),
                                 ssl.create_default_context().get_ca_certs(binary_form=True))
            finally:
                listener.close()
                await listener.wait_closed()
                await hass.async_stop(force=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
