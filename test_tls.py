"""Testes automatizados da camada de transporte TLS 1.3 (compatível com Python 3.9+)."""

import asyncio
import io
import ssl
import unittest
import uuid
from contextlib import redirect_stdout
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID

import client
import protocol
import server
import tls_config


class TestTLS13Channel(unittest.IsolatedAsyncioTestCase):

    async def asyncSetUp(self) -> None:
        tls_config.install_tls_error_handler(asyncio.get_running_loop())
        demo_path = Path("demo_packet.bin")
        self._original_demo_packet = (
            demo_path.read_bytes() if demo_path.exists() else None
        )
        self.relay = server.SecureRelayServer(
            "certs/server.crt",
            "certs/server.key",
        )
        self.srv = await asyncio.start_server(
            self.relay.handle_client,
            "127.0.0.1",
            0,
            ssl=self.relay.tls_context,
            limit=protocol.MAX_FRAME + 4,
        )
        self.port = self.srv.sockets[0].getsockname()[1]

    async def asyncTearDown(self) -> None:
        self.srv.close()
        await self.srv.wait_closed()
        demo_path = Path("demo_packet.bin")
        if self._original_demo_packet is not None:
            demo_path.write_bytes(self._original_demo_packet)
        elif demo_path.exists():
            demo_path.unlink()

    async def test_1_letsencrypt_tls13_and_e2e_chat(self) -> None:
        """Valida certificado Let's Encrypt, TLS 1.3 + AES-GCM e chat E2E entre dois clientes."""
        cert_pem = Path(tls_config.DEFAULT_TLS_CERT).read_bytes()
        leaf_cert = x509.load_pem_x509_certificate(cert_pem)
        issuer_orgs = [
            attr.value
            for attr in leaf_cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        ]
        self.assertIn("Let's Encrypt", issuer_orgs)

        alice = client.SecureClient(
            "127.0.0.1",
            self.port,
            client.SERVER_FINGERPRINT,
            "Alice",
        )
        bob = client.SecureClient(
            "127.0.0.1",
            self.port,
            client.SERVER_FINGERPRINT,
            "Bob",
        )

        output = io.StringIO()
        with redirect_stdout(output):
            await alice.connect()
            ssl_alice = alice.writer.get_extra_info("ssl_object")
            self.assertEqual(ssl_alice.version(), "TLSv1.3")
            self.assertIn("GCM", ssl_alice.cipher()[0])

            task_alice = asyncio.create_task(alice.receive_loop())

            await bob.connect()
            ssl_bob = bob.writer.get_extra_info("ssl_object")
            self.assertEqual(ssl_bob.version(), "TLSv1.3")
            self.assertIn("GCM", ssl_bob.cipher()[0])

            task_bob = asyncio.create_task(bob.receive_loop())

            await asyncio.sleep(0.1)
            self.assertIn(bob.client_id, alice.peers)
            self.assertIn(alice.client_id, bob.peers)

            await alice.send_message(
                uuid.UUID(bytes=bob.client_id).hex[:8],
                "Mensagem E2E protegida por TLS 1.3",
            )
            await asyncio.sleep(0.1)

            alice.running = False
            bob.running = False
            task_alice.cancel()
            task_bob.cancel()
            for w in (alice.writer, bob.writer):
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass

        self.assertIn("Mensagem E2E protegida por TLS 1.3", output.getvalue())

    async def test_2_rejects_tls12_downgrade(self) -> None:
        """Garante que o servidor rejeita clientes tentando usar TLS 1.2."""
        ctx_tls12 = ssl.create_default_context()
        ctx_tls12.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx_tls12.maximum_version = ssl.TLSVersion.TLSv1_2

        with self.assertRaises((ssl.SSLError, ConnectionError)):
            await asyncio.open_connection(
                "127.0.0.1",
                self.port,
                ssl=ctx_tls12,
                server_hostname=tls_config.DEFAULT_TLS_HOSTNAME,
            )

    async def test_3_rejects_hostname_mismatch(self) -> None:
        """Garante que o cliente rejeita hostname diferente do certificado TLS."""
        bad_client = client.SecureClient(
            "127.0.0.1",
            self.port,
            client.SERVER_FINGERPRINT,
            "ClienteHostnameInvalido",
            tls_hostname="impostor-chatseguro.duckdns.org",
        )
        with self.assertRaises(ssl.SSLCertVerificationError):
            await bad_client.connect()

    async def test_4_rejects_self_signed_untrusted_certificate(self) -> None:
        """Garante que o cliente não aceita certificado TLS autoassinado."""
        impostor_tls_ctx = tls_config.create_server_tls_context(
            "certs/server.crt",
            "certs/server.key",
        )
        impostor_srv = await asyncio.start_server(
            self.relay.handle_client,
            "127.0.0.1",
            0,
            ssl=impostor_tls_ctx,
        )
        impostor_port = impostor_srv.sockets[0].getsockname()[1]

        try:
            victim = client.SecureClient(
                "127.0.0.1",
                impostor_port,
                client.SERVER_FINGERPRINT,
                "Vitima",
                tls_hostname="localhost",
            )
            with self.assertRaises(ssl.SSLCertVerificationError):
                await victim.connect()
        finally:
            impostor_srv.close()
            await impostor_srv.wait_closed()

    async def test_5_rejects_plain_tcp_without_tls(self) -> None:
        """Garante que conexões em TCP puro sem TLS não recebem resposta do protocolo."""
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            hello = protocol.pack_client_hello(
                uuid.uuid4().bytes,
                b"A" * protocol.PK_LEN,
            )
            await protocol.send_frame(writer, hello)
            data = await asyncio.wait_for(reader.read(64), timeout=2)
            self.assertFalse(
                data.startswith(b"\x00\x00"),
                "Servidor jamais deve responder frames do protocolo sem TLS 1.3.",
            )
        except ConnectionError:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
