"""Configuração de TLS 1.3 para o canal cliente-servidor (compatível com Python 3.9+).

Garante TLS 1.3 obrigatório, validação pela cadeia de confiança padrão do
sistema operacional (Let's Encrypt) e verificação estrita de hostname.
"""

import asyncio
import logging
import ssl
from pathlib import Path
from typing import Any, Dict, Optional

DEFAULT_TLS_HOSTNAME = "chatseguro-victor-michel.duckdns.org"
DEFAULT_TLS_CERT = "tls_certs/fullchain.pem"
DEFAULT_TLS_KEY = "tls_certs/privkey.pem"


def create_server_tls_context(
    cert_path: str = DEFAULT_TLS_CERT,
    key_path: str = DEFAULT_TLS_KEY,
) -> ssl.SSLContext:
    """Cria o SSLContext do servidor exigindo exclusivamente TLS 1.3."""
    cert_file = Path(cert_path)
    key_file = Path(key_path)

    if not cert_file.is_file():
        raise FileNotFoundError(
            "Certificado TLS não encontrado: {}".format(cert_file)
        )
    if not key_file.is_file():
        raise FileNotFoundError(
            "Chave privada TLS não encontrada: {}".format(key_file)
        )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options |= ssl.OP_NO_COMPRESSION

    context.load_cert_chain(
        certfile=str(cert_file),
        keyfile=str(key_file),
    )
    return context


def create_client_tls_context(cafile: Optional[str] = None) -> ssl.SSLContext:
    """Cria o SSLContext do cliente validando AC confiável e hostname em TLS 1.3."""
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=cafile,
    )

    # Caso algum ambiente Python no Windows/macOS venha sem CAs carregadas no SO,
    # usa o pacote certifi se estiver disponível.
    if cafile is None and context.cert_store_stats().get("x509_ca", 0) == 0:
        try:
            import certifi  # type: ignore

            context.load_verify_locations(cafile=certifi.where())
        except ImportError:
            pass

    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.options |= ssl.OP_NO_COMPRESSION
    return context


def get_tls_summary(writer: asyncio.StreamWriter) -> str:
    """Retorna string resumindo versão TLS e cipher suite negociada na conexão."""
    ssl_obj = writer.get_extra_info("ssl_object")
    if ssl_obj is None:
        return "SEM_TLS"

    version = ssl_obj.version() or "DESCONHECIDA"
    cipher_info = ssl_obj.cipher()
    if cipher_info:
        cipher_name, _, secret_bits = cipher_info
        return "{} | cipher={} ({} bits)".format(version, cipher_name, secret_bits)
    return version


def install_tls_error_handler(loop: asyncio.AbstractEventLoop) -> None:
    """Registra falhas de handshake TLS de entrada como avisos limpos de 1 linha."""
    previous_handler = loop.get_exception_handler()

    def _handler(current_loop: asyncio.AbstractEventLoop, context: Dict[str, Any]) -> None:
        exc = context.get("exception")
        msg = context.get("message", "")
        if "transport creation for incoming connection" in msg or isinstance(
            exc, (ssl.SSLError, ConnectionResetError)
        ):
            reason = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
            logging.warning("Handshake TLS rejeitado na entrada: %s", reason)
            return
        if previous_handler is not None:
            previous_handler(current_loop, context)
        else:
            current_loop.default_exception_handler(context)

    loop.set_exception_handler(_handler)


async def _self_test() -> None:
    server_ctx = create_server_tls_context()
    client_ctx = create_client_tls_context()
    server_summaries = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            server_summaries.append(get_tls_summary(writer))
            data = await reader.read(64)
            if data == b"ping":
                writer.write(b"pong")
                await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(
        handle,
        "127.0.0.1",
        0,
        ssl=server_ctx,
    )
    port = server.sockets[0].getsockname()[1]

    try:
        # 1. Conexão válida com AC padrão do sistema + hostname do Let's Encrypt
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            port,
            ssl=client_ctx,
            server_hostname=DEFAULT_TLS_HOSTNAME,
        )
        client_summary = get_tls_summary(writer)
        ssl_obj = writer.get_extra_info("ssl_object")
        assert ssl_obj.version() == "TLSv1.3"
        assert "GCM" in ssl_obj.cipher()[0]

        writer.write(b"ping")
        await writer.drain()
        reply = await reader.read(64)
        assert reply == b"pong"
        writer.close()
        await writer.wait_closed()
        print("✓ Teste 1 (Handshake Let's Encrypt TLS 1.3 válido):", client_summary)

        # 2. Hostname incorreto deve ser rejeitado pela verificação de hostname
        try:
            await asyncio.open_connection(
                "127.0.0.1",
                port,
                ssl=client_ctx,
                server_hostname="dominio-errado.duckdns.org",
            )
            raise AssertionError("Deveria ter rejeitado hostname divergente!")
        except ssl.SSLCertVerificationError as exc:
            print("✓ Teste 2 (Hostname divergente bloqueado): SUCESSO ->", exc.verify_message)
    finally:
        server.close()
        await server.wait_closed()


if __name__ == "__main__":
    asyncio.run(_self_test())
