import asyncio
from io import BytesIO
import socket
import unittest
from unittest.mock import AsyncMock, Mock, patch

import core
import safe_fetch

class PublicTransportTests(unittest.TestCase):
    def test_preserves_hostname_and_uses_verified_tls(self):
        response = Mock(status=200)
        response.getheader.side_effect = {"Content-Type":"text/html"}.get
        response.read1.side_effect = [b"hello", b""]
        connection = Mock()
        connection.getresponse.return_value = response
        with patch("safe_fetch.resolve_public", return_value=[]), patch(
            "safe_fetch.HTTPSConnection", return_value=connection
        ) as transport:
            self.assertEqual(safe_fetch.fetch_public("https://example.org/", max_bytes=10)[0], b"hello")
        self.assertTrue(transport.call_args.kwargs["context"].check_hostname)
        self.assertEqual(transport.call_args.args[:2], ("example.org", 443))
        response.close.assert_called_once()
        connection.close.assert_called_once()

    def test_limits_response_without_buffering_full_body(self):
        response = Mock(status=200)
        response.getheader.side_effect = {"Content-Type":"text/html"}.get
        response.read1.side_effect = BytesIO(b"x" * 400).read
        connection = Mock()
        connection.getresponse.return_value = response
        with patch("safe_fetch.resolve_public", return_value=[]), patch(
            "safe_fetch.HTTPSConnection", return_value=connection
        ), self.assertRaisesRegex(safe_fetch.PublicFetchError, "excede"):
            safe_fetch.fetch_public("https://example.org/", max_bytes=48)
        response.read1.assert_called_once_with(49)
        response.close.assert_called_once()

    def test_public_detection_requires_confirmed_global_address(self):
        private_record = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        with patch("safe_fetch.socket.getaddrinfo", return_value=[private_record]), self.assertRaisesRegex(
            safe_fetch.PublicFetchError, "não é público"
        ):
            safe_fetch.resolve_public("example.org", 443)

    def test_document_review_exposes_only_fixed_signal_labels(self):
        model = Mock()
        model.generate_content.return_value.text = '{"signals":["urgency","not-an-allowed-signal"]}'
        with patch.object(core, "CLIENTE_IA", model):
            self.assertEqual(core._inspect_document_signals(b"fixture", "image/png"), [core.SIGNAL_LABELS["urgency"]])

    def test_hibp_error_does_not_return_negative_result(self):
        with patch.object(core.pwnedpasswords, "is_password_breached", side_effect=OSError("Unavailable")):
            with self.assertRaisesRegex(RuntimeError, "indisponível"):
                asyncio.run(core.checar_senha_vazada("fixture"))

    def test_optional_fact_check_is_awaited_and_non_conclusive(self):
        with patch.dict(core.os.environ, {"ENABLE_EXTERNAL_FACT_CHECK":"true"}), patch.object(
            core, "consultar_fakenews_google", new_callable=AsyncMock
        ) as lookup, patch.object(core, "configurar_ia"), patch.object(core, "CLIENTE_IA", None), patch.object(
            core, "salvar_no_dataset"
        ):
            lookup.return_value = "Uma checagem possivelmente relacionada."
            result = core.analisar_texto_ia("Texto de exemplo sem informações sensíveis.")
        lookup.assert_awaited_once()
        self.assertIn("não confirma", result)
        self.assertEqual(core.extrair_veredito_e_score(result)["veredito"], "INCONCLUSIVO")
