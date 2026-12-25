"""Tests for Email XOAUTH2 + Vault token proxy, RFC 2177 IMAP IDLE, and Concord HTTP CONNECT proxy."""

from __future__ import annotations

import asyncio
import base64
import imaplib
import json
import logging
import os
import socket
import threading
import unittest
from email.mime.text import MIMEText
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from unittest.mock import MagicMock, patch

from gateway.config import GatewayConfig, Platform, PlatformConfig, _apply_env_overrides
from plugins.platforms.email.adapter import EmailAdapter, _standalone_send, check_email_requirements
from plugins.platforms.email.xoauth2 import (
    VaultAccessToken,
    VaultTokenError,
    _redact_secret,
    authenticate_imap_xoauth2,
    authenticate_smtp_xoauth2,
    build_xoauth2_b64,
    build_xoauth2_sasl,
    fetch_vault_access_token,
    open_http_connect_tunnel,
    resolve_egress_proxy_url,
)


def _dummy_token(tag: str) -> str:
    """Low-entropy synthetic token value for tests (never a high-entropy secret literal)."""
    return "+".join(["xmuse", tag, "0" * 16])


class _FakeTokenProxyHandler(BaseHTTPRequestHandler):
    """In-process HTTP server emulating xmuse-token-proxy /internal/vault/oauth/access-token."""

    requests_seen: list[dict[str, Any]] = []
    next_status: int = 200
    next_body: dict[str, Any] = {}

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        self.__class__.requests_seen.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "body": json.loads(raw) if raw else {},
            }
        )
        payload = json.dumps(self.__class__.next_body).encode("utf-8")
        self.send_response(self.__class__.next_status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class TestXoauth2AndRedaction(unittest.TestCase):
    """XOAUTH2 SASL encoding, Vault token proxy client, fail-closed handling, and secret redaction."""

    def test_build_xoauth2_sasl_and_b64(self) -> None:
        tok = _dummy_token("oauth")
        sasl = build_xoauth2_sasl("alice@gmail.com", tok)
        self.assertEqual(sasl, f"user=alice@gmail.com\x01auth=Bearer {tok}\x01\x01".encode("utf-8"))
        b64 = build_xoauth2_b64("alice@gmail.com", tok)
        self.assertEqual(base64.b64decode(b64), sasl)

    def test_redact_secret_strips_raw_and_b64(self) -> None:
        tok = _dummy_token("redact")
        b64 = build_xoauth2_b64("alice@gmail.com", tok)
        raw_b64_tok = base64.b64encode(tok.encode("utf-8")).decode("ascii")
        text = f"err token={tok} raw_b64={raw_b64_tok} sasl={b64}"
        redacted = _redact_secret(text, (tok, b64))
        self.assertNotIn(tok, redacted)
        self.assertNotIn(raw_b64_tok, redacted)
        self.assertNotIn(b64, redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_fetch_vault_access_token_success_and_denial(self) -> None:
        server = HTTPServer(("127.0.0.1", 0), _FakeTokenProxyHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            caller_tok = _dummy_token("caller")
            access_tok = _dummy_token("access")
            _FakeTokenProxyHandler.requests_seen = []
            _FakeTokenProxyHandler.next_status = 200
            _FakeTokenProxyHandler.next_body = {
                "access_token": access_tok,
                "token_type": "Bearer",
                "expires_in": 3600,
                "email_address": "alice@gmail.com",
            }
            with patch.dict(
                os.environ,
                {"XMUSE_VAULT_CALLER_TOKEN": caller_tok},
                clear=False,
            ):
                tok = fetch_vault_access_token(
                    card_id="card-gmail-01",
                    action="gmail_imap_sync",
                    egress_proxy_url="http://xmuse-concord:18006",
                    token_proxy_url=f"http://127.0.0.1:{port}",
                )
            self.assertEqual(tok.access_token, access_tok)
            self.assertEqual(tok.expires_in, 3600)
            self.assertEqual(len(_FakeTokenProxyHandler.requests_seen), 1)
            seen = _FakeTokenProxyHandler.requests_seen[0]
            self.assertEqual(seen["path"], "/internal/vault/oauth/access-token")
            self.assertEqual(seen["authorization"], f"Bearer {caller_tok}")
            self.assertEqual(seen["body"]["card_id"], "card-gmail-01")
            self.assertEqual(seen["body"]["action"], "gmail_imap_sync")
            self.assertEqual(seen["body"]["egress_proxy_url"], "http://xmuse-concord:18006")
            self.assertEqual(seen["body"]["target_url"], "https://oauth2.googleapis.com/token")

            # 403 approval denied must fail closed and be non-retryable.
            _FakeTokenProxyHandler.next_status = 403
            _FakeTokenProxyHandler.next_body = {
                "error": "vault_approval_denied",
                "reason": "user_rejected",
                "message": f"denied for {caller_tok}",
                "retryable": False,
            }
            with patch.dict(os.environ, {"XMUSE_VAULT_CALLER_TOKEN": caller_tok}, clear=False):
                with self.assertRaises(VaultTokenError) as ctx:
                    fetch_vault_access_token(
                        card_id="card-gmail-01",
                        action="gmail_send_email",
                        token_proxy_url=f"http://127.0.0.1:{port}",
                    )
            self.assertEqual(ctx.exception.error_code, "vault_approval_denied")
            self.assertFalse(ctx.exception.retryable)
            self.assertNotIn(caller_tok, str(ctx.exception))
        finally:
            server.shutdown()
            server.server_close()

    def test_imap_and_smtp_xoauth2_auth_redacts_token_on_error(self) -> None:
        tok = _dummy_token("secret")
        b64 = build_xoauth2_b64("alice@gmail.com", tok)

        imap = MagicMock()
        imap.authenticate.side_effect = imaplib.IMAP4.error(f"NO failed with {tok} and {b64}")
        with self.assertRaises(imaplib.IMAP4.error) as imap_err:
            authenticate_imap_xoauth2(imap, "alice@gmail.com", tok)
        self.assertNotIn(tok, str(imap_err.exception))
        self.assertNotIn(b64, str(imap_err.exception))

        smtp = MagicMock()
        smtp.docmd.return_value = (535, f"5.7.8 Bad credentials {tok} {b64}".encode("utf-8"))
        with self.assertRaises(Exception) as smtp_err:
            authenticate_smtp_xoauth2(smtp, "alice@gmail.com", tok)
        self.assertNotIn(tok, str(smtp_err.exception))
        self.assertNotIn(b64, str(smtp_err.exception))


class TestEgressSlotAndConnectTunnel(unittest.TestCase):
    """Concord egress slot validation and stdlib HTTP CONNECT tunnel."""

    def test_egress_slot_validation(self) -> None:
        with patch.dict(os.environ, {"XMUSE_CONCORD_HOST": "concord.local"}, clear=False):
            self.assertEqual(resolve_egress_proxy_url(egress_slot="17890"), "http://concord.local:17890")
            self.assertEqual(resolve_egress_proxy_url(egress_slot="18006"), "http://concord.local:18006")
            self.assertEqual(resolve_egress_proxy_url(egress_slot="18010"), "http://concord.local:18010")
        self.assertEqual(
            resolve_egress_proxy_url(proxy_url="http://127.0.0.1:18008", egress_slot="99999"),
            "http://127.0.0.1:18008",
        )
        for bad in ("18005", "18011", "8080", "not-a-port"):
            with self.assertRaises(ValueError):
                resolve_egress_proxy_url(egress_slot=bad)

    def test_open_http_connect_tunnel_exchanges_connect_handshake(self) -> None:
        received: list[bytes] = []
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        proxy_port = listener.getsockname()[1]

        def serve_once() -> None:
            conn, _ = listener.accept()
            try:
                data = conn.recv(4096)
                received.append(data)
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n* OK IMAP READY\r\n")
            finally:
                conn.close()

        t = threading.Thread(target=serve_once, daemon=True)
        t.start()
        try:
            sock = open_http_connect_tunnel(f"http://127.0.0.1:{proxy_port}", "imap.gmail.com", 993, timeout=5.0)
            try:
                banner = sock.recv(64)
            finally:
                sock.close()
        finally:
            listener.close()
        t.join(timeout=2.0)

        self.assertEqual(len(received), 1)
        self.assertIn(b"CONNECT imap.gmail.com:993 HTTP/1.1\r\n", received[0])
        self.assertIn(b"Host: imap.gmail.com:993\r\n", received[0])
        # Must not have over-read the target server's greeting bytes.
        self.assertEqual(banner, b"* OK IMAP READY\r\n")


class TestEmailAdapterXoauth2AndApproval(unittest.TestCase):
    """EmailAdapter xoauth2 defaults, Vault fail-closed send/delete, and env bridge."""

    def test_check_email_requirements_and_gateway_env_xoauth2(self) -> None:
        with patch.dict(
            os.environ,
            {
                "EMAIL_AUTH_MODE": "xoauth2",
                "EMAIL_ADDRESS": "alice@gmail.com",
                "EMAIL_VAULT_CARD_ID": "card-gmail-1",
                "EMAIL_PASSWORD": "",
                "EMAIL_IMAP_HOST": "",
                "EMAIL_SMTP_HOST": "",
                "EMAIL_EGRESS_SLOT": "18007",
            },
            clear=False,
        ):
            self.assertTrue(check_email_requirements())
            cfg = GatewayConfig()
            _apply_env_overrides(cfg)
            self.assertIn(Platform.EMAIL, cfg.platforms)
            extra = cfg.platforms[Platform.EMAIL].extra
            self.assertTrue(cfg.platforms[Platform.EMAIL].enabled)
            self.assertEqual(extra["auth_mode"], "xoauth2")
            self.assertEqual(extra["vault_card_id"], "card-gmail-1")
            self.assertEqual(extra["imap_host"], "imap.gmail.com")
            self.assertEqual(extra["smtp_host"], "smtp.gmail.com")
            self.assertEqual(extra["authserv_id"], "mx.google.com")
            self.assertEqual(extra["egress_slot"], "18007")

    def test_xoauth2_defaults_and_send_approval_fail_closed(self) -> None:
        cfg = PlatformConfig(
            enabled=True,
            extra={
                "address": "alice@gmail.com",
                "auth_mode": "xoauth2",
                "vault_card_id": "card-gmail-1",
                "egress_slot": "18008",
            },
        )
        with patch.dict(os.environ, {"EMAIL_PASSWORD": "", "EMAIL_IMAP_HOST": "", "EMAIL_SMTP_HOST": ""}, clear=False):
            adapter = EmailAdapter(cfg)
        self.assertEqual(adapter._imap_host, "imap.gmail.com")
        self.assertEqual(adapter._smtp_host, "smtp.gmail.com")
        self.assertEqual(adapter._authserv_id, "mx.google.com")
        self.assertTrue(adapter._use_idle)
        self.assertEqual(adapter._egress_proxy_url, "http://xmuse-concord:18008")

        # Denied send must NOT open any SMTP connection and must return structured SendResult(success=False).
        with (
            patch(
                "plugins.platforms.email.adapter.fetch_vault_access_token",
                side_effect=VaultTokenError(
                    "approval rejected",
                    error_code="vault_approval_denied",
                    reason="user_rejected",
                    retryable=False,
                    status_code=403,
                ),
            ) as mock_fetch,
            patch.object(adapter, "_connect_smtp") as mock_connect_smtp,
        ):
            result = asyncio.run(adapter.send("bob@example.com", "hello"))
        self.assertFalse(result.success)
        self.assertIn("vault_approval_denied", result.error or "")
        mock_connect_smtp.assert_not_called()
        mock_fetch.assert_called_once()
        self.assertEqual(mock_fetch.call_args.kwargs["action"], "gmail_send_email")
        self.assertEqual(mock_fetch.call_args.kwargs["egress_proxy_url"], "http://xmuse-concord:18008")

    def test_delete_message_requires_gmail_delete_email_approval(self) -> None:
        cfg = PlatformConfig(
            enabled=True,
            extra={
                "address": "alice@gmail.com",
                "auth_mode": "xoauth2",
                "vault_card_id": "card-gmail-1",
            },
        )
        adapter = EmailAdapter(cfg)

        # Denied delete must never connect to IMAP.
        with (
            patch(
                "plugins.platforms.email.adapter.fetch_vault_access_token",
                side_effect=VaultTokenError("denied", error_code="vault_approval_denied", retryable=False),
            ) as mock_fetch,
            patch.object(adapter, "_connect_imap") as mock_connect_imap,
        ):
            denied = asyncio.run(adapter.delete_email("42"))
        self.assertFalse(denied.success)
        self.assertIn("vault_approval_denied", denied.error or "")
        mock_connect_imap.assert_not_called()
        self.assertEqual(mock_fetch.call_args.kwargs["action"], "gmail_delete_email")

        # BasePlatformAdapter.delete_message(chat_id, message_id) contract returns bool
        # and ignores non-UID Message-ID strings without touching IMAP.
        with patch.object(adapter, "_connect_imap") as mock_connect_non_uid:
            self.assertFalse(asyncio.run(adapter.delete_message(chat_id="bob@example.com", message_id="<hermes-1@gmail.com>")))
        mock_connect_non_uid.assert_not_called()

        # Approved delete calls STORE \Deleted + EXPUNGE with XOAUTH2.
        fake_imap = MagicMock()
        fake_imap.capabilities = ("IMAP4REV1", "IDLE")
        fake_imap.uid.return_value = ("OK", [b""])
        fake_imap.expunge.return_value = ("OK", [b"42"])
        tok = _dummy_token("del")
        with (
            patch(
                "plugins.platforms.email.adapter.fetch_vault_access_token",
                return_value=VaultAccessToken(access_token=tok, expires_in=3600),
            ),
            patch.object(adapter, "_connect_imap", return_value=fake_imap),
        ):
            ok = asyncio.run(adapter.delete_email("42"))
            base_ok = asyncio.run(adapter.delete_message(chat_id="bob@example.com", message_id="42"))
        self.assertTrue(ok.success)
        self.assertTrue(base_ok)
        self.assertEqual(fake_imap.authenticate.call_count, 2)
        fake_imap.uid.assert_called_with("store", "42", "+FLAGS.SILENT", r"(\Deleted)")
        self.assertEqual(fake_imap.expunge.call_count, 2)

    def test_standalone_send_xoauth2_fail_closed_and_success(self) -> None:
        pconfig = PlatformConfig(
            enabled=True,
            extra={
                "address": "alice@gmail.com",
                "auth_mode": "xoauth2",
                "vault_card_id": "card-gmail-1",
                "egress_slot": "18006",
            },
        )
        with (
            patch(
                "plugins.platforms.email.adapter.fetch_vault_access_token",
                side_effect=VaultTokenError("denied", error_code="vault_approval_denied", retryable=False),
            ),
            patch("plugins.platforms.email.adapter._open_smtp") as mock_open,
        ):
            res = asyncio.run(_standalone_send(pconfig, "bob@example.com", "hi"))
        self.assertFalse(res.get("success", False))
        self.assertIn("vault_approval_denied", res.get("error", ""))
        mock_open.assert_not_called()

        tok = _dummy_token("standalone")
        fake_smtp = MagicMock()
        fake_smtp.docmd.return_value = (235, b"2.7.0 Accepted")
        with (
            patch(
                "plugins.platforms.email.adapter.fetch_vault_access_token",
                return_value=VaultAccessToken(access_token=tok, expires_in=3600),
            ),
            patch("plugins.platforms.email.adapter._open_smtp", return_value=fake_smtp) as mock_open,
        ):
            ok = asyncio.run(_standalone_send(pconfig, "bob@example.com", "hi"))
        self.assertTrue(ok["success"])
        self.assertEqual(mock_open.call_args.kwargs.get("proxy_url"), "http://xmuse-concord:18006")
        fake_smtp.docmd.assert_called_once()
        self.assertEqual(fake_smtp.docmd.call_args.args[0], "AUTH")
        self.assertTrue(fake_smtp.docmd.call_args.args[1].startswith("XOAUTH2 "))
        fake_smtp.send_message.assert_called_once()


class TestImapIdleAndFallback(unittest.TestCase):
    """RFC 2177 IMAP IDLE EXISTS push handling, DONE teardown, and fallback to polling."""

    def _make_adapter(self) -> EmailAdapter:
        cfg = PlatformConfig(
            enabled=True,
            extra={
                "address": "alice@gmail.com",
                "auth_mode": "xoauth2",
                "vault_card_id": "card-gmail-1",
                "require_authenticated_sender": False,
                "idle_timeout": 5,
            },
        )
        return EmailAdapter(cfg)

    def test_imap_idle_wait_once_handles_exists_and_sends_done(self) -> None:
        adapter = self._make_adapter()
        adapter._running = True

        fake_imap = MagicMock()
        fake_imap._new_tag.return_value = b"A001"
        fake_imap.socket.return_value = None  # skip select.select in unit test
        fake_imap.readline.side_effect = [
            b"+ idling\r\n",
            b"* 7 EXISTS\r\n",
            b"A001 OK IDLE terminated\r\n",
        ]

        outcome = adapter._imap_idle_wait_once(fake_imap, timeout=10)
        self.assertEqual(outcome, "event")
        sent = [call.args[0] for call in fake_imap.send.call_args_list]
        self.assertEqual(sent, [b"A001 IDLE\r\n", b"DONE\r\n"])

    def test_idle_cycle_fetches_unseen_after_exists(self) -> None:
        adapter = self._make_adapter()
        adapter._running = True

        raw_msg = MIMEText("Hello via IDLE", "plain", "utf-8")
        raw_msg["From"] = "bob@example.com"
        raw_msg["Subject"] = "IDLE push"
        raw_msg["Message-ID"] = "<idle-1@example.com>"
        raw_bytes = raw_msg.as_bytes()

        fake_imap = MagicMock()
        fake_imap.capabilities = ("IMAP4REV1", "IDLE")
        fake_imap._new_tag.return_value = b"A002"
        fake_imap.socket.return_value = None
        fake_imap.readline.side_effect = [
            b"+ idling\r\n",
            b"* 1 EXISTS\r\n",
            b"A002 OK IDLE terminated\r\n",
        ]
        search_calls = {"n": 0}

        def uid_side_effect(cmd: str, *args: Any) -> tuple[str, list[Any]]:
            if cmd == "search":
                search_calls["n"] += 1
                # First drain before IDLE is empty; second search after EXISTS returns UID 99.
                return ("OK", [b""] if search_calls["n"] == 1 else [b"99"])
            if cmd == "fetch":
                return ("OK", [(b"99", raw_bytes)])
            return ("OK", [b""])

        fake_imap.uid.side_effect = uid_side_effect

        tok = _dummy_token("idle")
        with (
            patch(
                "plugins.platforms.email.adapter.fetch_vault_access_token",
                return_value=VaultAccessToken(access_token=tok, expires_in=3600),
            ),
            patch.object(adapter, "_connect_imap", return_value=fake_imap),
        ):
            messages, supports_idle = adapter._idle_cycle_blocking(lambda _c: True)

        self.assertTrue(supports_idle)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["subject"], "IDLE push")
        self.assertEqual(messages[0]["body"].strip(), "Hello via IDLE")

    def test_idle_cycle_falls_back_when_server_lacks_idle_capability(self) -> None:
        adapter = self._make_adapter()
        adapter._running = True

        fake_imap = MagicMock()
        fake_imap.capabilities = ("IMAP4REV1",)
        fake_imap.uid.return_value = ("OK", [b""])

        tok = _dummy_token("noidle")
        with (
            patch(
                "plugins.platforms.email.adapter.fetch_vault_access_token",
                return_value=VaultAccessToken(access_token=tok, expires_in=3600),
            ),
            patch.object(adapter, "_connect_imap", return_value=fake_imap),
        ):
            messages, supports_idle = adapter._idle_cycle_blocking(lambda _c: True)

        self.assertFalse(supports_idle)
        self.assertEqual(messages, [])
        fake_imap.send.assert_not_called()

    def test_xoauth2_logs_never_leak_access_token(self) -> None:
        adapter = self._make_adapter()
        tok = _dummy_token("logcheck")
        fake_smtp = MagicMock()
        fake_smtp.docmd.return_value = (535, f"auth failed {tok}".encode("utf-8"))

        with (
            patch(
                "plugins.platforms.email.adapter.fetch_vault_access_token",
                return_value=VaultAccessToken(access_token=tok, expires_in=3600),
            ),
            patch.object(adapter, "_connect_smtp", return_value=fake_smtp),
            self.assertLogs("plugins.platforms.email", level=logging.ERROR) as logs,
        ):
            result = asyncio.run(adapter.send("bob@example.com", "body"))

        self.assertFalse(result.success)
        self.assertNotIn(tok, result.error or "")
        for line in logs.output:
            self.assertNotIn(tok, line)
