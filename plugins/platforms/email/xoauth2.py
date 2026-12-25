"""XOAUTH2, Vault token-proxy client, secret redaction, and HTTP CONNECT proxy helpers for EmailAdapter."""

from __future__ import annotations

import base64
import imaplib
import json
import logging
import smtplib
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

from gateway.platforms._shared import get_scoped_secret as _get_secret

logger = logging.getLogger(__name__)

DEFAULT_TOKEN_PROXY_URL = "http://xmuse-token-proxy:8650"
DEFAULT_OAUTH_TARGET_URL = "https://oauth2.googleapis.com/token"
DEFAULT_CONCORD_HOST = "xmuse-concord"
VALID_EGRESS_SLOTS = frozenset({17890, 18006, 18007, 18008, 18009, 18010})
TOKEN_PROXY_TIMEOUT = 30.0
CONNECT_TUNNEL_TIMEOUT = 30.0


class VaultTokenError(RuntimeError):
    """Structured fail-closed error raised when Vault OAuth2 token acquisition fails."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "vault_token_error",
        reason: str = "",
        retryable: bool = False,
        status_code: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.reason = reason
        self.retryable = retryable
        self.status_code = status_code


@dataclass(frozen=True)
class VaultAccessToken:
    """Short-lived OAuth2 access token returned by xmuse-token-proxy."""

    access_token: str
    token_type: str = "Bearer"
    expires_in: int = 0
    email_address: Optional[str] = None


def build_xoauth2_sasl(email_address: str, access_token: str) -> bytes:
    """Construct standard RFC/Google XOAUTH2 SASL initial response bytes."""
    return f"user={email_address}\x01auth=Bearer {access_token}\x01\x01".encode("utf-8")


def build_xoauth2_b64(email_address: str, access_token: str) -> str:
    """Construct base64-encoded XOAUTH2 payload for SMTP AUTH XOAUTH2."""
    return base64.b64encode(build_xoauth2_sasl(email_address, access_token)).decode("ascii")


def register_vault_secret_if_available(secret: str) -> None:
    """Register secret with xmuse_vault_cards redaction registry when installed."""
    if not secret:
        return
    try:
        from xmuse_vault_cards.redaction import register_vault_secret

        register_vault_secret(secret)
    except Exception:
        # Optional XMuse runtime module; standalone hermes-agent falls back to _redact_secret.
        pass


def _redact_secret(text: Any, secrets: Iterable[Optional[str]]) -> str:
    """Replace any raw secret or its base64 XOAUTH2 form in *text* with ``[REDACTED]``."""
    out = str(text)
    for item in secrets:
        if not item:
            continue
        out = out.replace(item, "[REDACTED]")
        b64 = base64.b64encode(item.encode("utf-8")).decode("ascii")
        if b64:
            out = out.replace(b64, "[REDACTED]")
    return out


def resolve_egress_proxy_url(
    proxy_url: Optional[str] = None,
    egress_slot: Optional[Any] = None,
    concord_host: Optional[str] = None,
) -> Optional[str]:
    """Resolve explicit EMAIL_PROXY_URL or Concord EMAIL_EGRESS_SLOT to an HTTP proxy URL.

    Raises ``ValueError`` for illegal slots or unsupported proxy URL schemes/ports.
    """
    raw_proxy = str(proxy_url or "").strip()
    if raw_proxy:
        parsed = urllib.parse.urlsplit(raw_proxy)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid EMAIL_PROXY_URL: {raw_proxy!r} (expected http://host:port)")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"Invalid port in EMAIL_PROXY_URL: {raw_proxy!r}") from exc
        if port is not None and not (1 <= port <= 65535):
            raise ValueError(f"Invalid port in EMAIL_PROXY_URL: {port}")
        return raw_proxy

    raw_slot = "" if egress_slot is None else str(egress_slot).strip()
    if not raw_slot:
        return None
    try:
        slot = int(raw_slot, 10)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"Invalid EMAIL_EGRESS_SLOT {egress_slot!r}: must be 17890 or 18006..18010"
        ) from exc
    if slot not in VALID_EGRESS_SLOTS:
        raise ValueError(
            f"Invalid EMAIL_EGRESS_SLOT {slot}: must be 17890 or 18006..18010"
        )
    host = str(concord_host or _get_secret("XMUSE_CONCORD_HOST", "") or DEFAULT_CONCORD_HOST).strip()
    if not host:
        host = DEFAULT_CONCORD_HOST
    return f"http://{host}:{slot}"


def _read_caller_token() -> str:
    """Read XMUSE_VAULT_CALLER_TOKEN directly or from XMUSE_VAULT_CALLER_TOKEN_FILE."""
    direct = str(_get_secret("XMUSE_VAULT_CALLER_TOKEN", "")).strip()
    if direct:
        return direct
    token_file = str(_get_secret("XMUSE_VAULT_CALLER_TOKEN_FILE", "")).strip()
    if token_file:
        try:
            return Path(token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise VaultTokenError(
                f"Failed to read XMUSE_VAULT_CALLER_TOKEN_FILE: {exc}",
                error_code="vault_caller_token_error",
                reason="token_file_unreadable",
                retryable=False,
            ) from exc
    return ""


def fetch_vault_access_token(
    *,
    card_id: str,
    action: str,
    egress_proxy_url: Optional[str] = None,
    target_url: str = DEFAULT_OAUTH_TARGET_URL,
    is_cron: bool = False,
    token_proxy_url: Optional[str] = None,
    timeout: float = TOKEN_PROXY_TIMEOUT,
) -> VaultAccessToken:
    """Request a short-lived OAuth2 access token from xmuse-token-proxy (fail-closed)."""
    if not card_id or not card_id.strip():
        raise VaultTokenError(
            "EMAIL_VAULT_CARD_ID is required for xoauth2 authentication",
            error_code="vault_missing_card_id",
            reason="missing_card_id",
            retryable=False,
        )

    base_url = str(
        token_proxy_url or _get_secret("XMUSE_TOKEN_PROXY_URL", "") or DEFAULT_TOKEN_PROXY_URL
    ).strip().rstrip("/")
    endpoint = f"{base_url}/internal/vault/oauth/access-token"
    caller_token = _read_caller_token()

    payload = {
        "card_id": card_id.strip(),
        "action": action,
        "target_url": target_url,
        "is_cron": bool(is_cron),
        "egress_proxy_url": egress_proxy_url,
    }
    headers = {"Content-Type": "application/json"}
    if caller_token:
        headers["Authorization"] = f"Bearer {caller_token}"

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    # Bypass ambient HTTP_PROXY when calling the internal token proxy service directly.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    secrets_to_redact = [caller_token]
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace")
            status = getattr(resp, "status", 200)
    except urllib.error.HTTPError as exc:
        raw_err = ""
        try:
            raw_err = exc.read().decode("utf-8", errors="replace")
        except Exception:
            raw_err = str(exc)
        err_code = "vault_approval_denied" if exc.code == 403 else f"vault_http_{exc.code}"
        reason = ""
        message = f"Vault token proxy rejected {action} (HTTP {exc.code})"
        retryable = False
        try:
            parsed = json.loads(raw_err) if raw_err else {}
            if isinstance(parsed, dict):
                err_code = str(parsed.get("error") or err_code)
                reason = str(parsed.get("reason") or "")
                if parsed.get("message"):
                    message = str(parsed["message"])
                elif reason:
                    message = f"{err_code}: {reason}"
                retryable = bool(parsed.get("retryable", False))
        except ValueError:
            pass
        raise VaultTokenError(
            _redact_secret(message, secrets_to_redact),
            error_code=err_code,
            reason=reason,
            retryable=retryable,
            status_code=exc.code,
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise VaultTokenError(
            _redact_secret(f"Vault token proxy unreachable for {action}: {exc}", secrets_to_redact),
            error_code="vault_proxy_unreachable",
            reason=type(exc).__name__,
            retryable=False,
        ) from None

    if status != 200:
        raise VaultTokenError(
            f"Vault token proxy returned unexpected status {status} for {action}",
            error_code=f"vault_http_{status}",
            retryable=False,
            status_code=status,
        )

    try:
        body = json.loads(raw_body)
    except ValueError as exc:
        raise VaultTokenError(
            "Vault token proxy returned invalid JSON",
            error_code="vault_invalid_response",
            retryable=False,
        ) from exc

    access_token = str(body.get("access_token") or "").strip() if isinstance(body, dict) else ""
    if not access_token:
        raise VaultTokenError(
            "Vault token proxy response missing access_token",
            error_code="vault_empty_token",
            retryable=False,
        )

    register_vault_secret_if_available(access_token)
    expires_in_raw = body.get("expires_in", 0)
    try:
        expires_in = int(expires_in_raw)
    except (TypeError, ValueError):
        expires_in = 0
    email_addr = body.get("email_address")
    return VaultAccessToken(
        access_token=access_token,
        token_type=str(body.get("token_type") or "Bearer"),
        expires_in=expires_in,
        email_address=str(email_addr).strip() if email_addr else None,
    )


def open_http_connect_tunnel(
    proxy_url: str,
    target_host: str,
    target_port: int,
    *,
    timeout: float = CONNECT_TUNNEL_TIMEOUT,
    source_address: Any = None,
) -> socket.socket:
    """Open a TCP socket to *target_host*:*target_port* through an HTTP CONNECT proxy (stdlib only)."""
    parsed = urllib.parse.urlsplit(proxy_url)
    proxy_host = parsed.hostname
    if not proxy_host:
        raise ValueError(f"Invalid proxy URL (missing host): {proxy_url!r}")
    proxy_port = parsed.port or (443 if parsed.scheme == "https" else 80)

    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout, source_address=source_address)
    try:
        if parsed.scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=proxy_host)
        authority = f"[{target_host}]:{target_port}" if ":" in target_host else f"{target_host}:{target_port}"
        lines = [
            f"CONNECT {authority} HTTP/1.1",
            f"Host: {authority}",
            "Proxy-Connection: Keep-Alive",
        ]
        if parsed.username is not None:
            user = urllib.parse.unquote(parsed.username)
            pwd = urllib.parse.unquote(parsed.password or "")
            creds = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
            lines.append(f"Proxy-Authorization: Basic {creds}")
        req_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        sock.sendall(req_bytes)

        # Read until end of HTTP response headers without over-reading target protocol bytes.
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(1)
            if not chunk:
                raise OSError(f"HTTP CONNECT tunnel closed prematurely by proxy {proxy_host}:{proxy_port}")
            buf.extend(chunk)
            if len(buf) > 16384:
                raise OSError("HTTP CONNECT proxy response headers exceeded 16 KiB")

        status_line = buf.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or not parts[1].isdigit() or not (200 <= int(parts[1]) < 300):
            raise OSError(f"HTTP CONNECT to {authority} via {proxy_host}:{proxy_port} failed: {status_line}")
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


class ProxiedIMAP4(imaplib.IMAP4):
    """IMAP4 client routed through an HTTP CONNECT tunnel."""

    def __init__(self, host: str, port: int, *, proxy_url: str, timeout: Optional[float] = None) -> None:
        self._proxy_url = proxy_url
        super().__init__(host, port, timeout=timeout)

    def _create_socket(self, timeout):  # type: ignore[override]
        eff_timeout = CONNECT_TUNNEL_TIMEOUT if timeout is None else timeout
        return open_http_connect_tunnel(self._proxy_url, self.host, self.port, timeout=eff_timeout)


class ProxiedIMAP4_SSL(imaplib.IMAP4_SSL):
    """IMAP4_SSL client routed through an HTTP CONNECT tunnel, then wrapped in TLS."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        proxy_url: str,
        ssl_context: Optional[ssl.SSLContext] = None,
        timeout: Optional[float] = None,
    ) -> None:
        self._proxy_url = proxy_url
        super().__init__(host, port, ssl_context=ssl_context, timeout=timeout)

    def _create_socket(self, timeout):  # type: ignore[override]
        eff_timeout = CONNECT_TUNNEL_TIMEOUT if timeout is None else timeout
        raw_sock = open_http_connect_tunnel(self._proxy_url, self.host, self.port, timeout=eff_timeout)
        try:
            return self.ssl_context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


class ProxiedSMTP(smtplib.SMTP):
    """SMTP client routed through an HTTP CONNECT tunnel."""

    def __init__(self, host: str, port: int, *, proxy_url: str, timeout: float = CONNECT_TUNNEL_TIMEOUT, **kwargs: Any) -> None:
        self._proxy_url = proxy_url
        super().__init__(host, port, timeout=timeout, **kwargs)

    def _get_socket(self, host, port, timeout):  # type: ignore[override]
        eff_timeout = CONNECT_TUNNEL_TIMEOUT if timeout is None else timeout
        return open_http_connect_tunnel(
            self._proxy_url,
            host,
            port,
            timeout=eff_timeout,
            source_address=self.source_address,
        )


class ProxiedSMTP_SSL(smtplib.SMTP_SSL):
    """SMTP_SSL client routed through an HTTP CONNECT tunnel, then wrapped in TLS."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        proxy_url: str,
        context: Optional[ssl.SSLContext] = None,
        timeout: float = CONNECT_TUNNEL_TIMEOUT,
        **kwargs: Any,
    ) -> None:
        self._proxy_url = proxy_url
        super().__init__(host, port, context=context, timeout=timeout, **kwargs)

    def _get_socket(self, host, port, timeout):  # type: ignore[override]
        eff_timeout = CONNECT_TUNNEL_TIMEOUT if timeout is None else timeout
        raw_sock = open_http_connect_tunnel(
            self._proxy_url,
            host,
            port,
            timeout=eff_timeout,
            source_address=self.source_address,
        )
        try:
            return self.context.wrap_socket(raw_sock, server_hostname=getattr(self, "_host", host))
        except Exception:
            raw_sock.close()
            raise


def authenticate_imap_xoauth2(imap: imaplib.IMAP4, email_address: str, access_token: str) -> None:
    """Authenticate an IMAP connection with XOAUTH2; never leak token/payload on error."""
    sasl = build_xoauth2_sasl(email_address, access_token)
    b64 = base64.b64encode(sasl).decode("ascii")
    try:
        imap.authenticate("XOAUTH2", lambda _: sasl)
    except Exception as exc:
        safe = _redact_secret(exc, (access_token, b64))
        raise imaplib.IMAP4.error(f"IMAP XOAUTH2 authentication failed: {safe}") from None


def authenticate_smtp_xoauth2(smtp: smtplib.SMTP, email_address: str, access_token: str) -> None:
    """Authenticate an SMTP connection with XOAUTH2; never leak token/payload on error."""
    b64 = build_xoauth2_b64(email_address, access_token)
    try:
        smtp.ehlo_or_helo_if_needed()
        code, resp = smtp.docmd("AUTH", f"XOAUTH2 {b64}")
    except Exception as exc:
        safe = _redact_secret(exc, (access_token, b64))
        raise smtplib.SMTPAuthenticationError(535, safe.encode("utf-8")) from None
    if code != 235:
        resp_text = resp.decode("utf-8", errors="replace") if isinstance(resp, (bytes, bytearray)) else str(resp)
        safe = _redact_secret(resp_text, (access_token, b64))
        raise smtplib.SMTPAuthenticationError(code, safe.encode("utf-8"))
