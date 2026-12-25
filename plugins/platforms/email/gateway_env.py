"""Email env -> gateway config bridge (``PlatformEntry.env_overrides``)."""

from gateway.config import GatewayConfig, Platform
from gateway.platform_env import EnvCred, enable_from_env, env_extras, getenv, home_step, strip_lower

ENV_ENABLE_CREDENTIALS = (
    "EMAIL_ADDRESS",
    "EMAIL_PASSWORD",
    "EMAIL_IMAP_HOST",
    "EMAIL_SMTP_HOST",
    "EMAIL_AUTH_MODE",
    "EMAIL_VAULT_CARD_ID",
)


def _apply_xoauth2_env(config: GatewayConfig) -> None:
    """Enable Email platform in xoauth2 mode from EMAIL_ADDRESS + EMAIL_VAULT_CARD_ID without EMAIL_PASSWORD."""
    if strip_lower(getenv("EMAIL_AUTH_MODE")) != "xoauth2":
        return
    address = getenv("EMAIL_ADDRESS").strip()
    card_id = getenv("EMAIL_VAULT_CARD_ID").strip()
    if not (address and card_id):
        return
    platform_config = enable_from_env(config, Platform.EMAIL)
    extra = platform_config.extra
    extra["address"] = address
    extra["auth_mode"] = "xoauth2"
    extra["vault_card_id"] = card_id
    extra["imap_host"] = getenv("EMAIL_IMAP_HOST").strip() or "imap.gmail.com"
    extra["smtp_host"] = getenv("EMAIL_SMTP_HOST").strip() or "smtp.gmail.com"
    extra["authserv_id"] = getenv("EMAIL_AUTHSERV_ID").strip() or "mx.google.com"
    env_extras(
        extra,
        (
            ("proxy_url", "EMAIL_PROXY_URL"),
            ("egress_slot", "EMAIL_EGRESS_SLOT"),
            ("use_idle", "EMAIL_USE_IDLE"),
            ("idle_timeout", "EMAIL_IDLE_TIMEOUT"),
        ),
        strip=True,
    )


ENV_OVERRIDES = (
    EnvCred(
        Platform.EMAIL, ("EMAIL_ADDRESS", "EMAIL_PASSWORD", "EMAIL_IMAP_HOST", "EMAIL_SMTP_HOST"),
        fixed=(("address", "EMAIL_ADDRESS"), ("imap_host", "EMAIL_IMAP_HOST"), ("smtp_host", "EMAIL_SMTP_HOST")),
    ),
    _apply_xoauth2_env,
    home_step(Platform.EMAIL, "EMAIL_HOME_ADDRESS"),
)

# Authorization env names (``PlatformEntry`` fields). Core reads them from this file when the
# live entry lacks them: a user plugin overriding this platform, safe mode, the plugin disabled.
AUTHZ = {
    "allowed_users_env": "EMAIL_ALLOWED_USERS",
    "allow_all_env": "EMAIL_ALLOW_ALL_USERS",
    "allowlist_suppresses_pairing": True,
}
