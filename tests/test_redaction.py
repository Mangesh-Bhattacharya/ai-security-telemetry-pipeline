from __future__ import annotations

from src.security.redaction import RedactionEngine


def test_redacts_email():
    engine = RedactionEngine(use_presidio=False)
    result = engine.redact_text("contact me at jane.doe@example.com please")
    assert "jane.doe@example.com" not in result.text
    assert "EMAIL" in result.found


def test_redacts_ssn():
    engine = RedactionEngine(use_presidio=False)
    result = engine.redact_text("SSN on file: 123-45-6789")
    assert "123-45-6789" not in result.text
    assert "SSN" in result.found


def test_redacts_aws_access_key():
    engine = RedactionEngine(use_presidio=False)
    result = engine.redact_text("key=AKIAABCDEFGHIJKLMNOP is live")
    assert "AKIAABCDEFGHIJKLMNOP" not in result.text
    assert "AWS_ACCESS_KEY" in result.found


def test_redacts_anthropic_key():
    engine = RedactionEngine(use_presidio=False)
    text = "Authorization: Bearer sk-ant-abcdefghijklmnopqrstuvwxyz012345"
    result = engine.redact_text(text)
    assert "sk-ant-abcdefghijklmnopqrstuvwxyz012345" not in result.text
    assert "ANTHROPIC_API_KEY" in result.found


def test_no_false_positive_on_clean_text():
    engine = RedactionEngine(use_presidio=False)
    result = engine.redact_text("The weather today is sunny with a light breeze.")
    assert result.was_redacted is False
    assert result.text == "The weather today is sunny with a light breeze."


def test_redact_text_handles_empty_string():
    engine = RedactionEngine(use_presidio=False)
    result = engine.redact_text("")
    assert result.text == ""
    assert result.found == []


def test_redact_record_fields_only_touches_string_fields():
    engine = RedactionEngine(use_presidio=False)
    record = {"prompt": "email me at a@b.com", "count": 5}
    sanitized, found = engine.redact_record_fields(record, ["prompt", "count"])
    assert sanitized["count"] == 5
    assert "a@b.com" not in sanitized["prompt"]
    assert "EMAIL" in found


# Synthetic tokens are built by concatenation so secret scanners do not
# flag these fixtures as real leaked credentials.
def test_redacts_github_fine_grained_token():
    engine = RedactionEngine(use_presidio=False)
    token = "github_pat_" + "11ABCDEFG0" + "aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789"
    result = engine.redact_text(f"token {token} end")
    assert token not in result.text
    assert "GITHUB_TOKEN" in result.found


def test_redacts_openai_scoped_keys():
    engine = RedactionEngine(use_presidio=False)
    for scope in ("proj", "svcacct", "admin"):
        token = f"sk-{scope}-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCd"
        result = engine.redact_text(f"key {token} end")
        assert token not in result.text
        assert "OPENAI_API_KEY" in result.found


def test_anthropic_key_not_mislabelled_as_openai():
    engine = RedactionEngine(use_presidio=False)
    token = "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    result = engine.redact_text(f"key {token} end")
    assert token not in result.text
    assert "ANTHROPIC_API_KEY" in result.found
    assert "OPENAI_API_KEY" not in result.found


def test_redacts_aws_temporary_access_key():
    engine = RedactionEngine(use_presidio=False)
    token = "ASIA" + "IOSFODNN7EXAMPLE"
    result = engine.redact_text(f"key {token} end")
    assert token not in result.text
    assert "AWS_ACCESS_KEY" in result.found


def test_redacts_bare_jwt():
    engine = RedactionEngine(use_presidio=False)
    token = (
        "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    result = engine.redact_text(f"session {token} end")
    assert token not in result.text
    assert "JWT" in result.found


def test_redacts_google_api_key():
    engine = RedactionEngine(use_presidio=False)
    token = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
    result = engine.redact_text(f"key {token} end")
    assert token not in result.text
    assert "GOOGLE_API_KEY" in result.found


def test_redacts_stripe_secret_and_webhook_keys():
    engine = RedactionEngine(use_presidio=False)
    secret = "sk_" + "live_51H7exampleKEYabcdefghijklmnop"
    webhook = "whsec_" + "abcdefghijklmnopqrstuvwxyz012345"
    result = engine.redact_text(f"{secret} {webhook}")
    assert secret not in result.text
    assert webhook not in result.text
    assert "STRIPE_SECRET_KEY" in result.found
    assert "STRIPE_WEBHOOK_SECRET" in result.found


def test_redacts_gitlab_token():
    engine = RedactionEngine(use_presidio=False)
    token = "glpat-" + "AbCdEfGhIjKlMnOpQrSt"
    result = engine.redact_text(f"token {token} end")
    assert token not in result.text
    assert "GITLAB_TOKEN" in result.found


def test_redacts_npm_token():
    engine = RedactionEngine(use_presidio=False)
    token = "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    result = engine.redact_text(f"token {token} end")
    assert token not in result.text
    assert "NPM_TOKEN" in result.found


def test_redacts_huggingface_token():
    engine = RedactionEngine(use_presidio=False)
    token = "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz01234567"
    result = engine.redact_text(f"token {token} end")
    assert token not in result.text
    assert "HUGGINGFACE_TOKEN" in result.found


def test_redacts_sendgrid_api_key():
    engine = RedactionEngine(use_presidio=False)
    token = "SG." + "AbCdEfGhIjKlMnOpQrStUv" + "." + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE"
    result = engine.redact_text(f"key {token} end")
    assert token not in result.text
    assert "SENDGRID_API_KEY" in result.found


def test_redacts_shopify_tokens():
    engine = RedactionEngine(use_presidio=False)
    for prefix in ("shpat", "shpca", "shppa", "shpss"):
        token = f"{prefix}_" + "0123456789abcdef0123456789abcdef"
        result = engine.redact_text(f"token {token} end")
        assert token not in result.text
        assert "SHOPIFY_TOKEN" in result.found


def test_redacts_slack_app_token():
    engine = RedactionEngine(use_presidio=False)
    token = "xapp-1-" + "A0123ABCDEF-1234567890123-abcdef"
    result = engine.redact_text(f"token {token} end")
    assert token not in result.text
    assert "SLACK_APP_TOKEN" in result.found


def test_redacts_slack_webhook_url():
    engine = RedactionEngine(use_presidio=False)
    token = (
        "https://hooks.slack.com/services/T0123ABCDEF/B0123ABCDEF/"
        + "AbCdEfGhIjKlMnOpQrStUvWx"
    )
    result = engine.redact_text(f"webhook {token} end")
    assert token not in result.text
    assert "SLACK_WEBHOOK_URL" in result.found


def test_redacts_pypi_token():
    engine = RedactionEngine(use_presidio=False)
    token = "pypi-" + "AgEIcHlwaS5vcmcCJDYxYjA3ZjhmLWZhZjAtNGQwZC04YjZmLTAxMjM0NTY3ODlhYg"
    result = engine.redact_text(f"token {token} end")
    assert token not in result.text
    assert "PYPI_TOKEN" in result.found


def test_short_lookalikes_not_redacted():
    engine = RedactionEngine(use_presidio=False)
    text = (
        "npm_install glpat-short sk_live_short AIzaShort whsec_tiny "
        "hf_short SG.short.short shpat_short xapp-1-short pypi-short"
    )
    result = engine.redact_text(text)
    assert result.text == text
    assert result.found == []
