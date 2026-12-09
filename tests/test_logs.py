import io
import json
import logging

import pytest

from redloom.logs import REDACTED, clear_secrets, redact, register_secret, setup_logging


@pytest.fixture(autouse=True)
def _clean_secrets():
    clear_secrets()
    yield
    clear_secrets()


def test_json_format_with_extra_fields():
    buf = io.StringIO()
    setup_logging("DEBUG", "json", stream=buf)
    logging.getLogger("redloom.test").info("hello %s", "world", extra={"flow_id": 7})
    record = json.loads(buf.getvalue().strip())
    assert record["msg"] == "hello world"
    assert record["level"] == "INFO"
    assert record["logger"] == "redloom.test"
    assert record["flow_id"] == 7
    assert "ts" in record


def test_text_format_and_level_filtering():
    buf = io.StringIO()
    setup_logging("WARNING", "text", stream=buf)
    log = logging.getLogger("redloom.test")
    log.info("hidden")
    log.warning("shown")
    out = buf.getvalue()
    assert "shown" in out
    assert "hidden" not in out


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_registered_secrets_are_redacted(fmt):
    secret = "sk-test-0123456789abcdef"  # synthetic value, not a real key
    register_secret(secret)
    buf = io.StringIO()
    setup_logging("INFO", fmt, stream=buf)
    logging.getLogger("redloom.test").info("key=%s", secret, extra={"header": f"Bearer {secret}"})
    out = buf.getvalue()
    assert secret not in out
    assert REDACTED in out


def test_short_values_are_not_registered():
    register_secret("abc")
    assert redact("abc abc") == "abc abc"


def test_setup_is_idempotent():
    buf = io.StringIO()
    setup_logging("INFO", "text", stream=buf)
    setup_logging("INFO", "text", stream=buf)
    logging.getLogger("redloom.test").info("once")
    assert buf.getvalue().count("once") == 1
