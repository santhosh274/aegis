import pytest
from plugins.web.dvwa_session import DvwaSession, parse_security_level

def test_parse_security_level_tolerates_tags():
    assert parse_security_level("<b>Security Level:</b> low<br />") == "low"
    assert parse_security_level("nothing here") is None

def test_set_security_rejects_unknown_level():
    with pytest.raises(ValueError):
        DvwaSession("http://127.0.0.1/dvwa/").set_security("banana")
