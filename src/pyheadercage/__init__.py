"""Zero-dependency HTTP header validation and response-splitting firewall."""

from .content_disposition import content_disposition, content_disposition_header, encode_rfc5987_value
from .cookies import build_set_cookie, parse_set_cookie, validate_cookie_name, validate_cookie_value, validate_set_cookie
from .errors import AuditFinding, AuditReport, HeaderCageError
from .link import build_link_value, link_header, parse_link_value, validate_link_uri, validate_link_value
from .proxy import (
    FORWARDED_EXACT_HEADERS,
    HOP_BY_HOP_HEADERS,
    assert_no_forwarded_headers,
    connection_nominated_headers,
    find_forwarded_headers,
    is_forwarding_header,
    is_hop_by_hop_header,
    strip_untrusted_headers,
)
from .security import (
    PRESETS,
    SecurityHeaderConfigError,
    audit_security_headers,
    build_security_headers,
)
from .validation import (
    BIDI_CODEPOINTS,
    TOKEN_CHARS,
    ZERO_WIDTH_CODEPOINTS,
    has_forbidden_unicode,
    is_valid_header_name,
    is_valid_header_value,
    validate_header,
    validate_header_name,
    validate_header_value,
    validate_headers,
)
from .vary import build_vary, parse_vary, validate_vary

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "HeaderCageError",
    "AuditFinding",
    "AuditReport",
    "validate_header",
    "validate_headers",
    "validate_header_name",
    "validate_header_value",
    "is_valid_header_name",
    "is_valid_header_value",
    "has_forbidden_unicode",
    "TOKEN_CHARS",
    "BIDI_CODEPOINTS",
    "ZERO_WIDTH_CODEPOINTS",
    "PRESETS",
    "SecurityHeaderConfigError",
    "build_security_headers",
    "audit_security_headers",
    "content_disposition",
    "content_disposition_header",
    "encode_rfc5987_value",
    "build_set_cookie",
    "parse_set_cookie",
    "validate_set_cookie",
    "validate_cookie_name",
    "validate_cookie_value",
    "build_vary",
    "parse_vary",
    "validate_vary",
    "build_link_value",
    "parse_link_value",
    "validate_link_value",
    "validate_link_uri",
    "link_header",
    "HOP_BY_HOP_HEADERS",
    "FORWARDED_EXACT_HEADERS",
    "is_hop_by_hop_header",
    "is_forwarding_header",
    "connection_nominated_headers",
    "strip_untrusted_headers",
    "find_forwarded_headers",
    "assert_no_forwarded_headers",
]
