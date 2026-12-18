import re
from typing import Optional
from urllib.parse import urljoin, urlsplit, urlunsplit

from .models import RawUserInfo, UserInfo

TENANT_NAME_PLACEHOLDER = "{tenant_name}"
TENANT_PLACEHOLDER_PATTERN = re.compile(r"\{tenant_name\}")
LEADING_TENANT_PLACEHOLDER_PATTERN = re.compile(r"^https?://\{tenant_name\}\.")
TENANT_PLACEHOLDER_MSG = '"{tenant_name}" placeholder'
DEFAULT_LOGIN_ENDPOINT = "/api/auth/login"

# Browsers strip leading/trailing C0 control characters and spaces from URLs, and remove ASCII tabs and newlines
# anywhere in them. They also treat backslashes as forward slashes for http(s) URLs.
_URL_LEADING_TRAILING_STRIP = "".join(chr(c) for c in range(0x21))
_URL_TAB_OR_NEWLINE_PATTERN = re.compile(r"[\t\n\r]")

# A single DNS label: letters, digits, and hyphens, 1-63 characters, not starting or ending with a hyphen.
# A-Z and a-z are listed instead of using re.IGNORECASE, which lets some non-ASCII letters (e.g. the Kelvin sign)
# match [a-z]. Both patterns are tested with fullmatch(), since "$" also matches before a trailing newline.
_DNS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_TENANT_NAME_PATTERN = re.compile(_DNS_LABEL)
_DOMAIN_NAME_PATTERN = re.compile(rf"(?:{_DNS_LABEL}\.)+{_DNS_LABEL}")


def to_safe_tenant_name(value: Optional[str]) -> str:
    """
    Returns the tenant name when it's a single DNS label, otherwise an empty string. A tenant name is used to build
    the host of Wristband URLs (e.g. https://{tenant_name}-{vanity_domain}), so anything else (e.g. "evil.com#")
    could send the user to a different site.

    Args:
        value: The tenant name to check.

    Returns:
        The tenant name, or an empty string if it isn't a valid DNS label.
    """
    return value if value and _TENANT_NAME_PATTERN.fullmatch(value) else ""


def to_safe_domain_name(value: Optional[str]) -> str:
    """
    Returns the domain name when it's made up of two or more valid DNS labels, otherwise an empty string. Values with
    a port, path, query, fragment, or user info are rejected.

    Args:
        value: The domain name to check.

    Returns:
        The domain name, or an empty string if it isn't a valid domain name.
    """
    return value if value and _DOMAIN_NAME_PATTERN.fullmatch(value) else ""


def map_userinfo_claims(raw: RawUserInfo) -> UserInfo:
    """
    Maps a RawUserInfo (OIDC claim names) to UserInfo (User entity field names).

    Args:
        raw: RawUserInfo object with OIDC claim names

    Returns:
        UserInfo object with User entity field names
    """
    return UserInfo(
        user_id=raw.sub,
        tenant_id=raw.tnt_id,
        application_id=raw.app_id,
        identity_provider_name=raw.idp_name,
        full_name=raw.name,
        given_name=raw.given_name,
        family_name=raw.family_name,
        middle_name=raw.middle_name,
        nickname=raw.nickname,
        display_name=raw.preferred_username,
        picture_url=raw.picture,
        email=raw.email,
        email_verified=raw.email_verified,
        gender=raw.gender,
        birthdate=raw.birthdate,
        time_zone=raw.zoneinfo,
        locale=raw.locale,
        phone_number=raw.phone_number,
        phone_number_verified=raw.phone_number_verified,
        updated_at=raw.updated_at,
        roles=raw.roles,
        custom_claims=raw.custom_claims,
    )


def derive_fallback_login_url(login_url: Optional[str]) -> str:
    """
    Derives the fallback login URL from a login URL that uses the {tenant_name} placeholder.

    The placeholder must be the leftmost part of the hostname, e.g. https://{tenant_name}.example.com/auth/login.
    The fallback login URL is the login URL with the placeholder removed, e.g. https://example.com/auth/login.

    Args:
        login_url: The application's login URL.

    Returns:
        The derived fallback login URL, or an empty string when the login URL has no placeholder.
    """
    if not login_url or not TENANT_PLACEHOLDER_PATTERN.search(login_url):
        return ""
    return login_url.replace(f"{TENANT_NAME_PLACEHOLDER}.", "", 1)


def extract_login_path(login_url: str) -> str:
    """
    Extracts the path from the application's login URL, for redirecting unauthenticated requests to the Login
    Endpoint on the same host the request came in on (e.g. a tenant subdomain). Any {tenant_name} placeholder is
    removed first, so it never ends up in the redirect.

    Args:
        login_url: The application's login URL.

    Returns:
        The login URL's path (e.g. /auth/login), or the default Login Endpoint path when the URL can't be parsed.

    Raises:
        TypeError: If the login URL is empty.
    """
    if not login_url or not login_url.strip():
        raise TypeError("Must provide a valid login URL")

    try:
        parsed_url = urlsplit(login_url.replace(f"{TENANT_NAME_PLACEHOLDER}.", ""))
    except ValueError:
        # Fall back to the default Login Endpoint path in the event a parse error occurs.
        return DEFAULT_LOGIN_ENDPOINT

    if not parsed_url.scheme or not parsed_url.netloc:
        return DEFAULT_LOGIN_ENDPOINT
    return parsed_url.path or "/"


def derive_tenant_root_domain(login_url: Optional[str]) -> str:
    """
    Derives the root domain used for parsing tenant subdomains from a login URL that uses the {tenant_name}
    placeholder. The root domain is the hostname with the placeholder removed, without any port.

    Args:
        login_url: The application's login URL.

    Returns:
        The derived root domain (e.g. example.com), or an empty string when the login URL has no placeholder.
    """
    fallback_login_url = derive_fallback_login_url(login_url)
    return (urlsplit(fallback_login_url).hostname or "") if fallback_login_url else ""


def is_tenant_placeholder_position_valid(url: str) -> bool:
    """
    Checks that a URL containing the {tenant_name} placeholder has it exactly once, as the leftmost part of the
    hostname. URLs without the placeholder are always considered valid.

    Args:
        url: The URL to check.

    Returns:
        True if the placeholder is absent or correctly positioned.
    """
    if not TENANT_PLACEHOLDER_PATTERN.search(url):
        return True

    # Removing the leading placeholder should leave no other {tenant_name} anywhere in the URL.
    return bool(LEADING_TENANT_PLACEHOLDER_PATTERN.search(url)) and not TENANT_PLACEHOLDER_PATTERN.search(
        url.replace(f"{TENANT_NAME_PLACEHOLDER}.", "", 1)
    )


def validate_return_url(
    return_url: Optional[str],
    request_scheme: str,
    request_host: str,
    tenant_name: str,
    application_authorization_requests_enabled: bool,
    parse_tenant_from_root_domain: Optional[str] = None,
) -> Optional[str]:
    """
    Validates a user-supplied return URL to prevent open redirects. Without this, an attacker could craft a login
    link with return_url=https://evil.com so that a legitimate login ends with the user being sent to a site they
    don't control.

    Args:
        return_url: The return URL from the login state cookie.
        request_scheme: The scheme of the current request (e.g. "https").
        request_host: The host of the current request, including any port (e.g. "acme.example.com:8000").
        tenant_name: The resolved tenant name for the current callback request.
        application_authorization_requests_enabled: Whether app-level authorization requests are enabled.
        parse_tenant_from_root_domain: The root domain when tenant subdomains are in use, otherwise empty.

    Returns:
        The validated return URL, or None if it is missing, malformed, or points to a host that isn't allowed.
    """
    # Safety check: should never happen.
    if not tenant_name:
        raise ValueError("Tenant name is required to validate return_url")

    # Return URL is optional during login
    if not return_url:
        return None

    try:
        # Normalize the URL the same way a browser would before redirecting to it, so that tricks like
        # "/\\evil.com" or "/\t/evil.com" are checked against the real redirect target.
        normalized_url = _URL_TAB_OR_NEWLINE_PATTERN.sub("", return_url.strip(_URL_LEADING_TRAILING_STRIP))
        normalized_url = normalized_url.replace("\\", "/")

        # Resolve against the current request's origin so relative paths like "/settings" land on the
        # user's current host. Absolute URLs ignore the base.
        url = urlsplit(urljoin(f"{request_scheme}://{request_host}", normalized_url))
        url.port  # Raises ValueError for an invalid port
        url_hostname = url.hostname or ""
        request_hostname = (urlsplit(f"//{request_host}").hostname or "").lower()
        root_domain = (parse_tenant_from_root_domain or "").lower()

        # Only allow redirects to the root domain or the exact host that served this request, over the same
        # protocol. Anything else is treated as untrusted and discarded. The protocol check blocks downgrades
        # like https -> http.
        if url.scheme != request_scheme.lower() or not url_hostname:
            return None
        if url_hostname != request_hostname and (not root_domain or url_hostname != root_domain):
            return None

        if root_domain and application_authorization_requests_enabled and url_hostname == root_domain:
            # The return URL points at the bare root domain, but the app expects tenant subdomains. Prepend the
            # resolved tenant so the user lands on their tenant's host (e.g. myapp.com -> acme.myapp.com).
            # Path, query, fragment, and port are preserved.
            port = f":{url.port}" if url.port else ""
            return urlunsplit(url._replace(netloc=f"{tenant_name}.{url_hostname}{port}"))

        # Allowed host and no tenant rewrite needed. Return the URL unchanged unless normalization changed it,
        # in which case return the normalized absolute URL so the browser lands exactly where we validated.
        return return_url if normalized_url == return_url else urlunsplit(url)
    except ValueError:
        # urlsplit() raises on malformed input (e.g. an invalid port). Treat anything unparseable as unsafe.
        return None
