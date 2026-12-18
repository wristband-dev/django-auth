from typing import Optional
from urllib.parse import parse_qs, urlparse

import pytest
from django.http import HttpRequest, HttpResponse
from django.test import RequestFactory

from tests.utilities import test_login_state_secret
from wristband.django_auth.auth import WristbandAuth
from wristband.django_auth.models import AuthConfig, LoginConfig

VANITY_DOMAIN = "auth.example.com"

factory = RequestFactory()


def create_auth(application_authorization_requests_enabled: bool) -> WristbandAuth:
    return WristbandAuth(
        AuthConfig(
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=test_login_state_secret,
            login_url="https://app.example.com/auth/login",
            redirect_uri="https://app.example.com/auth/callback",
            wristband_application_vanity_domain=VANITY_DOMAIN,
            application_authorization_requests_enabled=application_authorization_requests_enabled,
            auto_configure_enabled=False,
        )
    )


def make_request(query: Optional[dict] = None) -> HttpRequest:
    return factory.get("/auth/login", data=query or {}, HTTP_HOST="app.example.com", secure=True)


def return_url_of_length(length: int) -> str:
    prefix = "https://app.example.com/settings?q="
    return prefix + "a" * (length - len(prefix))


def stored_return_url(auth: WristbandAuth, response: HttpResponse) -> Optional[str]:
    cookies = [cookie for name, cookie in response.cookies.items() if name.startswith("login#")]
    assert len(cookies) == 1
    login_state = auth._decrypt_login_state(cookies[0].value)
    assert login_state is not None
    return login_state.return_url


def tenant_discovery_state(response: HttpResponse) -> Optional[str]:
    location = urlparse(response["Location"])
    assert location.hostname == VANITY_DOMAIN and location.path == "/login"
    return parse_qs(location.query).get("state", [None])[0]


class TestReturnUrlLength:
    """The return URL has no length limit, except in the 512-character Tenant Discovery Page state parameter."""

    @pytest.mark.parametrize("length", [451, 600, 2000])
    def test_tenant_level_login_stores_long_return_url_in_login_state_cookie(self, length: int) -> None:
        auth = create_auth(application_authorization_requests_enabled=False)
        return_url = return_url_of_length(length)

        response = auth.login(make_request({"tenant_name": "customer01", "return_url": return_url}))

        assert stored_return_url(auth, response) == return_url

    def test_login_config_return_url_is_stored_at_any_length(self) -> None:
        auth = create_auth(application_authorization_requests_enabled=False)
        return_url = return_url_of_length(600)

        response = auth.login(make_request({"tenant_name": "customer01"}), LoginConfig(return_url=return_url))

        assert stored_return_url(auth, response) == return_url

    def test_app_level_authorize_stores_long_return_url_in_login_state_cookie(self) -> None:
        auth = create_auth(application_authorization_requests_enabled=True)
        return_url = return_url_of_length(600)

        response = auth.login(make_request({"return_url": return_url}))

        assert urlparse(response["Location"]).path == "/api/v1/oauth2/authorize"
        assert stored_return_url(auth, response) == return_url

    def test_tenant_discovery_page_keeps_512_character_return_url(self) -> None:
        auth = create_auth(application_authorization_requests_enabled=False)
        return_url = return_url_of_length(512)

        response = auth.login(make_request({"return_url": return_url}))

        assert tenant_discovery_state(response) == return_url

    def test_tenant_discovery_page_drops_return_url_over_512_characters(self) -> None:
        auth = create_auth(application_authorization_requests_enabled=False)

        response = auth.login(make_request({"return_url": return_url_of_length(513)}))

        assert response["Location"] == f"https://{VANITY_DOMAIN}/login?client_id=test_client_id"

    def test_tenant_discovery_page_checks_raw_length_before_url_encoding(self) -> None:
        """Wristband validates the decoded state value, so URL encoding doesn't count toward the limit."""
        auth = create_auth(application_authorization_requests_enabled=False)
        return_url = "https://app.example.com/search?q=" + "/" * 400  # 433 raw characters, 1,233 encoded

        response = auth.login(make_request({"return_url": return_url}))

        assert len(response["Location"]) > 1200
        assert tenant_discovery_state(response) == return_url

    def test_tenant_discovery_page_fully_encodes_return_url(self) -> None:
        auth = create_auth(application_authorization_requests_enabled=False)

        response = auth.login(make_request({"return_url": "https://app.example.com/a b?c=d&e=f#g"}))

        assert response["Location"] == (
            f"https://{VANITY_DOMAIN}/login?client_id=test_client_id"
            "&state=https%3A%2F%2Fapp.example.com%2Fa%20b%3Fc%3Dd%26e%3Df%23g"
        )
