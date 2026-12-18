from typing import Optional
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pytest
from django.http import HttpRequest
from django.test import RequestFactory

from tests.utilities import resolve_test_redirect_url, test_login_state_secret
from wristband.django_auth.auth import WristbandAuth
from wristband.django_auth.exceptions import WristbandError
from wristband.django_auth.models import AuthConfig, LoginConfig, LogoutConfig

VANITY_DOMAIN = "yourapp-yourcompany.us.wristband.dev"
APP_LEVEL_LOGIN_URL = f"https://{VANITY_DOMAIN}/login?client_id=test_client_id"

# Values that aren't a single DNS label. Each one would change the host of a URL like https://{tenant_name}-{vanity}.
UNSAFE_TENANT_NAMES = [
    "evil.com#",
    "evil.com",
    "evil.com/",
    "evil.com?",
    "user@evil.com",
    "evil.com:443",
    "-customer01",
    "customer01-",
    "customer01\n",
    "customer 01",
    "a" * 64,
    "K",  # Kelvin sign, which matches [a-z] under re.IGNORECASE
]

UNSAFE_DOMAIN_NAMES = [
    "evil.com#",
    "evil.com/path",
    "evil.com:443",
    "user@evil.com",
    "localhost",
    ".evil.com",
    "evil.com.",
    "evil..com",
    "tenant.example.com\n",
]

factory = RequestFactory()


def make_request(path: str, query: Optional[dict] = None, host: str = "app.example.com") -> HttpRequest:
    return factory.get(path, data=query or {}, HTTP_HOST=host, secure=True)


class TestTenantNameValidation:
    """Tenant names and tenant custom domains that aren't valid DNS names are ignored, as if not passed."""

    def setup_method(self) -> None:
        self.wristband_auth = WristbandAuth(
            AuthConfig(
                # These tests check the redirect to the Application-Level Login (Tenant Discovery) Page.
                application_authorization_requests_enabled=False,
                auto_configure_enabled=False,
                client_id="test_client_id",
                client_secret="test_client_secret",
                login_state_secret=test_login_state_secret,
                login_url="https://app.example.com/auth/login",
                redirect_uri="https://app.example.com/auth/callback",
                wristband_application_vanity_domain=VANITY_DOMAIN,
            )
        )

    # ---------------------------------------------------------------------------------------------
    # LOGIN
    # ---------------------------------------------------------------------------------------------

    @pytest.mark.parametrize("tenant_name", UNSAFE_TENANT_NAMES)
    def test_login_ignores_unsafe_tenant_name_param(self, tenant_name: str) -> None:
        response = self.wristband_auth.login(make_request("/auth/login", {"tenant_name": tenant_name}))

        assert response["Location"] == APP_LEVEL_LOGIN_URL

    def test_login_open_redirect_link_stays_on_wristband(self) -> None:
        """The link from the discrepancy report: https://yourapp.io/auth/login?tenant_name=evil.com%23"""
        response = self.wristband_auth.login(make_request("/auth/login", {"tenant_name": "evil.com#"}))

        assert urlparse(response["Location"]).hostname == VANITY_DOMAIN

    def test_login_accepts_valid_tenant_name_param(self) -> None:
        response = self.wristband_auth.login(make_request("/auth/login", {"tenant_name": "Customer-01"}))

        assert urlparse(response["Location"]).hostname == f"Customer-01-{VANITY_DOMAIN}".lower()

    @pytest.mark.parametrize("tenant_name", UNSAFE_TENANT_NAMES)
    def test_login_ignores_unsafe_default_tenant_name(self, tenant_name: str) -> None:
        response = self.wristband_auth.login(make_request("/auth/login"), LoginConfig(default_tenant_name=tenant_name))

        assert response["Location"] == APP_LEVEL_LOGIN_URL

    @pytest.mark.parametrize("domain", UNSAFE_DOMAIN_NAMES)
    def test_login_ignores_unsafe_default_tenant_custom_domain(self, domain: str) -> None:
        response = self.wristband_auth.login(
            make_request("/auth/login"), LoginConfig(default_tenant_custom_domain=domain)
        )

        assert response["Location"] == APP_LEVEL_LOGIN_URL

    @pytest.mark.parametrize("domain", UNSAFE_DOMAIN_NAMES)
    def test_login_skips_custom_domain_api_call_for_unsafe_param(self, domain: str) -> None:
        with patch.object(self.wristband_auth._wristband_api, "validate_tenant_custom_domain") as mock_validate:
            response = self.wristband_auth.login(make_request("/auth/login", {"tenant_custom_domain": domain}))

        mock_validate.assert_not_called()
        assert response["Location"] == APP_LEVEL_LOGIN_URL

    def test_login_validates_safe_custom_domain_param_with_api(self) -> None:
        with patch.object(
            self.wristband_auth._wristband_api, "validate_tenant_custom_domain", return_value=True
        ) as mock_validate:
            response = self.wristband_auth.login(
                make_request("/auth/login", {"tenant_custom_domain": "auth.customer01.com"})
            )

        mock_validate.assert_called_once_with("auth.customer01.com")
        assert urlparse(response["Location"]).hostname == "auth.customer01.com"

    @pytest.mark.parametrize("subdomain", ["-customer01", "customer01-", "a" * 64])
    def test_login_ignores_unsafe_tenant_subdomain(self, subdomain: str) -> None:
        request = make_request("/auth/login", host=f"{subdomain}.app.example.com")

        with patch.object(
            self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", return_value="app.example.com"
        ):
            response = self.wristband_auth.login(request)

        assert response["Location"] == APP_LEVEL_LOGIN_URL

    # ---------------------------------------------------------------------------------------------
    # LOGOUT
    # ---------------------------------------------------------------------------------------------

    @pytest.mark.parametrize("tenant_name", UNSAFE_TENANT_NAMES)
    def test_logout_ignores_unsafe_tenant_name_param(self, tenant_name: str) -> None:
        response = self.wristband_auth.logout(make_request("/auth/logout", {"tenant_name": tenant_name}))

        assert response["Location"] == APP_LEVEL_LOGIN_URL

    @pytest.mark.parametrize("tenant_name", UNSAFE_TENANT_NAMES)
    def test_logout_ignores_unsafe_config_tenant_name(self, tenant_name: str) -> None:
        response = self.wristband_auth.logout(make_request("/auth/logout"), LogoutConfig(tenant_name=tenant_name))

        assert response["Location"] == APP_LEVEL_LOGIN_URL

    @pytest.mark.parametrize("domain", UNSAFE_DOMAIN_NAMES)
    def test_logout_ignores_unsafe_config_tenant_custom_domain(self, domain: str) -> None:
        response = self.wristband_auth.logout(make_request("/auth/logout"), LogoutConfig(tenant_custom_domain=domain))

        assert response["Location"] == APP_LEVEL_LOGIN_URL

    def test_logout_falls_through_unsafe_config_tenant_name_to_next_priority(self) -> None:
        response = self.wristband_auth.logout(
            make_request("/auth/logout", {"tenant_name": "customer01"}), LogoutConfig(tenant_name="evil.com#")
        )

        assert urlparse(response["Location"]).hostname == f"customer01-{VANITY_DOMAIN}"

    # ---------------------------------------------------------------------------------------------
    # CALLBACK
    # ---------------------------------------------------------------------------------------------

    def test_callback_treats_unsafe_tenant_name_as_missing(self) -> None:
        request = make_request("/auth/callback", {"state": "test_state", "code": "code", "tenant_name": "evil.com#"})

        with pytest.raises(WristbandError) as exc_info:
            self.wristband_auth.callback(request, resolve_test_redirect_url)

        assert exc_info.value.error == "missing_tenant_name"

    def test_callback_drops_unsafe_tenant_custom_domain_from_login_redirect(self) -> None:
        request = make_request(
            "/auth/callback",
            {"state": "test_state", "tenant_name": "customer01", "tenant_custom_domain": "evil.com#"},
        )

        with patch.object(self.wristband_auth._wristband_api, "validate_tenant_custom_domain") as mock_validate:
            result = self.wristband_auth.callback(request, resolve_test_redirect_url)

        mock_validate.assert_not_called()
        assert parse_qs(urlparse(result.response["Location"]).query) == {"tenant_name": ["customer01"]}  # type: ignore
