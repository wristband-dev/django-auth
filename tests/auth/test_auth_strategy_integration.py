from typing import Any, Callable, Dict, List, Optional
from unittest.mock import Mock, patch

import pytest
from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.test import RequestFactory
from django.views import View
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from wristband.python_jwt import JwtValidationResult

from tests.utilities import test_login_state_secret
from wristband.django_auth import AuthConfig, AuthStrategy, UnauthenticatedBehavior, WristbandAuth
from wristband.django_auth.sessions.backends.encrypted_cookies import SessionStore
from wristband.django_auth.sessions.middleware import WristbandSessionMiddleware

VALID_TOKEN = "valid_token"
EXPIRED_TOKEN = "expired_token"

factory = RequestFactory()


def _validate(token: str) -> JwtValidationResult:
    result = Mock(spec=JwtValidationResult)
    result.is_valid = token == VALID_TOKEN
    result.payload = {"sub": "jwt_user"} if result.is_valid else None
    return result


def _create_wristband_auth() -> WristbandAuth:
    wristband_auth = WristbandAuth(
        AuthConfig(
            auto_configure_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=test_login_state_secret,
            login_url="https://app.example.com/auth/login",
            redirect_uri="https://app.example.com/auth/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
    )
    # Use python-jwt's real Bearer extraction, and only stub out signature/expiry validation.
    jwt_validator = wristband_auth._create_jwt_validator(None)
    jwt_validator.validate = Mock(side_effect=_validate)
    wristband_auth._create_jwt_validator = Mock(return_value=jwt_validator)  # type: ignore[method-assign]
    return wristband_auth


def _decorator_view(strategies: List[AuthStrategy]) -> Callable[[HttpRequest], HttpResponse]:
    require_auth = _create_wristband_auth().create_auth_decorator(
        strategies=strategies, on_unauthenticated=UnauthenticatedBehavior.JSON
    )

    @require_auth
    def view(request: HttpRequest) -> HttpResponse:
        return JsonResponse({"ok": True})

    return view


def _mixin_view(strategies: List[AuthStrategy]) -> Callable[[HttpRequest], HttpResponse]:
    AuthMixin = _create_wristband_auth().create_auth_mixin(
        strategies=strategies, on_unauthenticated=UnauthenticatedBehavior.JSON
    )

    class ProtectedView(AuthMixin, View):  # type: ignore[misc, valid-type]
        def get(self, request: HttpRequest) -> HttpResponse:
            return JsonResponse({"ok": True})

    return ProtectedView.as_view()


def _drf_view(strategies: List[AuthStrategy]) -> Callable[[HttpRequest], HttpResponse]:
    wristband_auth = _create_wristband_auth()
    auth_classes = {
        AuthStrategy.SESSION: wristband_auth.create_drf_session_auth(),
        AuthStrategy.JWT: wristband_auth.create_drf_jwt_auth(),
    }

    class ProtectedApiView(APIView):
        authentication_classes = [auth_classes[strategy] for strategy in strategies]
        permission_classes = [IsAuthenticated]

        def get(self, request: Any) -> Response:
            return Response({"ok": True})

    return ProtectedApiView.as_view()


VIEW_FACTORIES = {"decorator": _decorator_view, "mixin": _mixin_view, "drf": _drf_view}


def _session_cookie(authenticated: bool) -> str:
    session_store = SessionStore()
    session_store.create()
    session_store["is_authenticated"] = authenticated
    session_store["access_token"] = "access_token"
    session_store["expires_at"] = 9999999999999
    session_store.save()
    assert session_store.session_key is not None
    return session_store.session_key


def _request(
    view: Callable[[HttpRequest], HttpResponse], session: Optional[str] = None, authorization: Optional[str] = None
) -> HttpResponse:
    headers: Dict[str, str] = {}
    if authorization:
        headers["HTTP_AUTHORIZATION"] = authorization
    request = factory.get("/protected", **headers)  # type: ignore[arg-type]
    if session == "valid":
        request.COOKIES[settings.SESSION_COOKIE_NAME] = _session_cookie(authenticated=True)
    elif session == "unauthenticated":
        request.COOKIES[settings.SESSION_COOKIE_NAME] = _session_cookie(authenticated=False)
    elif session == "tampered":
        request.COOKIES[settings.SESSION_COOKIE_NAME] = "not-a-valid-session-cookie"
    return WristbandSessionMiddleware(view)(request)


SESSION_JWT = [AuthStrategy.SESSION, AuthStrategy.JWT]
JWT_SESSION = [AuthStrategy.JWT, AuthStrategy.SESSION]


# The decision table from the multi-strategy rule: a strategy is skipped only when its credential is missing.
@pytest.mark.parametrize("helper", VIEW_FACTORIES)
@pytest.mark.parametrize(
    "strategies, session, bearer, expected_status",
    [
        (SESSION_JWT, "valid", None, 200),
        (SESSION_JWT, None, VALID_TOKEN, 200),
        (SESSION_JWT, None, EXPIRED_TOKEN, 401),
        (SESSION_JWT, "unauthenticated", VALID_TOKEN, 401),
        (SESSION_JWT, "tampered", VALID_TOKEN, 401),
        (JWT_SESSION, "valid", EXPIRED_TOKEN, 401),
        (JWT_SESSION, "valid", None, 200),
        (SESSION_JWT, None, None, 401),
        (JWT_SESSION, None, None, 401),
    ],
)
def test_multi_strategy_decision_table(helper, strategies, session, bearer, expected_status):
    view = VIEW_FACTORIES[helper](strategies)
    response = _request(view, session=session, authorization=f"Bearer {bearer}" if bearer else None)
    assert response.status_code == expected_status


@pytest.mark.parametrize("helper", VIEW_FACTORIES)
@pytest.mark.parametrize("strategies", [[AuthStrategy.JWT], SESSION_JWT, JWT_SESSION])
def test_non_bearer_authorization_header_returns_401(helper, strategies):
    view = VIEW_FACTORIES[helper](strategies)
    response = _request(view, authorization="Basic abc123")
    assert response.status_code == 401


@pytest.mark.parametrize("helper", VIEW_FACTORIES)
@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER"])
def test_bearer_scheme_is_accepted_in_any_casing(helper, scheme):
    """wristband-python-jwt 0.2.1 accepts the Bearer scheme in any casing."""
    view = VIEW_FACTORIES[helper]([AuthStrategy.JWT])
    response = _request(view, authorization=f"{scheme} {VALID_TOKEN}")
    assert response.status_code == 200


@pytest.mark.parametrize("helper", VIEW_FACTORIES)
def test_successful_session_auth_response_is_not_cached(helper):
    """The rolling session save on every authenticated request gets no-cache headers."""
    view = VIEW_FACTORIES[helper]([AuthStrategy.SESSION])
    response = _request(view, session="valid")

    assert response.status_code == 200
    assert settings.SESSION_COOKIE_NAME in response.cookies
    assert response["Cache-Control"] == "no-store"
    assert response["Pragma"] == "no-cache"


def test_failed_credential_does_not_try_later_strategies():
    """A session cookie that fails stops the check, so a valid JWT for a later strategy is never validated."""
    wristband_auth = _create_wristband_auth()
    jwt_validator = wristband_auth._create_jwt_validator(None)

    request = factory.get("/protected", HTTP_AUTHORIZATION=f"Bearer {VALID_TOKEN}")
    request.COOKIES[settings.SESSION_COOKIE_NAME] = _session_cookie(authenticated=False)
    WristbandSessionMiddleware(lambda req: HttpResponse()).process_request(request)

    assert not wristband_auth._authenticate(request, SESSION_JWT, jwt_validator)
    jwt_validator.validate.assert_not_called()


def test_unexpected_strategy_error_rejects_without_trying_later_strategies():
    """An unexpected error while checking a present credential is treated as a failed credential."""
    wristband_auth = _create_wristband_auth()
    jwt_validator = wristband_auth._create_jwt_validator(None)

    request = factory.get("/protected", HTTP_AUTHORIZATION=f"Bearer {VALID_TOKEN}")
    request.COOKIES[settings.SESSION_COOKIE_NAME] = _session_cookie(authenticated=True)
    WristbandSessionMiddleware(lambda req: HttpResponse()).process_request(request)

    with patch.object(wristband_auth, "_try_session_auth", side_effect=RuntimeError("Unexpected")):
        assert not wristband_auth._authenticate(request, SESSION_JWT, jwt_validator)

    jwt_validator.validate.assert_not_called()
