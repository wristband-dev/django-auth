from typing import Callable

from django.conf import settings
from django.contrib.sessions.middleware import SessionMiddleware
from django.http import HttpRequest, HttpResponse
from django.test import RequestFactory

from wristband.django_auth.sessions.backends.encrypted_cookies import SessionStore
from wristband.django_auth.sessions.middleware import WristbandSessionMiddleware

factory = RequestFactory()


def run_middleware(view: Callable[[HttpRequest], HttpResponse], session_cookie: str = "") -> HttpResponse:
    request = factory.get("/")
    if session_cookie:
        request.COOKIES[settings.SESSION_COOKIE_NAME] = session_cookie
    return WristbandSessionMiddleware(view)(request)


def saved_session_cookie() -> str:
    session_store = SessionStore()
    session_store.create()
    session_store["is_authenticated"] = True
    session_store.save()
    assert session_store.session_key is not None
    return session_store.session_key


class TestWristbandSessionMiddleware:
    """Every response that saves or destroys the session gets no-cache headers."""

    def test_is_a_django_session_middleware(self) -> None:
        assert issubclass(WristbandSessionMiddleware, SessionMiddleware)

    def test_response_that_saves_session_is_not_cached(self) -> None:
        def view(request: HttpRequest) -> HttpResponse:
            request.session["user_id"] = "user_123"
            return HttpResponse("ok")

        response = run_middleware(view)

        assert settings.SESSION_COOKIE_NAME in response.cookies
        assert response["Cache-Control"] == "no-store"
        assert response["Pragma"] == "no-cache"

    def test_rolling_session_save_is_not_cached(self) -> None:
        """The auth decorator, mixin, and DRF classes mark the session modified to roll its expiration."""

        def view(request: HttpRequest) -> HttpResponse:
            request.session.modified = True
            return HttpResponse("ok")

        response = run_middleware(view, session_cookie=saved_session_cookie())

        assert response.cookies[settings.SESSION_COOKIE_NAME].value
        assert response["Cache-Control"] == "no-store"
        assert response["Pragma"] == "no-cache"

    def test_response_that_destroys_session_is_not_cached(self) -> None:
        def view(request: HttpRequest) -> HttpResponse:
            request.session.flush()
            return HttpResponse("ok")

        response = run_middleware(view, session_cookie=saved_session_cookie())

        assert response.cookies[settings.SESSION_COOKIE_NAME]["max-age"] == 0
        assert response["Cache-Control"] == "no-store"
        assert response["Pragma"] == "no-cache"

    def test_response_that_does_not_touch_session_keeps_its_cache_headers(self) -> None:
        def view(request: HttpRequest) -> HttpResponse:
            response = HttpResponse("ok")
            response["Cache-Control"] = "max-age=60"
            return response

        response = run_middleware(view, session_cookie=saved_session_cookie())

        assert settings.SESSION_COOKIE_NAME not in response.cookies
        assert response["Cache-Control"] == "max-age=60"
        assert "Pragma" not in response

    def test_response_that_only_reads_session_keeps_its_cache_headers(self) -> None:
        def view(request: HttpRequest) -> HttpResponse:
            return HttpResponse(request.session.get("is_authenticated"))

        response = run_middleware(view, session_cookie=saved_session_cookie())

        assert settings.SESSION_COOKIE_NAME not in response.cookies
        assert "Cache-Control" not in response
