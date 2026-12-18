"""
Session middleware for Wristband authentication.

Configuration:
    MIDDLEWARE = [
        # Replaces 'django.contrib.sessions.middleware.SessionMiddleware'
        'wristband.django_auth.sessions.middleware.WristbandSessionMiddleware',
        ...
    ]
"""

from django.conf import settings
from django.contrib.sessions.middleware import SessionMiddleware
from django.http import HttpRequest, HttpResponse


class WristbandSessionMiddleware(SessionMiddleware):
    """
    Django's SessionMiddleware, plus no-cache headers on every response that saves or destroys the session.

    A response that sets or deletes the session cookie carries session state, so it must never be cached by the
    browser or a proxy. This covers the rolling session saves made by the Wristband auth decorator, mixin, and DRF
    authentication classes, Session and Token Endpoint responses, and any other view that changes the session.
    """

    def process_response(self, request: HttpRequest, response: HttpResponse) -> HttpResponse:
        response = super().process_response(request, response)

        # Django's SessionMiddleware sets the session cookie when it saves the session and deletes it when the
        # session is emptied. Either way, the cookie shows up in response.cookies.
        if settings.SESSION_COOKIE_NAME in response.cookies:
            response["Cache-Control"] = "no-store"
            response["Pragma"] = "no-cache"

        return response
