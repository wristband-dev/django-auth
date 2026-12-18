<div align="center">
  <a href="https://wristband.dev">
    <picture>
      <img src="https://assets.wristband.dev/images/email_branding_logo_v1.png" alt="Github" width="297" height="64">
    </picture>
  </a>
  <p align="center">
    Migration instructions from version 1.x to version 2.x
  </p>
  <p align="center">
    <b>
      <a href="https://wristband.dev">Website</a> • 
      <a href="https://docs.wristband.dev/">Documentation</a> • 
      <a href="https://docs.wristband.dev/llms.txt">LLMs.txt</a>
    </b>
  </p>
</div>

<br/>

---

<br/>

# Migration Instructions from Version 1.x to Version 2.x

**Legend:**

- (`-`) indicates the older version of the code that needs to be changed
- (`+`) indicates the new and correct version of the code for version 2.x

<br>

## Table of Contents

- [Minimum Python, Django, and Django REST Framework Versions](#minimum-python-django-and-django-rest-framework-versions)
- [Dependency Changes](#dependency-changes)
- [Application-Level Authorization Requests Enabled by Default](#application-level-authorization-requests-enabled-by-default)
- [Tenant Domain URL Placeholder Removed](#tenant-domain-url-placeholder-removed)
- [parse_tenant_from_root_domain Config Removed](#parse_tenant_from_root_domain-config-removed)
- [callback() Changes](#callback-changes)
- [Return URL Validation in callback()](#return-url-validation-in-callback)
- [Login State Cookie Changes](#login-state-cookie-changes)
- [Multi-Strategy Auth Stops at the First Credential](#multi-strategy-auth-stops-at-the-first-credential)
- [Session and Login State Cookie Encryption](#session-and-login-state-cookie-encryption)
- [session_from_callback() Replaces the Session](#session_from_callback-replaces-the-session)
- [Tenant Name and Tenant Custom Domain Validation](#tenant-name-and-tenant-custom-domain-validation)
- [refresh_token_if_expired() Changes](#refresh_token_if_expired-changes)
- [Other Behavior Changes](#other-behavior-changes)
- [Recommended: WristbandSessionMiddleware for No-Cache Headers](#recommended-wristbandsessionmiddleware-for-no-cache-headers)

<br>

## Minimum Python, Django, and Django REST Framework Versions

The minimum supported versions are now Python 3.11, Django 5.2, and Django REST Framework 3.18.2:
- Python 3.10 reached end of life on October 1, 2026.
- Django 4.2, 5.0, and 5.1 no longer receive security fixes. The supported Django series are 5.2 LTS, 6.0, and 6.1.
- Django REST Framework 3.18 supports exactly Django 5.2, 6.0, and 6.1, and 3.18.2 includes fixes for three security advisories.

The SDK's `pyproject.toml` now declares:

**v1.x:**
```toml
- requires-python = ">=3.10"
- "Django>=4.2"
- "djangorestframework>=3.15.0"  # drf extra
```

**v2.x:**
```toml
+ requires-python = ">=3.11"
+ "Django>=5.2"
+ "djangorestframework>=3.18.2"  # drf extra
```

**Key Changes:**
- Upgrade your app's runtime to Python 3.11 or later, and Django to 5.2 or later
- If you use the DRF authentication classes, upgrade Django REST Framework to 3.18.2 or later
- Update anything still pinned to older versions, such as CI workflows, Dockerfiles, `.python-version` files, or hosting platform settings

<br>

## Dependency Changes

The SDK's `pyproject.toml` dependencies have changed:

**v1.x:**
```toml
dependencies = [
-   "cryptography>=46.0.6",
-   "Django>=4.2",
-   "httpx>=0.24.0",
-   "wristband-python-jwt==0.1.2",
]
```

**v2.x:**
```toml
dependencies = [
+   "cryptography>=50.0.0",
+   "Django>=5.2",
+   "httpx2>=2.17.1",
+   "wristband-python-jwt==0.2.1",
]
```

The SDK now uses [httpx2](https://github.com/pydantic/httpx2) for its HTTP calls to Wristband. httpx2 is the maintained continuation of httpx, with the same API. The new `cryptography` floor includes fixes for security advisories published after v46.0.6.

`wristband-python-jwt` v0.2.1 changes how JWT authentication validates tokens:
- A token whose `exp` claim is missing or isn't a valid number is rejected with a 401
- The `Bearer` scheme in the `Authorization` header is accepted in any casing (e.g. `bearer` or `BEARER`)

**Key Changes:**
- No code changes are needed to use the SDK
- If your app imports `httpx` directly and relied on this SDK to install it, add `httpx` to your own dependencies
- No changes are needed for tokens issued by Wristband, which always include `exp`

<br>

## Application-Level Authorization Requests Enabled by Default

The SDK now supports Application-Level Authorization Requests through the `application_authorization_requests_enabled` config. It is auto-configured from your Application's settings in the Wristband Dashboard, and it defaults to `True`. This lets third-party platforms and SDKs that require a single, static Authorization Endpoint URL (e.g. Supabase) use one fixed URL in addition to per-tenant URLs.

This only changes behavior when `login()` or `logout()` cannot resolve a tenant from the request (no tenant subdomain, `tenant_name` or `tenant_custom_domain` query parameter, or default tenant):

- `login()` redirects to the Wristband Authorize Endpoint on your application's vanity domain, and Wristband handles tenant discovery within that same authorization flow. The return URL is preserved in the Login State Cookie. In 1.x, `login()` redirected to the Application-Level Login (Tenant Discovery) Page.
- `logout()`, when no `redirect_url` is set in `LogoutConfig`, redirects back to your application's own Login Endpoint to start a new app-level flow. That is your `login_url` with the `{tenant_name}` subdomain removed if it contains the placeholder, or your `login_url` as is otherwise.
- `custom_application_login_page_url` has no effect on `login()` or `logout()`.
- When `login_url` contains the `{tenant_name}` placeholder, the Login State Cookie is set on your root domain (e.g. `.yourapp.io`) in both the app-level and tenant-level login flows, and the response returned by `callback()` clears it with the same domain.

To keep the 1.x behavior, turn the setting off on your Application's Settings page in the Wristband Dashboard, or set it in your SDK config:

```python
auth_config = AuthConfig(
    # ... other config
+   application_authorization_requests_enabled=False,
)
```

<br>

## Tenant Domain URL Placeholder Removed

The `{tenant_domain}` placeholder has been removed. `{tenant_name}` is now the only supported tenant placeholder in `login_url` and `redirect_uri`.

**Before (1.x):**
```python
auth_config = AuthConfig(
    # ... other config
-   login_url="https://{tenant_domain}.yourapp.com/auth/login",
-   redirect_uri="https://{tenant_domain}.yourapp.com/auth/callback",
)
```

**After (2.x):**
```python
auth_config = AuthConfig(
    # ... other config
+   login_url="https://{tenant_name}.yourapp.com/auth/login",
+   redirect_uri="https://{tenant_name}.yourapp.com/auth/callback",
)
```

<br>

## parse_tenant_from_root_domain Config Removed

The `parse_tenant_from_root_domain` config has been removed from `AuthConfig`. Tenant subdomain parsing is now enabled whenever `login_url` contains the `{tenant_name}` placeholder, and the SDK determines the root domain from `login_url` by removing the `{tenant_name}` subdomain.

**Before (1.x):**
```python
auth_config = AuthConfig(
    # ... other config
    login_url="https://{tenant_name}.yourapp.com/auth/login",
    redirect_uri="https://{tenant_name}.yourapp.com/auth/callback",
-   parse_tenant_from_root_domain="yourapp.com",
)
```

**After (2.x):**
```python
auth_config = AuthConfig(
    # ... other config
    login_url="https://{tenant_name}.yourapp.com/auth/login",
    redirect_uri="https://{tenant_name}.yourapp.com/auth/callback",
)
```

**Key Changes:**
1. Remove `parse_tenant_from_root_domain` from your SDK config
2. The root domain is derived from `login_url` (e.g. `https://{tenant_name}.yourapp.com/auth/login` gives a root domain of `yourapp.com`)
3. If your app relies on auto-configuration and never set `parse_tenant_from_root_domain`, no change is needed

> **⚠️ Important:**
>
> The `{tenant_name}` placeholder must appear exactly once in `login_url` and `redirect_uri`, as the leftmost part of the hostname. Either both URLs contain the placeholder or neither does.

<br>

## callback() Changes

`create_callback_response()` has been removed. `callback()` now takes a second argument, `resolve_redirect_url`: a function that receives the request and the callback data, and returns the URL to send the user to after a successful login. The callback result always contains a ready-made redirect `response` with the Login State Cookie already cleared, so the Callback View returns it instead of building one.

**v1.x:**
```python
@require_GET
def callback_endpoint(request: HttpRequest) -> HttpResponse:
-   callback_result: CallbackResult = wristband_auth.callback(request)

    if isinstance(callback_result, RedirectRequiredCallbackResult):
-       return wristband_auth.create_callback_response(
-           request,
-           callback_result.redirect_url
-       )

    session_from_callback(request, callback_result.callback_data)

-   app_url = callback_result.callback_data.return_url or "<your_app_home_url>"
-   return wristband_auth.create_callback_response(request, app_url)
```

**v2.x:**
```python
@require_GET
def callback_endpoint(request: HttpRequest) -> HttpResponse:
+   callback_result = wristband_auth.callback(
+       request,
+       lambda req, data: data.return_url or "<your_app_home_url>",
+   )

    if isinstance(callback_result, RedirectRequiredCallbackResult):
+       return callback_result.response

    session_from_callback(request, callback_result.callback_data)

+   return callback_result.response
```

**Key Changes:**
- Replace every `create_callback_response()` call. For completed results, move the redirect logic into the `resolve_redirect_url` function passed to `callback()`. For redirect required results, return `callback_result.response`.
- `resolve_redirect_url` runs only when the callback completes successfully.
- `resolve_redirect_url` can return an absolute URL or a relative path (e.g. `/home`). Returning an empty value raises a `TypeError`, and so does passing something other than a function.
- `RedirectRequiredCallbackResult` no longer contains `redirect_url`. Its `response` already redirects to the Login Endpoint.
- `CompletedCallbackResult` and `RedirectRequiredCallbackResult` both contain the new `response` field. The session you create with `session_from_callback()` (and Django's `login()`, if you use it) is still saved onto the returned response by Django's session middleware.

<br>

## Return URL Validation in callback()

`callback()` now validates the return URL before including it in the returned callback data. In 1.x, the return URL was passed through unchanged. A return URL that fails validation is now left out of the callback data, and the flow continues without it.

**Before (1.x):**
```python
# Login request: /auth/login?return_url=https://otherapp.com/dashboard
callback_result = wristband_auth.callback(request)

if isinstance(callback_result, CompletedCallbackResult):
    return_url = callback_result.callback_data.return_url
-   # return_url == "https://otherapp.com/dashboard"
-   return wristband_auth.create_callback_response(request, return_url)
```

**After (2.x):**
```python
# Login request: /auth/login?return_url=https://otherapp.com/dashboard
callback_result = wristband_auth.callback(request, lambda req, data: data.return_url or "/home")

if isinstance(callback_result, CompletedCallbackResult):
    return_url = callback_result.callback_data.return_url
+   # return_url is None (the host does not match the request host or the root domain)
+   return callback_result.response  # Redirects to "/home"
```

**Key Changes:**
1. Relative paths (e.g. `/settings`) resolve against the current request's host
2. The scheme must match the request's scheme, which blocks downgrades like `https` to `http` (behind a TLS-terminating proxy, configure `SECURE_PROXY_SSL_HEADER`)
3. The hostname must be either the root domain (when `login_url` contains the `{tenant_name}` placeholder) or the request's host
4. When application-level authorization requests are enabled and `login_url` contains the `{tenant_name}` placeholder, a return URL on the bare root domain is rewritten to the tenant's subdomain (e.g. `yourapp.com` to `acme.yourapp.com`)

> **⚠️ Important:**
>
> Make sure your Callback Endpoint has a default redirect location for when `return_url` is not present, since a return URL that worked in 1.x may now be left out.

<br>

## Login State Cookie Changes

No code or config changes are needed for the following:

1. The Login State Cookie's 1-hour lifetime is now also enforced when decrypting, so a cookie older than 1 hour is rejected even if the browser still sends it.
2. When the Login State Cookie cannot be decrypted (tampered, expired, or encrypted with a different secret), `callback()` no longer raises an exception. It returns a `REDIRECT_REQUIRED` result with the `INVALID_LOGIN_STATE` reason, and the result's `response` clears the cookie.
3. `callback()` now verifies the Login State Cookie and the `state` query parameter before it acts on an `error` query parameter from Wristband. A request with an `error` but a missing, invalid, or mismatched Login State Cookie now returns `MISSING_LOGIN_STATE` or `INVALID_LOGIN_STATE` instead of `LOGIN_REQUIRED` or raising a `WristbandError`.

> **⚠️ Important:**
>
> If your Callback Endpoint already handles the `REDIRECT_REQUIRED` result type, no change is needed.

<br>

## Multi-Strategy Auth Stops at the First Credential

In 1.x, `create_auth_decorator()` and `create_auth_mixin()` tried every strategy until one succeeded, so a request with a failing credential could still get in with another one. The DRF classes from `create_drf_session_auth()` and `create_drf_jwt_auth()` returned `None` for any failure, so DRF moved on to the next authentication class.

In 2.x, the strategies are meant for requests that carry one credential or the other. A strategy is skipped only when its credential is missing: no `Authorization` header for `JWT`, or no session cookie for `SESSION`. When a credential is present and fails, the request is rejected right away, and later strategies aren't tried. With a single strategy, nothing changes for valid or missing credentials.

| Configured strategies | Request sent | 1.x | 2.x |
| --------------------- | ------------ | --- | --- |
| `SESSION`, `JWT` | Expired session, valid token | 200 | 401 |
| `JWT`, `SESSION` | Expired token, valid session | 200 | 401 |
| DRF `[DrfJwtAuth]` | `Authorization: Basic ...` only | 500 | 401 |
| Either order | Neither | 401 | 401 |

**Key Changes:**
- A request that carries a failing credential no longer falls back to another strategy. If a client sends both a session cookie and a bearer token, the first strategy in your list decides the result.
- The DRF classes raise DRF's `AuthenticationFailed` (401) when their credential is present but fails, instead of returning `None`. This applies even when a class is used on its own, so a request with an expired session cookie or an invalid bearer token now gets a 401 from any DRF view that lists the class, including views with `AllowAny`. This matches DRF's own authentication classes.
- A non-Bearer or malformed `Authorization` header now returns 401 instead of 500 from the DRF JWT class.
- CSRF failures are unchanged. Django's `CsrfViewMiddleware` returns a 403 before the view runs.

<br>

## Session and Login State Cookie Encryption

In 1.x, only the first 32 bytes of each secret were used as the encryption key, so characters past 32 added nothing. In 2.x, each key is derived from the whole secret with HKDF-SHA256.

> **⚠️ Important:**
>
> Because the keys change, session cookies (from the `encrypted_cookies` session engine) and Login State Cookies created by 1.x can't be decrypted by 2.x. When you upgrade, every user is logged out once, and any login in progress during the deploy is sent back to your Login Endpoint.

**Key Changes:**
- Session cookies older than `SESSION_COOKIE_AGE` are now rejected by the `encrypted_cookies` session engine, even if a browser still sends them, so a copied session cookie stops working when the session would have expired. Rolling sessions (each authenticated request saves the session) still extend the session.
- The encryption is Fernet (AES-128-CBC with HMAC-SHA256). The 1.x docstrings and README described it as AES-256-GCM, which was wrong. Only the descriptions changed.

<br>

## session_from_callback() Replaces the Session

In 1.x, `session_from_callback()` set each field on the existing session and never cleared it, so fields from an earlier login (e.g. `refresh_token`, `tenant_custom_domain`, or your custom fields) survived whenever the new login didn't set them.

In 2.x, it works like Django's own `login()`:
- It calls `request.session.flush()` first, so the session holds only the new login's data, and it gets a new session ID. This blocks session fixation for apps using Django's database or cache session stores.
- It calls Django's `rotate_token()` to issue a new CSRF token.

**Key Changes:**
- If you store data in the session before calling `session_from_callback()` in your Callback Endpoint, set it after the call instead, or pass it in `custom_fields`.
- If you also call Django's `login()`, call it after `session_from_callback()`, as the README shows. Calling it before would clear the Django user from the session.

<br>

## Tenant Name and Tenant Custom Domain Validation

In 1.x, the `tenant_name` query parameter was used as-is to build the Wristband host (`https://{tenant_name}-{vanity domain}`). A link like `/auth/login?tenant_name=evil.com%23` redirected the browser straight to `evil.com`, without ever reaching Wristband.

In 2.x, `login()`, `callback()`, and `logout()` ignore any tenant name that isn't a single DNS label (letters, digits, and inner hyphens, up to 63 characters), as if no tenant name was passed. Tenant custom domains must be a valid domain name with no port, path, or credentials. This applies to:
- The `tenant_name` query parameter and the tenant subdomain
- `LoginConfig.default_tenant_name` and `LoginConfig.default_tenant_custom_domain`
- `LogoutConfig.tenant_name` and `LogoutConfig.tenant_custom_domain`
- The `tenant_custom_domain` query parameter, which now skips the Validate Custom Domain API call when it fails the check

**Key Changes:**
- No change is needed if your tenant names and tenant custom domains are valid DNS names, which Wristband requires.
- An invalid value falls through to the next option in the domain priority order, and eventually to the application-level flow. In `callback()`, an invalid `tenant_name` raises the existing `missing_tenant_name` error.

<br>

## refresh_token_if_expired() Changes

**Key Changes:**
- When Wristband rejects the refresh token with `invalid_grant`, `refresh_token_if_expired()` now raises `WristbandError` with the `invalid_refresh_token` error code, like every other 4xx error. In 1.x it re-raised `InvalidGrantError`. If you catch `InvalidGrantError` around this method, catch `WristbandError` and check for `invalid_refresh_token` instead.
- An `expires_at` of `0` is now treated as an expiration in the past, so the token is refreshed. In 1.x it raised a `TypeError`, which the auth decorator, mixin, and DRF classes treated as a failed refresh. A missing or negative value still raises a `TypeError`.

<br>

## Other Behavior Changes

**Key Changes:**
- **Return URL length:** The 450-character limit on return URLs has been removed. Return URLs are kept in the Login State Cookie at any length. A return URL is only dropped when it's over 512 characters and has to go in the Application-Level Login (Tenant Discovery) Page `state` query parameter, which Wristband limits to 512 characters. That `state` value is now fully URL-encoded, including `/`.
- **Logout URL encoding:** `LogoutConfig.redirect_url` and `LogoutConfig.state` are now URL-encoded in the Wristband Logout URL. In 1.x, a `redirect_url` with its own query string broke the URL. Remove any manual encoding you added to work around it, or the value will be encoded twice.
- **Logout state validation:** A `LogoutConfig.state` over 512 characters still raises a `ValueError`, but now before anything else happens. In 1.x the refresh token was revoked first.
- **JWKS cache TTL:** `jwks_cache_ttl` is in milliseconds. The 1.x README documented it in seconds, so a value of `3600` cached keys for 3.6 seconds. Multiply your value by 1000 if you followed the README (e.g. `3600000` for 1 hour), or leave it unset to keep keys cached until they're evicted by size.

<br>

## Recommended: WristbandSessionMiddleware for No-Cache Headers

Responses that save or destroy the session carry session state, so they must never be cached by a browser or a shared cache (such as a CDN or proxy). In 1.x, apps were responsible for setting `Cache-Control: no-store` and `Pragma: no-cache` themselves, and the auth decorator, mixin, and DRF classes saved the session on every authenticated request without setting them.

2.x adds `WristbandSessionMiddleware`, which is Django's `SessionMiddleware` plus these headers on every response that sets or deletes the session cookie. Replace Django's `SessionMiddleware` with it:

```python
MIDDLEWARE = [
-   'django.contrib.sessions.middleware.SessionMiddleware',
+   'wristband.django_auth.sessions.middleware.WristbandSessionMiddleware',
    # ... other middleware
]
```

The no-cache headers that 1.x recommended adding to your Session Endpoint and Token Endpoint can then be removed.

<br>

## Questions

Reach out to the Wristband team at <support@wristband.dev> for any questions around migration.

<br/>
