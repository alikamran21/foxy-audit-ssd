"""L25 · #608 · where a request for an app page without a session is sent, and what it carries there.

The owner (2026-10-24): the sign-in was drawn on top of the dashboard and the staff console; "it should be a separate
file and link to the dashboard". The owner's calls (2026-10-26): the sign-in lives at app.foxyaudit.tech/login and
admin.foxyaudit.tech/admin/login, and the server never sends an app page to a request without a session: it sends the
request to the sign-in with the address it asked for in `next`. main.py decides who has a session (the routes); this
module says where the rest go:

  * `login_location` is the 302's Location: the sign-in page, relative to the site (never built from the Host header),
    with `next` the address asked for and, at the sign-in's own top level, the markers it acts on (a reset or invite
    link's `reset_token`, an older desktop's `?handoff=`, an SSO code step's `sso`). They never ride inside `next`, so
    a link already in an inbox, `/dashboard?reset_token=...`, still opens the reset form, with or without a session.
    The desktop's `#handoff=` is a fragment, which the browser keeps across the 302 and the server never sees.
  * `safe_next` is the rule for `next`, the one the sign-in page reads it by (its `appAddress`, held to the same table
    by the dashboard's tests): one leading slash and never two, no backslash or control character, at most
    MAX_NEXT characters, a path that is exactly one of the app's pages, and its query without the lifted markers.
    Anything else is the app's home. A sign-in therefore only ever goes to an app page on its own site.

Stdlib only and no package-relative imports, as page_csp.py: the dashboard's tests load this file by path.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

#: the markers a link carries for the sign-in itself: lifted out of `next` to the sign-in's own query
LIFTED = ("reset_token", "handoff", "sso")
#: longer than any address the app writes; a longer `next` is not one of them
MAX_NEXT = 2048

#: each site's app pages, its home among them, and its sign-in
CUSTOMER_PAGES, CUSTOMER_HOME, CUSTOMER_LOGIN = ("/dashboard", "/redeem"), "/dashboard", "/login"
STAFF_PAGES, STAFF_HOME, STAFF_LOGIN = ("/admin/",), "/admin/", "/admin/login"


def login_url(app_url: str, login: str) -> str:
    """The sign-in's address on `app_url`'s site (DASHBOARD_URL's or ADMIN_URL's, MAIN's D2: no setting of its
    own), where a reset or invite link and an SSO code step land. A relative `app_url` gives a relative one."""
    return origin(app_url) + login


def origin(app_url: str) -> str:
    """L27 · `app_url`'s site (`scheme://host`), where an app page `next` names is; "" for a relative `app_url`."""
    p = urlsplit(app_url)
    return urlunsplit((p.scheme, p.netloc, "", "", ""))


def safe_next(raw: object, pages: tuple[str, ...], home: str) -> str:
    """`raw` as an address a sign-in may go to, or `home`."""
    if not isinstance(raw, str) or len(raw) > MAX_NEXT or not raw.startswith("/") or raw.startswith("//"):
        return home
    if any(ord(c) < 32 or ord(c) == 127 or c == "\\" for c in raw):
        return home
    cut = min([i for i in (raw.find("?"), raw.find("#")) if i >= 0], default=len(raw))
    path = raw[:cut]
    if path not in pages:
        return home
    query = raw[cut + 1:].split("#", 1)[0] if raw[cut:cut + 1] == "?" else ""
    kept = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True) if k not in LIFTED]
    q = urlencode(kept)
    return path + ("?" + q if q else "")


def lifted(query: str) -> bool:
    """Whether the request's query carries a marker the sign-in acts on."""
    return any(k in LIFTED for k, _ in parse_qsl(query, keep_blank_values=True))


def login_location(login: str, path: str, query: str, pages: tuple[str, ...], home: str) -> str:
    """The sign-in's address for a request for `path` with `query`: the lifted markers at its top level, `next` the
    rest. `path` is the routed path (scope["path"]), so `next` is always one of the site's own pages."""
    pairs = parse_qsl(query, keep_blank_values=True)
    marks = [(k, v) for k, v in pairs if k in LIFTED]
    rest = urlencode([(k, v) for k, v in pairs if k not in LIFTED])
    nxt = safe_next(path + ("?" + rest if rest else ""), pages, home)
    return login + "?" + urlencode(marks + [("next", nxt)])
