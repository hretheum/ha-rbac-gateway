"""The allowlist: the single source of truth for what the gateway understands.

Everything here is DEFAULT-DENY. A REST path or WS command that is not matched
by one of these tables is denied for restricted users, never forwarded. Adding
an entry is a deliberate act that must come with a filtering strategy (see
CONTRIBUTING.md / SECURITY.md).
"""

from __future__ import annotations

# --- WebSocket -------------------------------------------------------------

# Commands forwarded verbatim; their results carry no per-entity state (frontend
# plumbing, config, translations, identity). Kept intentionally small.
WS_FORWARD_PLAIN: frozenset[str] = frozenset(
    {
        "ping",
        "get_services",
        "manifest/list",
        "manifest/get",
        "auth/current_user",
        "supported_features",
        "frontend/get_translations",
        "frontend/get_version",
        "frontend/get_user_data",
        "frontend/set_user_data",
        "frontend/subscribe_user_data",  # the user's own frontend prefs
        "frontend/get_themes",
        "frontend/get_icons",  # icon translations for a category; cosmetic, no entity data
        "brands/access_token",  # signed URL for integration logos (cosmetic)
        "recorder/info",  # recorder status; no entity data
        "lovelace/info",  # default dashboard mode enum (storage|yaml); no content
        "unsubscribe_events",  # cancels a subscription id; carries no entity data
    }
)

# Commands answered with a benign empty result instead of an error. The frontend
# calls these during init and does not always catch a rejection; denying with an
# error would abort the UI from mounting, so we soft-succeed with nothing.
WS_SOFT_EMPTY: dict = {
    "repairs/list_issues": {"issues": []},
}

# Untargeted services that are safe to accept but must NOT reach HA from a
# restricted user. The frontend calls system_log.write to record its own client
# errors; denying it creates an unhandled-rejection storm. We acknowledge success
# without forwarding (the message is simply dropped).
SILENT_OK_SERVICES: frozenset[str] = frozenset(
    {
        "system_log.write",
    }
)

# Subscriptions we acknowledge (so the frontend's promise resolves and the UI
# mounts) but never relay: their payloads may carry admin/system content a
# restricted user must not see. persistent_notification can surface integration
# warnings that reference hidden entities; labs is experimental-feature flags.
# Treated like WS_SYNTHETIC_EVENTS: success + empty, no upstream stream.
WS_SILENT_ACK: frozenset[str] = frozenset(
    {
        "persistent_notification/subscribe",
        "labs/subscribe",
    }
)

# Own-account token management. NOT part of the default allowlist: these are
# gated per-user on `allow.token_creation` in the policy (see ws_proxy), so a
# policy that predates the field keeps getting today's DENY.
#
# Both are `@websocket_api.ws_require_user()` in HA core — NOT `require_admin`
# (homeassistant/components/auth/__init__.py), so HA itself lets any signed-in
# user call them; it is the gateway's allowlist that blocks them today. They act
# only on the CALLER's own account (HA scopes both to `connection.user`), so
# neither can read another user's data nor widen this user's entity access:
#   - auth/long_lived_access_token {client_name, lifespan[, client_icon]}
#     -> result is the new token STRING.
#   - auth/refresh_tokens {} -> result is a list of the caller's own token
#     METADATA (id, client_id, client_name, created_at, expire_at, is_current,
#     last_used_at, last_used_ip, ...). No token values are returned.
# noqa S105: these are HA command NAMES matched against inbound message types,
# not credentials. No token value is ever stored in this module.
WS_LONG_LIVED_TOKEN = "auth/long_lived_access_token"  # noqa: S105
WS_REFRESH_TOKENS = "auth/refresh_tokens"  # noqa: S105

WS_TOKEN_MANAGEMENT: frozenset[str] = frozenset({WS_LONG_LIVED_TOKEN, WS_REFRESH_TOKENS})

# Commands the gateway must post-process. Handlers live in ws_proxy.
WS_GET_STATES = "get_states"  # filter result list
WS_GET_CONFIG = "get_config"  # redact home GPS from result
WS_SUBSCRIBE_ENTITIES = "subscribe_entities"  # rewrite entity_ids + filter stream
WS_SUBSCRIBE_EVENTS = "subscribe_events"  # only state_changed (filtered) + safe config events
WS_CALL_SERVICE = "call_service"  # enforce target subset of control set
WS_GET_PANELS = "get_panels"  # filter to allowed dashboards
WS_LOVELACE_CONFIG = "lovelace/config"  # restrict to allowed dashboards
WS_LOVELACE_RESOURCES = "lovelace/resources"  # static resource list; forward
WS_LOVELACE_DASHBOARDS = "lovelace/dashboards/list"  # filter result to allowed dashboards
# The 'core' system-data carries the INSTANCE-WIDE default_panel (landing
# dashboard). A restricted user usually can't open it → the frontend lands on
# an access-denied page. We intercept the subscription and rewrite default_panel
# to the user's own default (their policy `dashboards.default`, else the
# built-in 'lovelace' which get_panels aliases). Admins pass through unchanged.
WS_SUBSCRIBE_SYSTEM_DATA = "frontend/subscribe_system_data"

# Registry lists: forwarded, then the RESULT is filtered to the user's entities
# (and their areas/devices). Without these the HA frontend can't finish loading;
# filtering them keeps the full inventory from leaking.
WS_REG_ENTITY_LIST = "config/entity_registry/list"
WS_REG_ENTITY_DISPLAY = "config/entity_registry/list_for_display"
WS_REG_DEVICE_LIST = "config/device_registry/list"
WS_REG_AREA_LIST = "config/area_registry/list"
WS_REG_FLOOR_LIST = "config/floor_registry/list"
WS_REG_LABEL_LIST = "config/label_registry/list"
# Added HA 2026.9 for Matter bridges whose single physical device splits into
# several HA devices (composite split) or that are linked by shared connections/
# identifiers. No @require_admin in HA core — any signed-in user may call them,
# so the gateway (not HA) is the only thing stopping a restricted user from
# seeing device ids outside their policy.
WS_REG_DEVICE_LINKED = "config/device_registry/list_linked_devices"
WS_REG_DEVICE_COMPOSITE_SPLITS = "config/device_registry/list_composite_splits"

WS_HANDLED: frozenset[str] = frozenset(
    {
        WS_GET_STATES,
        WS_GET_CONFIG,
        WS_SUBSCRIBE_ENTITIES,
        WS_SUBSCRIBE_EVENTS,
        WS_CALL_SERVICE,
        WS_GET_PANELS,
        WS_LOVELACE_CONFIG,
        WS_LOVELACE_RESOURCES,
        WS_LOVELACE_DASHBOARDS,
        WS_SUBSCRIBE_SYSTEM_DATA,
        WS_REG_ENTITY_LIST,
        WS_REG_ENTITY_DISPLAY,
        WS_REG_DEVICE_LIST,
        WS_REG_AREA_LIST,
        WS_REG_FLOOR_LIST,
        WS_REG_LABEL_LIST,
        WS_REG_DEVICE_LINKED,
        WS_REG_DEVICE_COMPOSITE_SPLITS,
    }
)

# subscribe_events for these "something changed, refetch" registry events is
# accepted synthetically (the subscription resolves so the frontend boots) but
# no events are relayed — updates carry ids the user may not be allowed to see,
# and registry changes are rare enough that "refresh to see changes" is fine.
WS_SYNTHETIC_EVENTS: frozenset[str] = frozenset(
    {
        "entity_registry_updated",
        "device_registry_updated",
        "area_registry_updated",
        "floor_registry_updated",
        "label_registry_updated",
        "category_registry_updated",
        "component_loaded",
        "service_registered",
        "service_removed",
        "repairs_issue_registry_updated",
    }
)

# subscribe_events: event types that carry no entity state and only tell the UI
# to refetch. state_changed is handled specially (per-entity filtering).
WS_SAFE_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "lovelace_updated",
        "panels_updated",
        "themes_updated",
        "core_config_updated",
    }
)

# Explicitly dangerous — denied even though a naive blocklist reader might miss
# them, because each can read or act on entities outside an entity allowlist.
# (Documented here for auditors; enforcement is simply "not in the allowlist".)
WS_EXPLICIT_DENY: frozenset[str] = frozenset(
    {
        "render_template",
        "execute_script",
        "subscribe_trigger",
        "fire_event",
        "config/entity_registry/update",
        "config/entity_registry/remove",
        "config/device_registry/update",
        "config/area_registry/create",
        "config/area_registry/update",
        "config/area_registry/delete",
        # Deliberate asymmetry with WS_TOKEN_MANAGEMENT above: a user granted
        # `token_creation` may MINT and LIST their own tokens, but revoking one
        # stays denied. Revocation takes a refresh_token_id, and a bug that let
        # an id from another account through would log that user out of every
        # session; minting only ever affects the caller. Revoke from HA's own
        # profile page instead. Listed here so the gap is visible to auditors —
        # enforcement is simply "not in the allowlist".
        "auth/delete_refresh_token",
        "config/auth/list",
        "config/auth/create",
        "config/auth/update",
        "config/auth/delete",
        "config/auth_provider/homeassistant/create",
        "history/history_during_period",
        "history/stream",
        "logbook/get_events",
        "logbook/event_stream",
        "camera/stream",
        "media_source/browse_media",
    }
)


# --- REST ------------------------------------------------------------------

# GET endpoints whose response we filter or that carry no entity state.
# Anything not listed under one of the REST rules is denied.
REST_ALLOW_GET_PLAIN: frozenset[str] = frozenset(
    {
        "/api/",  # HA "API running" ping
        "/api/services",  # service catalogue (no states)
    }
)
# /api/config is allowed but its response is redacted (home GPS removed), so it
# is handled explicitly rather than passed through plain.

# Path prefixes for the static frontend shell, forwarded as-is on GET. These
# serve HTML/JS/CSS with no entity data; live data still flows only through the
# filtered /api/ + WS surface.
REST_FRONTEND_PREFIXES: tuple[str, ...] = (
    "/frontend_latest/",
    "/frontend_es5/",
    "/static/",
    "/hacsfiles/",
    "/local/",
    "/service_worker.js",
    "/manifest.json",
    "/authorize.html",
    "/onboarding.html",
)

# Auth endpoints (login flow, token exchange, revoke). No entity state; required
# for a user to obtain a token. Forwarded as-is.
REST_AUTH_PREFIX = "/auth/"

# HA views that are `requires_auth = False` in HA core itself — the security
# boundary for these is an unguessable id embedded in the path (e.g. a signed
# tts token, a random connection-test id), not a session. Note HA caches TTS
# files, so such an id can stay valid for a while: unguessable, not one-shot.
# Local devices (ESPHome/Voice Satellite) fetch these directly and
# cannot carry our Bearer/token auth, so we mirror HA's own trust boundary
# instead of rejecting them (verified against homeassistant/components/
# assist_satellite/connection_test.py, tts/__init__.py, esphome/ffmpeg_proxy.py).
REST_PUBLIC_UNAUTH_PREFIXES: tuple[str, ...] = (
    "/api/assist_satellite/connection_test/",
    "/api/tts_proxy/",
    "/api/esphome/ffmpeg_proxy/",
)

# Explicitly denied REST endpoints (documented for auditors).
REST_EXPLICIT_DENY_PREFIXES: tuple[str, ...] = (
    "/api/template",
    "/api/error_log",
    "/api/history/",
    "/api/logbook/",
    "/api/camera_proxy/",
    "/api/calendars",
    "/api/events/",  # fire arbitrary events
    "/api/config/",  # config admin surface
)
