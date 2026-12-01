"""Readable label for the Home Assistant app that shows a device code."""

import re

UNIDENTIFIED = "Unidentified mobile device"

# The apps append their token at the end, so a long user agent is cut from the front
MAX_USER_AGENT_LENGTH = 512

# Android: "Home Assistant/<version> (Android <release>; <model>)"
# iOS: "Home Assistant/<version> (<bundle id>; build:<build>; iOS <x.y.z>)"
_APP_TOKEN = re.compile(r"Home Assistant/(\S{1,40}) \(([^()]{1,200})\)")

# Only plain text is shown, anything else is left out
_SAFE_FIELD = re.compile(r"[A-Za-z0-9 ._+-]{1,40}", re.ASCII)

APPLE_SYSTEMS = ("iOS", "iPadOS", "macOS")


def device_label(user_agent: str | None) -> str:
    """Return a label like "Pixel 8 (Android 15, HA app 2026.11.1)".

    The user agent is sent by the app itself, so the label is information for the
    user and never a security check. Parts that can't be read are left out.
    """
    if not user_agent:
        return UNIDENTIFIED

    tokens = _APP_TOKEN.findall(user_agent[-MAX_USER_AGENT_LENGTH:])
    if not tokens:
        return UNIDENTIFIED

    version, details = tokens[-1]
    parts = [_clean(part) for part in details.split(";")]

    app_version = _clean(version)
    app_details = [f"HA app {app_version}"] if app_version else []

    label = _android_label(parts, app_details) or _apple_label(parts, app_details)
    if label:
        return label

    return _compose(UNIDENTIFIED, app_details)


def _android_label(parts: list[str | None], app_details: list[str]) -> str | None:
    """Label for "Android <release>; <model>", or None if it isn't Android."""
    system = parts[0]
    if system is None or system.split(" ")[0] != "Android":
        return None

    model = parts[1] if len(parts) > 1 else None
    return _compose(model or "Android device", [system, *app_details])


def _apple_label(parts: list[str | None], app_details: list[str]) -> str | None:
    """Label for "...; iOS <x.y.z>", or None if it isn't an Apple system."""
    system = parts[-1]
    if system is None or system.split(" ")[0] not in APPLE_SYSTEMS:
        return None

    name = system.split(" ")[0]
    return _compose(f"{name} device", [system, *app_details])


def _compose(name: str, details: list[str]) -> str:
    """Join the name and its details as "name (detail, detail)"."""
    if not details:
        return name

    return f"{name} ({', '.join(details)})"


def _clean(value: str) -> str | None:
    """Return the value with single spaces, or None if it isn't safe to show."""
    value = " ".join(value.split())
    if _SAFE_FIELD.fullmatch(value):
        return value

    return None
