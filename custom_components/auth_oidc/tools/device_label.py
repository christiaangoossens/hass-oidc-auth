"""Readable label for the Home Assistant app that shows a device code."""

import re

from ..views.i18n import Translator
from .types import DeviceLabel

# The apps append their token at the end, so a long user agent is cut from the front
MAX_USER_AGENT_LENGTH = 512

# Android: "Home Assistant/<version> (Android <release>; <model>)"
# iOS: "Home Assistant/<version> (<bundle id>; build:<build>; iOS <x.y.z>)"
_APP_TOKEN = re.compile(r"Home Assistant/(\S{1,40}) \(([^()]{1,200})\)")

# Only plain text is shown, anything else is left out
_SAFE_FIELD = re.compile(r"[A-Za-z0-9 ._+-]{1,40}", re.ASCII)

APPLE_SYSTEMS = ("iOS", "iPadOS", "macOS")

UNIDENTIFIED: DeviceLabel = {
    "model": None,
    "platform": None,
    "system": None,
    "app_version": None,
}


def parse_device_label(user_agent: str | None) -> DeviceLabel:
    """Return what the user agent tells about the app, like model and Android version.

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
    label = _android_label(parts) or _apple_label(parts) or UNIDENTIFIED

    return {**label, "app_version": _clean(version)}


def format_device_label(label: DeviceLabel, t: Translator) -> str | None:
    """Return the label as text, like "Pixel 8 (Android 15, HA app 2026.11.1)".

    Returns None when nothing about the app is known."""
    details = []
    if label["system"]:
        details.append(label["system"])

    if label["app_version"]:
        details.append(t("device_label.app_version", version=label["app_version"]))

    name = device_name(label, t)
    if name is None and details:
        name = t("device_label.unidentified")

    if name is None:
        return None

    return f"{name} ({', '.join(details)})" if details else name


def device_name(label: DeviceLabel, t: Translator) -> str | None:
    """Return the short name, like "Pixel 8" or "iOS device", or None if unknown."""
    if label["model"]:
        return label["model"]

    if label["platform"]:
        return t("device_label.platform_device", platform=label["platform"])

    return None


def _android_label(parts: list[str | None]) -> DeviceLabel | None:
    """Parts of "Android <release>; <model>", or None if it isn't Android."""
    system = parts[0]
    if system is None or system.split(" ")[0] != "Android":
        return None

    return {
        "model": parts[1] if len(parts) > 1 else None,
        "platform": "Android",
        "system": system,
        "app_version": None,
    }


def _apple_label(parts: list[str | None]) -> DeviceLabel | None:
    """Parts of "...; iOS <x.y.z>", or None if it isn't an Apple system."""
    system = parts[-1]
    if system is None or system.split(" ")[0] not in APPLE_SYSTEMS:
        return None

    return {
        "model": None,
        "platform": system.split(" ")[0],
        "system": system,
        "app_version": None,
    }


def _clean(value: str) -> str | None:
    """Return the value with single spaces, or None if it isn't safe to show."""
    value = " ".join(value.split())
    if _SAFE_FIELD.fullmatch(value):
        return value

    return None
