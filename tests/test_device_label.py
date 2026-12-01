"""Tests for the device label built from the app's user agent."""

import random
import re
import time

import pytest

from custom_components.auth_oidc.tools.device_label import (
    UNIDENTIFIED,
    device_name,
    format_device_label,
    parse_device_label,
)
from custom_components.auth_oidc.tools.types import DeviceLabel
from custom_components.auth_oidc.views.i18n import async_get_translator

# Built like the apps do: home-assistant/android HAWebView.kt appends
# HomeAssistantApis.USER_AGENT_STRING, home-assistant/iOS HAAPI.swift sets
# applicationNameForUserAgent on the WKWebView.
ANDROID_UA = (
    "Mozilla/5.0 (Linux; Android 15; Pixel 8 Build/AP4A.250105.002; wv) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.6778.135 "
    "Mobile Safari/537.36 Home Assistant/2026.11.1-full (Android 15; Pixel 8)"
)
IOS_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Home Assistant/2026.11 "
    "(io.robbie.HomeAssistant; build:2026.1101; iOS 18.1.0) "
    "Mobile/HomeAssistant, like Safari"
)
DESKTOP_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"

NO_BREAK_SPACE = chr(0xA0)
RIGHT_TO_LEFT_OVERRIDE = chr(0x202E)

# Only plain text gets into a label part
SAFE_PART = re.compile(r"[A-Za-z0-9 ._+\-]{1,40}", re.ASCII)


def label(
    model: str | None = None,
    platform: str | None = None,
    system: str | None = None,
    app_version: str | None = None,
) -> DeviceLabel:
    """Build an expected label."""
    return {
        "model": model,
        "platform": platform,
        "system": system,
        "app_version": app_version,
    }


@pytest.mark.parametrize(
    ("user_agent", "expected"),
    [
        (ANDROID_UA, label("Pixel 8", "Android", "Android 15", "2026.11.1-full")),
        (IOS_UA, label(None, "iOS", "iOS 18.1.0", "2026.11")),
        (
            "Home Assistant/2026.11 (io.robbie.HomeAssistant; build:1; iPadOS 18.1)",
            label(None, "iPadOS", "iPadOS 18.1", "2026.11"),
        ),
        (
            "Home Assistant/2026.11.1 (Android 15)",
            label(None, "Android", "Android 15", "2026.11.1"),
        ),
        (
            "Home Assistant/<b> (Android 15; Pixel 8)",
            label("Pixel 8", "Android", "Android 15"),
        ),
        (
            "Home Assistant/2026.11.1 (Android 15; <img src=x>)",
            label(None, "Android", "Android 15", "2026.11.1"),
        ),
        (
            f"Home Assistant/2026.11.1 (Android 15; Pixel{NO_BREAK_SPACE}8)",
            label("Pixel 8", "Android", "Android 15", "2026.11.1"),
        ),
        (
            "Home Assistant/2026.11.1 (Android 15; Pixel\x008)",
            label(None, "Android", "Android 15", "2026.11.1"),
        ),
        (
            f"Home Assistant/2026.11.1 (Android 15; {RIGHT_TO_LEFT_OVERRIDE}8 lexiP)",
            label(None, "Android", "Android 15", "2026.11.1"),
        ),
        ("Home Assistant/2026.11.1 (Windows 11; PC)", label(app_version="2026.11.1")),
        (
            "Home Assistant/2026.11.1 (Androidx 15; Pixel 8)",
            label(app_version="2026.11.1"),
        ),
        ("Home Assistant/2026.11.1 Android 15; Pixel 8", UNIDENTIFIED),
        (DESKTOP_UA, UNIDENTIFIED),
        ("", UNIDENTIFIED),
        (None, UNIDENTIFIED),
    ],
)
def test_parse_device_label(user_agent: str | None, expected: DeviceLabel):
    """Known app user agents give their parts, unusable parts are left out."""
    assert parse_device_label(user_agent) == expected


@pytest.mark.parametrize(
    ("parts", "english", "german"),
    [
        (
            label("Pixel 8", "Android", "Android 15", "2026.11.1"),
            "Pixel 8 (Android 15, HA app 2026.11.1)",
            "Pixel 8 (Android 15, HA-App 2026.11.1)",
        ),
        (
            label(None, "iOS", "iOS 18.1.0", "2026.11"),
            "iOS device (iOS 18.1.0, HA app 2026.11)",
            "iOS-Gerät (iOS 18.1.0, HA-App 2026.11)",
        ),
        (label(platform="Android"), "Android device", "Android-Gerät"),
        (
            label(app_version="2026.11"),
            "Unidentified device (HA app 2026.11)",
            "Unbekanntes Gerät (HA-App 2026.11)",
        ),
        (UNIDENTIFIED, None, None),
    ],
)
async def test_format_device_label(
    parts: DeviceLabel, english: str | None, german: str | None
):
    """The label reads naturally in the user's language."""
    assert format_device_label(parts, await async_get_translator("en")) == english
    assert format_device_label(parts, await async_get_translator("de")) == german


@pytest.mark.parametrize(
    ("parts", "name"),
    [
        (label("Pixel 8", "Android", "Android 15", "2026.11.1"), "Pixel 8"),
        (label(None, "iOS", "iOS 18.1.0", "2026.11"), "iOS device"),
        (label(app_version="2026.11"), None),
    ],
)
async def test_device_name(parts: DeviceLabel, name: str | None):
    """The short name is the model, or the platform when there is no model."""
    assert device_name(parts, await async_get_translator("en")) == name


def test_parse_device_label_uses_the_last_app_token():
    """The apps append their token, so a token earlier in the user agent is ignored."""
    user_agent = "Home Assistant/1 (Android 9; Fake) " + ANDROID_UA

    assert parse_device_label(user_agent)["model"] == "Pixel 8"


def test_parse_device_label_reads_only_the_end_of_a_long_user_agent():
    """A huge user agent is cut from the front, where the apps don't write."""
    assert parse_device_label("x" * 100_000 + ANDROID_UA)["model"] == "Pixel 8"
    assert parse_device_label(ANDROID_UA + "x" * 1_000) == UNIDENTIFIED


def test_parse_device_label_survives_random_input():
    """Any input gives short plain-text parts, quickly and without errors."""
    pieces = [
        "Home Assistant/",
        "2026.11",
        " (",
        ")",
        "(",
        ";",
        " ",
        "Android ",
        "iOS ",
        "Pixel",
        "<script>",
        "\x00",
        "\n",
        NO_BREAK_SPACE,
        RIGHT_TO_LEFT_OVERRIDE,
        chr(0xE9),
        chr(0x1F600),
        "build:",
        "x" * 50,
    ]
    rng = random.Random(300)
    start = time.monotonic()

    for _ in range(5_000):
        user_agent = "".join(rng.choices(pieces, k=rng.randint(0, 40)))
        parts = parse_device_label(user_agent)
        for part in (
            parts["model"],
            parts["platform"],
            parts["system"],
            parts["app_version"],
        ):
            assert part is None or SAFE_PART.fullmatch(part)

    assert time.monotonic() - start < 5
