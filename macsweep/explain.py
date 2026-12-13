"""Plain-English titles, explanations, and risk ratings for macOS files and bundle IDs."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Tuple

from macsweep.models import Finding


@dataclass(frozen=True)
class ItemExplanation:
    """Human-readable explanation of what a finding is and the risk of deleting it."""

    display_name: str
    what_it_is: str
    if_deleted: str
    risk_level: str  # "low" | "medium" | "high"


# Known cryptic macOS folder/bundle names -> (display_name, what_it_is, if_deleted, risk_level)
KNOWN_ITEM_DESCRIPTIONS: Dict[str, Tuple[str, str, str, str]] = {
    "com.spotify.client": (
        "Spotify Offline & Streaming Cache",
        "Temporary audio chunks, album art, and downloaded tracks cached by Spotify.",
        "Spotify will re-download album art and offline songs. Clear it inside Spotify -> Settings -> Storage -> Clear cache instead of deleting this folder directly.",
        "medium",
    ),
    "google": (
        "Google Chrome Browser Cache",
        "Cached web pages, images, scripts, and update files stored by Google Chrome.",
        "Websites may load slightly slower once while rebuilding cache. Clear it inside Chrome -> Settings -> Privacy -> Delete browsing data while Chrome is closed.",
        "medium",
    ),
    "ms-playwright": (
        "Playwright Test Browsers",
        "Automated Chromium/WebKit browser binaries downloaded for running web tests.",
        "Safe to delete; Playwright automatically re-downloads them the next time you run browser tests.",
        "low",
    ),
    "ms-playwright-go": (
        "Playwright Go Test Browsers",
        "Automated browser binaries downloaded by Go-based Playwright test tools.",
        "Safe to delete; they re-download automatically if a Go Playwright test runs again.",
        "low",
    ),
    "puppeteer": (
        "Puppeteer Test Browsers",
        "Headless Chrome browser binaries downloaded by Node.js Puppeteer automation tools.",
        "Safe to delete if you are not running Puppeteer scripts right now; Puppeteer re-downloads them on demand.",
        "low",
    ),
    "chrome-devtools-mcp": (
        "Chrome DevTools AI Browser Cache",
        "Browser profile and cache used by the Chrome DevTools MCP tool.",
        "If an AI coding session is actively using Chrome DevTools MCP, keep it; otherwise it rebuilds automatically on next launch.",
        "medium",
    ),
    "code": (
        "Visual Studio Code App Data",
        "Saved settings, extensions metadata, and unsaved file backups from Visual Studio Code (which is currently uninstalled).",
        "If you might have old unsaved VS Code scratch files or settings you want back, inspect the Backups subfolder first; otherwise safe to quarantine.",
        "medium",
    ),
    ".vscode": (
        "Visual Studio Code Extensions",
        "Installed editor extensions and CLI state left behind by Visual Studio Code.",
        "Safe to quarantine if you no longer use VS Code; reinstalling VS Code re-downloads extensions from your account.",
        "low",
    ),
    "chromium": (
        "Chromium Browser Profile",
        "User profile, bookmarks, extensions, and saved site logins for Chromium.",
        "Deleting this removes any saved bookmarks or logins stored only in Chromium. Check before quarantining if you ever logged into sites in Chromium.",
        "high",
    ),
    "zoom.us": (
        "Zoom App Leftovers",
        "Background data and updater files left behind after uninstalling Zoom.",
        "Safe to quarantine since native Zoom is not installed.",
        "low",
    ),
}


def explain_finding(finding: Finding) -> ItemExplanation:
    """Return a plain-English name, explanation, consequence, and risk rating for any finding."""
    name = finding.path.name
    lower = name.lower()

    if lower in KNOWN_ITEM_DESCRIPTIONS:
        title, what, impact, risk = KNOWN_ITEM_DESCRIPTIONS[lower]
        return ItemExplanation(display_name=title, what_it_is=what, if_deleted=impact, risk_level=risk)

    rule = finding.rule

    if rule == "unused_app":
        app_title = finding.path.stem
        return ItemExplanation(
            display_name=app_title,
            what_it_is=f"{finding.reason}.",
            if_deleted="Moves the app to macOS Trash and cleans its hidden Library files (re-downloadable anytime if you change your mind).",
            risk_level="low",
        )

    if rule == "exact_duplicate_file":
        return ItemExplanation(
            display_name=f"Duplicate: {name}",
            what_it_is=finding.reason,
            if_deleted="Safe to quarantine: an identical byte-for-byte copy stays untouched at the original location.",
            risk_level="low",
        )

    if rule in ("large_downloads_media", "large_old_file"):
        return ItemExplanation(
            display_name=name,
            what_it_is=f"A large file taking substantial disk space ({finding.reason}).",
            if_deleted="Deleting removes this personal file from your Mac (undoable for 14 days in MacSweep quarantine). Check that you no longer need it or have a backup.",
            risk_level="high",
        )

    if rule == "duplicate_heic_jpeg":
        return ItemExplanation(
            display_name=f"Converted Photo Copy: {name}",
            what_it_is="A JPEG copy converted from a matching Apple HEIC photo in the same folder.",
            if_deleted="Low risk: the original HEIC photo remains in the same folder.",
            risk_level="low",
        )

    if rule == "duplicate_desktop_app":
        return ItemExplanation(
            display_name=f"Duplicate Desktop App: {name}",
            what_it_is="An extra copy of an application bundle sitting on your Desktop while the app is already installed in Applications.",
            if_deleted="Low risk: the copy in your Applications folder stays intact.",
            risk_level="low",
        )

    if rule == "dead_launch_agent":
        return ItemExplanation(
            display_name=f"Dead Startup Item: {name}",
            what_it_is="A macOS background startup plist whose app executable no longer exists on your Mac.",
            if_deleted="Safe to unload and quarantine: stops macOS from repeatedly trying to launch a missing program.",
            risk_level="low",
        )

    if rule == "orphaned_app_data":
        return ItemExplanation(
            display_name=f"Uninstalled App Data: {name}",
            what_it_is=finding.reason,
            if_deleted="Medium risk: removes leftover settings or saved data from an app that is no longer installed. Safe unless you plan to reinstall and need old local data.",
            risk_level="medium",
        )

    if rule == "installed_app_dmg":
        return ItemExplanation(
            display_name=f"Installed DMG: {name}",
            what_it_is=finding.reason,
            if_deleted="Safe to quarantine: the app is already installed in Applications and this installer image is no longer needed.",
            risk_level="low",
        )

    if rule == "removed_app_leftover":
        return ItemExplanation(
            display_name=f"Removed App Leftover: {name}",
            what_it_is=finding.reason,
            if_deleted="Low to medium risk: cleans up hidden Library files left behind after you deleted the app.",
            risk_level="low" if "cache" in finding.reason.lower() or "log" in finding.reason.lower() else "medium",
        )

    if rule == "oversized_app_cache":
        clean_title = _friendly_bundle_name(name)
        return ItemExplanation(
            display_name=f"{clean_title} Cache",
            what_it_is=f"Large temporary cache folder created by {clean_title}.",
            if_deleted=f"Medium risk: clear this from inside {clean_title}'s own settings so active app data stays consistent.",
            risk_level="medium",
        )

    if rule == "browser_tool_cache":
        return ItemExplanation(
            display_name=f"Browser Tool Cache: {name}",
            what_it_is=finding.reason,
            if_deleted="Low risk: browser binaries rebuild automatically if the dev tool needs them again.",
            risk_level="low",
        )

    if rule in ("loose_home_file", "loose_home_folder"):
        return ItemExplanation(
            display_name=name,
            what_it_is=f"A personal file or folder sitting directly in your home folder ({finding.reason}).",
            if_deleted="High risk if deleted blindly: prefer moving it to Documents/Archive or keeping it unless you recognize it as throwaway.",
            risk_level="high",
        )

    if rule in ("orphan_saved_webpage_files", "loose_downloads_app", "empty_home_lockfile", "stray_node_modules"):
        return ItemExplanation(
            display_name=name,
            what_it_is=finding.reason,
            if_deleted="Low risk: leftover clutter that is rarely needed once the original task is finished.",
            risk_level="low",
        )

    return ItemExplanation(
        display_name=name,
        what_it_is=finding.reason,
        if_deleted="Review in Finder before quarantining; everything quarantined stays undoable for 14 days.",
        risk_level="medium",
    )


def _friendly_bundle_name(folder_name: str) -> str:
    """Turn reverse-DNS bundle IDs like com.foo.bar into readable names."""
    parts = [p for p in folder_name.split(".") if p and p.lower() not in ("com", "org", "net", "io", "app", "client", "desktop")]
    if not parts:
        return folder_name
    return " ".join(part.capitalize() for part in parts[:2])
