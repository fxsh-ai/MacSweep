# macsweep

macsweep is a local macOS cleanup and organization app and CLI written in SwiftUI and Python 3 (standard library only). It never calls `rm -rf`. Removals move into a local quarantine folder (`~/.local/state/macsweep/quarantine`) where `macsweep undo` can restore them for 14 days, then graduate to macOS Trash via `/usr/bin/trash -s`. Empty macOS Trash to reclaim disk space.

## Requirements

- macOS 14 (Sonoma) or later.
- Built for Apple Silicon and Intel Macs (Universal binary in releases, native build from source). Windows and Linux are not supported.
- Python 3 (`/usr/bin/python3`, included with macOS or Xcode Command Line Tools).
- Optional: local [Ollama](https://ollama.com) for plain-English Needs Review descriptions.

## Install

### One-line install (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/fxsh-ai/MacSweep/main/install.sh | bash
open ~/Applications/MacSweep.app
```

This downloads the latest GitHub Release zip to `~/Applications/MacSweep.app` (or builds from source if no release is published yet) and clears the macOS download quarantine attribute.

### Manual download from GitHub Releases

1. Download `MacSweep-macos.zip` from the Releases page and unzip it.
2. Drag `MacSweep.app` into `/Applications` or `~/Applications`.
3. Because MacSweep is not Apple-notarized, macOS Gatekeeper blocks the first launch. Either run `xattr -cr ~/Applications/MacSweep.app` in Terminal, or open the app once, click Done, and click **Open Anyway** in **System Settings > Privacy & Security**.

### Build from source

Requires Xcode Command Line Tools (`xcode-select --install`).

```bash
git clone https://github.com/fxsh-ai/MacSweep.git
cd MacSweep
./app/build_app.sh --install
open ~/Applications/MacSweep.app
```

To package a Universal release zip (`build/MacSweep-macos.zip`):

```bash
./app/build_app.sh --universal --release
```

## Local AI (optional, via Ollama)

Scanning, Smart Clean, Needs Review (with built-in rules), Undo, and Auto Upkeep all work without Ollama.

To enable AI Chat and AI-written Needs Review notes locally on your Mac:

1. Install [Ollama](https://ollama.com/download) (or run `brew install --cask ollama`) and open `Ollama.app`.
2. Pull one of the recommended models:

| Model | Size | Best for |
| --- | --- | --- |
| `gemma3:4b` | ~3.3 GB | Best default (8 GB+ RAM). Fast for Needs Review notes and everyday chat. |
| `qwen2.5:7b` | ~4.7 GB | Best for AI Chat commands (16 GB+ RAM). Stronger instruction following. |
| `llama3.2:3b` | ~2.0 GB | Lightest option for smaller Macs. |

```bash
ollama pull gemma3:4b
```

MacSweep automatically detects local Ollama models and picks the fastest installed model for Needs Review notes and the largest installed model for AI Chat commands. If Ollama is not installed, the AI Chat tab shows a setup card with download and copy buttons.

## How it classifies files

macsweep separates items into four tiers.

1. **Protected.** System paths, git repositories, credentials (`.env`, `.pem`, `.key`, `~/.ssh`), mounted disk images, media libraries (`~/Downloaded Movies`, `~/Movies`, `~/Pictures`, `~/Music`), AI and tool state (`~/.ollama`, `~/.gemini`, `~/.claude`, `~/.t3`, `~/.agents`), and anything in your `keep` list are never modified.
2. **Safe junk.** Duplicate downloads of equal size, `.dmg`/`.pkg`/`.vsix` and zip-packaged app installers for already-installed apps (older than 24 hours and unmounted), unused installers older than 30 days, extracted `.zip` archives older than 7 days, broken symlinks, stale app-updater caches, superseded Playwright browser revisions, rebuildable dev caches (`~/.npm/_cacache`, `pip`, `pip/http`, `Homebrew/downloads`, `node-gyp`, `electron`) when the tool is not running, stale logs in `~/Documents/Code`, and caches from newly uninstalled apps move to quarantine.
3. **Organize.** Files in `~/Downloads` older than 7 days sort into category folders inside `~/Downloads` (`Videos`, `Images`, `Documents`, `Audio`, `Archives`, `Code`). Name collisions receive a numbered suffix instead of overwriting.
4. **Needs review.** Pre-existing orphaned app folders, dead `LaunchAgents`, browser-test caches (`puppeteer`, `chrome-devtools-mcp`, `ms-playwright-go`), oversized app caches over 2 GB (advisory only, clear inside the app), large downloaded videos (`>= 500 MB`), orphan saved-webpage `_files` folders, duplicate HEIC/JPEG copies, and loose files in `~` are never touched automatically. Decide in `macsweep review` to apply, trash, keep forever, or snooze for 30 days.

## Automatic upkeep and macOS privacy permissions

`macsweep schedule install` copies the runtime package to `~/.local/share/macsweep` (outside macOS TCC-protected `~/Documents`) and registers a `LaunchAgent` (`com.macsweep.upkeep`). It watches `/Applications` and `~/Applications` for uninstalled apps, runs hourly and every Sunday at 10:00 AM, waits 10 minutes before confirming an app uninstall so auto-updates do not false-trigger, and limits review notifications to at most one weekly digest.

If `~/.local/state/macsweep/launchd.log` logs `Permission denied scanning ~/Downloads` or `~/Desktop`, grant `/usr/bin/python3` access in macOS System Settings under Privacy & Security (Full Disk Access or Files & Folders).

## Native macOS app (menu bar and window)

`./app/build_app.sh --install` compiles a native SwiftUI app and installs it to `~/Applications/MacSweep.app`. It adds a menu bar icon and a full window with four views:

1. **Scan & Clean.** Displays Macintosh HD storage usage, runs Smart Scan (safe junk, Downloads organization, stale crash reports, SHA-256 duplicates, and large/old files), and quarantines safe junk with one click.
2. **Needs Review.** Filter by Caches & Apps, Large Files, Duplicates, or Other. Every item shows a plain-English title, risk badge, what it is, and what happens if deleted, automatically enriched and cached by your fastest local Ollama model.
3. **Undo & History.** Restore an entire run or any individual file from quarantine or its organized folder with one click, or move quarantine folders to macOS Trash.
4. **Auto Upkeep.** Toggle the background `LaunchAgent`, inspect or disable third-party user Startup Items (`~/Library/LaunchAgents`), manage permanent keep-forever paths with Finder pickers, check auto-selected Ollama status, and view the background log.

## Commands

```bash
macsweep scan                  # Read-only report of everything detected
macsweep scan --json           # Machine-readable report
macsweep clean                 # Dry-run of safe junk and Downloads organization
macsweep clean --apply         # Execute safe junk quarantine and organization moves
macsweep review                # Interactive triage for ambiguous items
macsweep advise                # Ask local Ollama for conservative review advice
macsweep history               # List past runs and restorable items
macsweep undo                  # Reverse the most recent applied run (or --run-id / --src)
macsweep purge                 # Preview quarantine folders ready to move to macOS Trash
macsweep purge --apply         # Move expired quarantine folders to macOS Trash
macsweep keep add <path>       # Protect a file or folder forever
macsweep status                # Show tracked apps, quarantine, keep list, and LaunchAgent state
macsweep schedule install      # Install runtime copy and enable LaunchAgent
macsweep schedule uninstall    # Disable and remove the LaunchAgent
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```
