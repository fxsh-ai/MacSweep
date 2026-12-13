# MacSweep

MacSweep is a local macOS cleanup and organization app and CLI written in SwiftUI and Python 3 using the standard library. It never calls `rm -rf`. Removals move into `~/.local/state/macsweep/quarantine`, where `macsweep undo` can restore them for 14 days. After 14 days, `macsweep purge --apply` moves expired quarantine folders to macOS Trash using `/usr/bin/trash -s`. Empty macOS Trash to reclaim disk space.

## Requirements

- macOS 14 Sonoma or later.
- Apple Silicon or Intel Mac. Releases include a Universal binary, and source builds compile for the host architecture. Windows and Linux are not supported.
- Python 3 at `/usr/bin/python3`, included with macOS or Xcode Command Line Tools.
- Optional local [Ollama](https://ollama.com) for Ask AI and AI-written Review descriptions.

## Install

### One-line install

```bash
curl -fsSL https://raw.githubusercontent.com/fxsh-ai/MacSweep/main/install.sh | bash
open ~/Applications/MacSweep.app
```

This script downloads the latest GitHub Release zip to `~/Applications/MacSweep.app`, or builds from source if no release is published, and clears the macOS download quarantine attribute.

### Manual download from GitHub Releases

1. Download `MacSweep-macos.zip` from the Releases page and unzip it.
2. Drag `MacSweep.app` into `/Applications` or `~/Applications`.
3. Because MacSweep is not Apple-notarized, macOS Gatekeeper blocks the first launch. Run `xattr -cr ~/Applications/MacSweep.app` in Terminal, or open the app once, click Done, and click Open Anyway in Privacy & Security inside System Settings.

### Build from source

Building from source requires Xcode Command Line Tools, installed with `xcode-select --install`.

```bash
git clone https://github.com/fxsh-ai/MacSweep.git
cd MacSweep
./app/build_app.sh --install
open ~/Applications/MacSweep.app
```

To package a Universal release zip at `build/MacSweep-macos.zip`:

```bash
./app/build_app.sh --universal --release
```

## Local AI via Ollama

Smart Scan, Review with built-in rules, Undo & History, and automatic upkeep work without Ollama.

To enable Ask AI and AI-written Review notes locally on your Mac:

1. Install [Ollama](https://ollama.com/download) or run `brew install --cask ollama`, then open `Ollama.app`.
2. Pull one of the recommended models.

| Model | Size | Best for |
| --- | --- | --- |
| `gemma3:4b` | ~3.3 GB | Default choice on 8 GB or more RAM for Review notes and general chat. |
| `qwen2.5:7b` | ~4.7 GB | Ask AI commands on 16 GB or more RAM with stronger instruction following. |
| `llama3.2:3b` | ~2.0 GB | Lightest option for Macs with less memory. |

```bash
ollama pull gemma3:4b
```

MacSweep detects local Ollama models and selects the fastest installed model for Review notes and the largest installed model for Ask AI commands. When Ollama is not installed, the Ask AI view shows a setup card with download and copy buttons.

## How it classifies files

MacSweep separates detected items into four tiers.

1. **Protected.** System paths, git repositories, credentials such as `.env`, `.pem`, `.key`, and `~/.ssh`, mounted disk images, and media libraries in `~/Downloaded Movies`, `~/Movies`, `~/Pictures`, and `~/Music` are never modified. AI and tool state in `~/.ollama`, `~/.gemini`, `~/.claude`, `~/.t3`, and `~/.agents` and paths in your `keep` list are also never modified.
2. **Safe junk.** Duplicate downloads of equal size, unmounted installers older than 24 hours for already-installed apps, unused installers older than 30 days, extracted `.zip` archives older than 7 days, broken symlinks, and stale app-updater caches move to quarantine. Superseded Playwright browser revisions, rebuildable dev caches when the tool is not running, stale logs in `~/Documents/Code`, and caches from newly uninstalled apps also move to quarantine.
3. **Organize.** Files in `~/Downloads` older than 7 days sort into `Videos`, `Images`, `Documents`, `Audio`, `Archives`, and `Code` folders inside `~/Downloads`. Name collisions get a numbered suffix instead of overwriting existing files.
4. **Needs review.** Pre-existing orphaned app folders, dead `LaunchAgents`, browser-test caches, oversized app caches over 2 GB, downloaded videos 500 MB or larger, orphan saved-webpage `_files` folders, duplicate HEIC and JPEG copies, and loose files in `~` are never touched automatically. Decide in `macsweep review` or the Review view to apply, trash, keep forever, or snooze for 30 days.

## Automatic upkeep and macOS privacy permissions

`macsweep schedule install` copies the runtime package to `~/.local/share/macsweep`, outside macOS TCC-protected `~/Documents`, and registers the `com.macsweep.upkeep` `LaunchAgent`. It watches `/Applications` and `~/Applications` for uninstalled apps, runs hourly and every Sunday at 10:00 AM, waits 10 minutes before confirming an app uninstall so auto-updates do not false-trigger, and limits review notifications to one weekly digest.

If `~/.local/state/macsweep/launchd.log` logs permission errors scanning `~/Downloads` or `~/Desktop`, grant `/usr/bin/python3` Full Disk Access or Files & Folders access in Privacy & Security inside System Settings.

## Native macOS app

`./app/build_app.sh --install` compiles a native SwiftUI app and installs it to `~/Applications/MacSweep.app`. It adds a menu bar icon and a window with five views.

1. **Smart Scan.** Displays Macintosh HD storage usage, runs a scan for safe junk, Downloads organization, stale crash reports, SHA-256 duplicates, and large or old files, and quarantines safe junk in one click.
2. **Review.** Filters items by category and shows a plain-English title, risk badge, description, and deletion impact, enriched and cached by your fastest local Ollama model when available.
3. **Ask AI.** Runs natural-language cleanup and organization instructions in a persistent local Ollama conversation and tracks modified files with undo support.
4. **Undo & History.** Restores an entire run or an individual file from quarantine or its organized folder, or moves quarantine folders to macOS Trash.
5. **Settings.** Toggles the background `LaunchAgent`, inspects or disables third-party user Startup Items in `~/Library/LaunchAgents`, manages permanent keep-forever paths with Finder pickers, checks Ollama status, and shows the background log.

## Commands

```bash
macsweep scan                  # Read-only report of everything detected
macsweep scan --json           # Machine-readable report
macsweep clean                 # Dry-run of safe junk and Downloads organization
macsweep clean --apply         # Execute safe junk quarantine and organization moves
macsweep review                # Interactive triage for ambiguous items
macsweep advise                # Ask local Ollama for conservative review advice
macsweep command "<instruction>"  # Run a natural-language cleanup instruction via Ollama
macsweep chat --message "<text>"  # Send a message in a persistent local Ollama conversation
macsweep history               # List past runs and restorable items
macsweep undo                  # Reverse the most recent applied run, or pass --run-id or --src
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
