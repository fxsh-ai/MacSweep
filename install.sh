#!/usr/bin/env bash
set -euo pipefail

REPO="fxsh-ai/MacSweep"
APP_NAME="MacSweep"
ASSET_NAME="${APP_NAME}-macos.zip"
INSTALL_ROOT="${HOME}/Applications"
INSTALL_PATH="${INSTALL_ROOT}/${APP_NAME}.app"
FROM_SOURCE=false

for arg in "$@"; do
  case "$arg" in
    --from-source) FROM_SOURCE=true ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--from-source]" >&2
      exit 1
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "${APP_NAME} only runs on macOS 14 (Sonoma) or later." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

install_from_release() {
  local zip_url="https://github.com/${REPO}/releases/latest/download/${ASSET_NAME}"
  local zip_path="${TMP_DIR}/${ASSET_NAME}"
  echo "Downloading latest ${APP_NAME} release..."
  if ! curl -fsSL "$zip_url" -o "$zip_path" 2>/dev/null; then
    return 1
  fi
  ditto -x -k "$zip_path" "$TMP_DIR/extracted"
  local extracted_app="${TMP_DIR}/extracted/${APP_NAME}.app"
  if [[ ! -d "$extracted_app" ]]; then
    return 1
  fi
  mkdir -p "$INSTALL_ROOT"
  if pgrep -x "$APP_NAME" >/dev/null 2>&1; then
    pkill -x "$APP_NAME" || true
    sleep 1
  fi
  if [[ -d "$INSTALL_PATH" ]]; then
    /usr/bin/trash "$INSTALL_PATH"
  fi
  ditto "$extracted_app" "$INSTALL_PATH"
  xattr -cr "$INSTALL_PATH" 2>/dev/null || true
  echo "Installed ${INSTALL_PATH}"
  return 0
}

install_from_source() {
  if ! command -v swiftc >/dev/null 2>&1; then
    echo "Xcode Command Line Tools are required to build from source." >&2
    echo "Run: xcode-select --install" >&2
    exit 1
  fi
  local tar_url="https://github.com/${REPO}/archive/refs/heads/main.tar.gz"
  echo "Building ${APP_NAME} from source..."
  curl -fsSL "$tar_url" | tar -xz -C "$TMP_DIR"
  local src_dir
  src_dir="$(find "$TMP_DIR" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
  bash "${src_dir}/app/build_app.sh" --install
  xattr -cr "$INSTALL_PATH" 2>/dev/null || true
}

if [[ "$FROM_SOURCE" == false ]] && install_from_release; then
  :
else
  install_from_source
fi

echo ""
echo "Done. Launch with: open \"${INSTALL_PATH}\""

if ! command -v ollama >/dev/null 2>&1; then
  echo ""
  echo "Optional local AI (Ollama not found):"
  echo "  Scanning, cleaning, undo, and upkeep work without Ollama."
  echo "  To enable AI Chat and AI Needs Review notes:"
  echo "    1. Install Ollama from https://ollama.com/download (or: brew install --cask ollama)"
  echo "    2. Pull a model: ollama pull gemma3:4b   (best default, ~3.3 GB)"
  echo "       For 16 GB+ Macs: ollama pull qwen2.5:7b (stronger for AI Chat commands)"
elif ! curl -sf http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
  echo ""
  echo "Ollama is installed but not running. Open Ollama.app to enable AI Chat and AI review notes."
  echo "Recommended model: ollama pull gemma3:4b (or qwen2.5:7b on 16 GB+ Macs)."
fi
