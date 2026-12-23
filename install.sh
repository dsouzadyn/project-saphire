#!/bin/sh
set -e

# Sapphire Universal Installer
# Usage: curl -fsSL https://raw.githubusercontent.com/dsouzadyn/project-saphire/main/install.sh | sh

GITHUB_REPO="dsouzadyn/project-saphire"
INSTALL_DIR="/usr/local/bin"

# Determine OS
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$OS" in
  darwin) OS="darwin" ;;
  linux)  OS="linux" ;;
  *)
    echo "Error: Unsupported operating system: $OS"
    exit 1
    ;;
esac

# Determine Architecture
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)   ARCH="amd64" ;;
  arm64|aarch64)  ARCH="arm64" ;;
  *)
    echo "Error: Unsupported CPU architecture: $ARCH"
    exit 1
    ;;
esac

echo "==> Detected Platform: ${OS}/${ARCH}"

# Fallback install dir if /usr/local/bin is not writable and not running as root
if [ ! -w "$INSTALL_DIR" ] && [ "$(id -u)" -ne 0 ]; then
  INSTALL_DIR="$HOME/.local/bin"
  mkdir -p "$INSTALL_DIR"
  echo "==> Notice: /usr/local/bin is not writable. Installing to $INSTALL_DIR"
fi

# Fetch latest release version from GitHub API
VERSION="${SAPPHIRE_VERSION:-}"
if [ -z "$VERSION" ]; then
  LATEST_JSON=$(curl -fsSL "https://api.github.com/repos/${GITHUB_REPO}/releases/latest" 2>/dev/null || true)
  VERSION=$(echo "$LATEST_JSON" | grep '"tag_name":' | head -n 1 | cut -d '"' -f 4 || true)
fi

# If no release published yet on private repo, build from source if go is installed
if [ -z "$VERSION" ]; then
  echo "==> No prebuilt binary release tag found on GitHub."
  if command -v go >/dev/null 2>&1; then
    echo "==> Building sapphire from source using local Go toolchain..."
    TMP_DIR=$(mktemp -d)
    trap 'rm -rf "$TMP_DIR"' EXIT
    git clone --depth 1 "https://github.com/${GITHUB_REPO}.git" "$TMP_DIR/sapphire"
    (cd "$TMP_DIR/sapphire" && go build -trimpath -ldflags="-s -w" -o "$INSTALL_DIR/sapphire" cmd/sapphire/main.go)
    echo "==> Successfully installed sapphire to $INSTALL_DIR/sapphire"
    "$INSTALL_DIR/sapphire" -h 2>&1 | head -n 3
    exit 0
  else
    echo "Error: Could not fetch prebuilt release artifact and Go is not installed locally."
    exit 1
  fi
fi

# Strip leading 'v' if present
VERSION_NUM=$(echo "$VERSION" | sed 's/^v//')
TARBALL="sapphire_${VERSION_NUM}_${OS}_${ARCH}.tar.gz"
DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}/${TARBALL}"

echo "==> Downloading Sapphire ${VERSION} from ${DOWNLOAD_URL}..."
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

curl -fsSL "$DOWNLOAD_URL" -o "$TMP_DIR/$TARBALL"
tar -xzf "$TMP_DIR/$TARBALL" -C "$TMP_DIR"

if [ -w "$INSTALL_DIR" ]; then
  mv "$TMP_DIR/sapphire" "$INSTALL_DIR/sapphire"
else
  sudo mv "$TMP_DIR/sapphire" "$INSTALL_DIR/sapphire"
fi

chmod +x "$INSTALL_DIR/sapphire"
echo "==> Successfully installed sapphire to $INSTALL_DIR/sapphire"
echo ""
echo "Verify installation:"
echo "  sapphire -h"
