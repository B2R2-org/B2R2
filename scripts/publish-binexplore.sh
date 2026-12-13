#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PROJECT_PATH="$REPO_ROOT/src/RearEnd/BinExplore/B2R2.RearEnd.BinExplore.fsproj"
TEMPLATE_PATH="$REPO_ROOT/src/RearEnd/BinExplore/Packaging/macOS/Info.plist.template"
ICON_PATH="$REPO_ROOT/src/RearEnd/BinExplore/Assets/b2r2.icns"
VERSION_PATH="$REPO_ROOT/Directory.Build.props"

APP_NAME="BinExplore"
EXECUTABLE_NAME="$(basename "${PROJECT_PATH%.fsproj}")"
WINDOWS_EXECUTABLE_NAME="${EXECUTABLE_NAME}.exe"
ICON_FILE="$(basename "$ICON_PATH")"
CONFIGURATION="${CONFIGURATION:-Release}"
BUNDLE_ID="${BUNDLE_ID:-org.b2r2.binexplore}"
NO_RESTORE="${NO_RESTORE:-false}"
PUBLISH_ARCHIVES="${PUBLISH_ARCHIVES:-true}"
SYSROOT="${SYSROOT:-}"
ARCHIVE_ROOT="$REPO_ROOT/artifacts"
OUTPUT_ROOT="$REPO_ROOT/artifacts/binexplore"
NOTICE_FILES=(
  LICENSE.md
  THIRD-PARTY-NOTICES.txt
  third-party-notices
)
SUPPORTED_RIDS=(
  osx-arm64
  osx-x64
  linux-x64
  linux-arm64
  win-x64
  win-arm64
)

usage() {
  cat <<EOF >&2
Usage: $(basename "$0") [RID...]

With no RID, it publishes for the machine it runs on. Native AOT compiles
only for the OS it runs on, so every RID must be one of that OS.

Examples:
  $(basename "$0")
  $(basename "$0") osx-arm64 osx-x64
  SYSROOT=/crossrootfs/arm64 $(basename "$0") linux-arm64
  NO_RESTORE=true $(basename "$0") linux-x64
EOF
}

require_file() {
  local path="$1"
  if [[ ! -f "$path" ]]; then
    echo "Required file not found: $path" >&2
    exit 1
  fi
}

has_value() {
  local value="$1"
  shift
  local item
  for item in "$@"; do
    if [[ "$item" == "$value" ]]; then
      return 0
    fi
  done
  return 1
}

read_version() {
  local version
  version="$(sed -n 's:.*<VersionPrefix>\(.*\)</VersionPrefix>.*:\1:p' "$VERSION_PATH" | head -n 1)"
  if [[ -z "$version" ]]; then
    echo "0.0.0"
  else
    echo "$version"
  fi
}

host_os() {
  case "$(uname -s)" in
    Linux)
      echo linux
      ;;
    Darwin)
      echo osx
      ;;
    MINGW* | MSYS* | CYGWIN*)
      echo win
      ;;
    *)
      echo unknown
      ;;
  esac
}

host_rid() {
  case "$(uname -m)" in
    arm64 | aarch64)
      echo "$(host_os)-arm64"
      ;;
    *)
      echo "$(host_os)-x64"
      ;;
  esac
}

publish_project() {
  local rid="$1"
  local publish_dir="$OUTPUT_ROOT/publish/$rid"
  local publish_args=(
    "$PROJECT_PATH"
    -c "$CONFIGURATION"
    -r "$rid"
    -p:PublishAot=true
    -o "$publish_dir"
  )

  # Linked against the sysroot of an older Linux rather than the libraries of
  # the machine, the executable runs on distributions as old as the sysroot.
  if [[ -n "$SYSROOT" ]]; then
    publish_args+=(-p:SysRoot="$SYSROOT" -p:LinkerFlavor=lld)
  fi

  if [[ "$NO_RESTORE" == "true" ]]; then
    publish_args+=(--no-restore)
  fi

  rm -rf "$publish_dir"
  dotnet publish "${publish_args[@]}"
  require_file "$publish_dir/THIRD-PARTY-NOTICES.txt"
}

# Moves the debug symbols of the executable out of the publish directory, to
# be archived on their own, and drops the symbols and docs of the managed
# assemblies, which the native executable has no use for.
split_symbols() {
  local rid="$1"
  local publish_dir="$OUTPUT_ROOT/publish/$rid"
  local symbols_dir="$OUTPUT_ROOT/symbols/$rid/$APP_NAME-symbols"
  local name

  rm -rf "$OUTPUT_ROOT/symbols/$rid"
  mkdir -p "$symbols_dir"
  for name in "$EXECUTABLE_NAME.dbg" "$EXECUTABLE_NAME.dSYM" \
              "$EXECUTABLE_NAME.pdb"; do
    if [[ -e "$publish_dir/$name" ]]; then
      mv "$publish_dir/$name" "$symbols_dir/"
    fi
  done
  rm -f "$publish_dir"/*.pdb "$publish_dir"/*.xml
}

# Zips the named directory under the given root. The Git Bash of Windows has
# no zip, so 7-Zip, which Windows runners have, stands in for it there.
zip_dir() {
  local root="$1"
  local name="$2"
  local archive_path="$3"

  rm -f "$archive_path"
  if command -v zip >/dev/null 2>&1; then
    (cd "$root" && zip -qr "$archive_path" "$name")
  else
    (cd "$root" && 7z a -tzip -bso0 -bsp0 "$archive_path" "$name")
  fi
}

write_macos_plist() {
  local plist_path="$1"
  sed \
    -e "s|__APP_NAME__|$APP_NAME|g" \
    -e "s|__EXECUTABLE_NAME__|$EXECUTABLE_NAME|g" \
    -e "s|__ICON_FILE__|$ICON_FILE|g" \
    -e "s|__BUNDLE_IDENTIFIER__|$BUNDLE_ID|g" \
    -e "s|__APP_VERSION__|$APP_VERSION|g" \
    "$TEMPLATE_PATH" > "$plist_path"
}

package_macos() {
  local rid="$1"
  local publish_dir="$OUTPUT_ROOT/publish/$rid"
  local package_root="$OUTPUT_ROOT/$rid"
  local app_dir="$package_root/$APP_NAME.app"
  local contents_dir="$app_dir/Contents"
  local macos_dir="$contents_dir/MacOS"
  local resources_dir="$contents_dir/Resources"
  local archive_path="$ARCHIVE_ROOT/$APP_NAME-$rid.zip"
  local name

  if [[ ! -f "$publish_dir/$EXECUTABLE_NAME" ]]; then
    echo "Published executable not found: $publish_dir/$EXECUTABLE_NAME" >&2
    exit 1
  fi

  rm -rf "$package_root"
  mkdir -p "$macos_dir" "$resources_dir"

  cp -R "$publish_dir"/. "$macos_dir"/
  # Contents/MacOS holds code; the license and notices go with the resources.
  for name in "${NOTICE_FILES[@]}"; do
    mv "$macos_dir/$name" "$resources_dir/"
  done
  cp "$ICON_PATH" "$resources_dir/$ICON_FILE"
  write_macos_plist "$contents_dir/Info.plist"
  chmod +x "$macos_dir/$EXECUTABLE_NAME"

  if command -v codesign >/dev/null 2>&1; then
    codesign --force --deep --sign - "$app_dir"
  fi

  if [[ "$PUBLISH_ARCHIVES" == "true" ]]; then
    mkdir -p "$ARCHIVE_ROOT"
    rm -f "$archive_path"
    if command -v ditto >/dev/null 2>&1; then
      ditto -c -k --keepParent "$app_dir" "$archive_path"
    else
      (cd "$package_root" && zip -qr "$archive_path" "$APP_NAME.app")
    fi
  fi

  echo "Created $app_dir"
}

package_linux() {
  local rid="$1"
  local publish_dir="$OUTPUT_ROOT/publish/$rid"
  local package_root="$OUTPUT_ROOT/$rid"
  local dist_dir="$package_root/$APP_NAME"
  local archive_path="$ARCHIVE_ROOT/$APP_NAME-$rid.tar.gz"

  if [[ ! -f "$publish_dir/$EXECUTABLE_NAME" ]]; then
    echo "Published executable not found: $publish_dir/$EXECUTABLE_NAME" >&2
    exit 1
  fi

  rm -rf "$package_root"
  mkdir -p "$dist_dir"
  cp -R "$publish_dir"/. "$dist_dir"/
  chmod +x "$dist_dir/$EXECUTABLE_NAME"

  if [[ "$PUBLISH_ARCHIVES" == "true" ]]; then
    mkdir -p "$ARCHIVE_ROOT"
    rm -f "$archive_path"
    tar -C "$package_root" -czf "$archive_path" "$APP_NAME"
  fi

  echo "Created $dist_dir"
}

package_windows() {
  local rid="$1"
  local publish_dir="$OUTPUT_ROOT/publish/$rid"
  local package_root="$OUTPUT_ROOT/$rid"
  local dist_dir="$package_root/$APP_NAME"
  local archive_path="$ARCHIVE_ROOT/$APP_NAME-$rid.zip"

  if [[ ! -f "$publish_dir/$WINDOWS_EXECUTABLE_NAME" ]]; then
    echo "Published executable not found: $publish_dir/$WINDOWS_EXECUTABLE_NAME" >&2
    exit 1
  fi

  rm -rf "$package_root"
  mkdir -p "$dist_dir"
  cp -R "$publish_dir"/. "$dist_dir"/

  if [[ "$PUBLISH_ARCHIVES" == "true" ]]; then
    mkdir -p "$ARCHIVE_ROOT"
    zip_dir "$package_root" "$APP_NAME" "$archive_path"
  fi

  echo "Created $dist_dir"
}

package_rid() {
  local rid="$1"
  case "$rid" in
    osx-*)
      package_macos "$rid"
      ;;
    linux-*)
      package_linux "$rid"
      ;;
    win-*)
      package_windows "$rid"
      ;;
    *)
      echo "Unsupported RID: $rid" >&2
      exit 1
      ;;
  esac
}

archive_symbols() {
  local rid="$1"
  local symbols_root="$OUTPUT_ROOT/symbols/$rid"
  local name="$APP_NAME-symbols"
  local archive_base="$ARCHIVE_ROOT/$APP_NAME-$rid-symbols"

  mkdir -p "$ARCHIVE_ROOT"
  case "$rid" in
    linux-*)
      rm -f "$archive_base.tar.gz"
      tar -C "$symbols_root" -czf "$archive_base.tar.gz" "$name"
      ;;
    *)
      zip_dir "$symbols_root" "$name" "$archive_base.zip"
      ;;
  esac
}

require_file "$PROJECT_PATH"
require_file "$VERSION_PATH"
require_file "$TEMPLATE_PATH"
require_file "$ICON_PATH"

APP_VERSION="$(read_version)"

target_rids=()
if [[ $# -eq 0 ]]; then
  target_rids=("$(host_rid)")
else
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -*)
        usage
        exit 1
        ;;
      *)
        if ! has_value "$1" "${SUPPORTED_RIDS[@]}"; then
          echo "Unsupported RID: $1" >&2
          usage
          exit 1
        fi
        target_rids+=("$1")
        shift
        ;;
    esac
  done
fi

for rid in "${target_rids[@]}"; do
  if [[ "${rid%%-*}" != "$(host_os)" ]]; then
    echo "Native AOT cannot compile for $rid on this OS." >&2
    usage
    exit 1
  fi
done

for rid in "${target_rids[@]}"; do
  publish_project "$rid"
  split_symbols "$rid"
  package_rid "$rid"
  if [[ "$PUBLISH_ARCHIVES" == "true" ]]; then
    archive_symbols "$rid"
  fi
done
