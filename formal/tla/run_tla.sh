#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# Portable TLA+ TLC verification runner obeying XDG Base Directory Spec v0.8.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"

# Resolve tla2tools.jar: explicit TLA2TOOLS_JAR > valid absolute XDG_DATA_HOME > $HOME/.local/share
JAR="${TLA2TOOLS_JAR:-}"
if [ -z "$JAR" ]; then
  case "${XDG_DATA_HOME:-}" in
    /*) JAR="${XDG_DATA_HOME}/tla/tla2tools.jar" ;;
    *)  JAR="${HOME}/.local/share/tla/tla2tools.jar" ;;
  esac
fi

if [ ! -f "$JAR" ]; then
  echo "ERROR: tla2tools.jar not found at: $JAR" >&2
  echo "Set TLA2TOOLS_JAR or place tla2tools.jar under \$XDG_DATA_HOME/tla/." >&2
  exit 1
fi

# Resolve Java runtime portably (handles macOS /usr/bin/java stub cleanly)
JAVA_CMD="${JAVA_BIN:-}"
if [ -z "$JAVA_CMD" ]; then
  if [ -n "${JAVA_HOME:-}" ] && [ -x "${JAVA_HOME}/bin/java" ]; then
    JAVA_CMD="${JAVA_HOME}/bin/java"
  elif [ -x "/opt/homebrew/opt/openjdk@21/bin/java" ]; then
    JAVA_CMD="/opt/homebrew/opt/openjdk@21/bin/java"
  elif [ -x "/opt/homebrew/opt/openjdk/bin/java" ]; then
    JAVA_CMD="/opt/homebrew/opt/openjdk/bin/java"
  else
    JAVA_CMD="java"
  fi
fi

for spec in XNU_SPTM_TXM CHERI_CapabilityMachine Linux_KSPP_Boundaries Xous_Sv32_IPC; do
  echo "[TLA+ TLC] Model checking ${spec}.tla ..."
  "$JAVA_CMD" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
    -workers auto -cleanup -config "${spec}.cfg" "${spec}.tla"
done
