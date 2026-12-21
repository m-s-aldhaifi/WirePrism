#!/usr/bin/env bash
set -euo pipefail

# No-sudo WirePrism installer (supports --prefix, --java, and --uninstall).
# Never modifies shell rc files; prints one-line PATH and completion reminders.

usage() {
  cat <<'EOF'
Usage: scripts/install.sh [--prefix <dir>] [--java <path/to/java>] [--uninstall]

Options:
  --prefix <dir>          Install root (default: ${HOME}/.local)
  --java <path/to/java>   Explicit JDK 21+ java binary recorded in installed launcher
  --uninstall             Remove installed launcher, JAR, and man page from <prefix>
  -h, --help              Show this help message
EOF
}

extract_java_major() {
  local java_cmd="$1"
  local ver_line
  ver_line="$("${java_cmd}" -version 2>&1 | head -n 1 || true)"
  if [[ "${ver_line}" =~ \"([0-9]+)\.([0-9]+) ]]; then
    local first="${BASH_REMATCH[1]}"
    local second="${BASH_REMATCH[2]}"
    if [ "${first}" -eq 1 ]; then
      printf '%s\n' "${second}"
    else
      printf '%s\n' "${first}"
    fi
    return 0
  fi
  if [[ "${ver_line}" =~ \"([0-9]+) ]]; then
    printf '%s\n' "${BASH_REMATCH[1]}"
    return 0
  fi
  return 1
}

PREFIX="${HOME}/.local"
JAVA_OVERRIDE=""
UNINSTALL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)
      if [ $# -lt 2 ]; then
        echo "ERROR: --prefix requires a directory argument." >&2
        exit 1
      fi
      PREFIX="$2"
      shift 2
      ;;
    --java)
      if [ $# -lt 2 ]; then
        echo "ERROR: --java requires a path to a java binary." >&2
        exit 1
      fi
      JAVA_OVERRIDE="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$1'." >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ -z "${PREFIX}" ] || [ "${PREFIX}" = "/" ]; then
  echo "ERROR: Invalid --prefix '${PREFIX}' (must be a non-empty, non-root directory)." >&2
  exit 1
fi
case "${PREFIX}" in
  *$'\n'*|*$'\r'*)
    echo "ERROR: --prefix must not contain control characters." >&2
    exit 1
    ;;
esac
while [ "${PREFIX}" != "/" ] && [ "${PREFIX%/}" != "${PREFIX}" ]; do
  PREFIX="${PREFIX%/}"
done
if [ -z "${PREFIX}" ] || [ "${PREFIX}" = "/" ]; then
  echo "ERROR: Invalid --prefix (must not resolve to '/')." >&2
  exit 1
fi

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -P "${SCRIPT_DIR}/.." && pwd)"
BIN_DIR="${PREFIX}/bin"
LIB_DIR="${PREFIX}/lib/wireprism"
MAN_DIR="${PREFIX}/share/man/man1"
LAUNCHER_DEST="${BIN_DIR}/wireprism"
JAR_DEST="${LIB_DIR}/wireprism.jar"
MAN_DEST="${MAN_DIR}/wireprism.1"

if [ "${UNINSTALL}" -eq 1 ]; then
  rm -f "${LAUNCHER_DEST}" "${JAR_DEST}" "${MAN_DEST}"
  for dir in "${LIB_DIR}" "${MAN_DIR}" "${PREFIX}/share/man" "${PREFIX}/share"; do
    if [ -d "${dir}" ]; then
      rmdir "${dir}" 2>/dev/null || true
    fi
  done
  echo "Uninstalled WirePrism from ${PREFIX}."
  exit 0
fi

SRC_JAR="${REPO_ROOT}/target/wireprism.jar"
SRC_LAUNCHER="${REPO_ROOT}/bin/wireprism"
SRC_MAN="${REPO_ROOT}/man/wireprism.1"

if [ ! -f "${SRC_JAR}" ]; then
  echo "ERROR: ${SRC_JAR} not found. Run 'mvn -B clean verify' first." >&2
  exit 1
fi
if [ ! -f "${SRC_LAUNCHER}" ]; then
  echo "ERROR: ${SRC_LAUNCHER} not found." >&2
  exit 1
fi

SELECTED_JAVA=""
if [ -n "${JAVA_OVERRIDE}" ]; then
  SELECTED_JAVA="${JAVA_OVERRIDE}"
elif [ -n "${WIREPRISM_JAVA:-}" ]; then
  SELECTED_JAVA="${WIREPRISM_JAVA}"
elif [ -n "${JAVA_HOME:-}" ] && [ -x "${JAVA_HOME}/bin/java" ]; then
  SELECTED_JAVA="${JAVA_HOME}/bin/java"
elif command -v java >/dev/null 2>&1; then
  SELECTED_JAVA="$(command -v java)"
fi

if [ -z "${SELECTED_JAVA}" ] || [ ! -f "${SELECTED_JAVA}" ] || [ ! -x "${SELECTED_JAVA}" ]; then
  echo "ERROR: Java 21+ executable not found. Pass --java /path/to/jdk-21/bin/java." >&2
  exit 1
fi

case "${JAVA_OVERRIDE}" in
  *$'\n'*|*$'\r'*)
    echo "ERROR: --java path must not contain control characters." >&2
    exit 1
    ;;
esac

JAVA_MAJOR="$(extract_java_major "${SELECTED_JAVA}" || echo 0)"
if ! [[ "${JAVA_MAJOR}" =~ ^[0-9]+$ ]] || [ "${JAVA_MAJOR}" -lt 21 ]; then
  echo "ERROR: WirePrism requires Java 21+ (found version '${JAVA_MAJOR}' at '${SELECTED_JAVA}')." >&2
  exit 1
fi

mkdir -p "${BIN_DIR}" "${LIB_DIR}"
TMP_JAR="$(mktemp "${LIB_DIR}/.wireprism.jar.XXXXXX")"
TMP_LAUNCHER="$(mktemp "${BIN_DIR}/.wireprism.XXXXXX")"
TMP_MAN=""
cleanup_tmp() {
  rm -f "${TMP_JAR}" "${TMP_LAUNCHER}"
  if [ -n "${TMP_MAN}" ]; then
    rm -f "${TMP_MAN}"
  fi
}
trap cleanup_tmp EXIT

cp "${SRC_JAR}" "${TMP_JAR}"
chmod 0644 "${TMP_JAR}"
mv -f "${TMP_JAR}" "${JAR_DEST}"

if [ -n "${JAVA_OVERRIDE}" ]; then
  # Single-quote the explicit --java path outside parameter expansion so spaces and metacharacters stay literal.
  ESCAPED_JAVA="${JAVA_OVERRIDE//\'/\'\\\'\'}"
  {
    printf '%s\n' '#!/usr/bin/env bash'
    printf "if [ -z \"\${WIREPRISM_JAVA:-}\" ]; then\n"
    printf "  export WIREPRISM_JAVA='%s'\n" "${ESCAPED_JAVA}"
    printf "fi\n"
    tail -n +2 "${SRC_LAUNCHER}"
  } > "${TMP_LAUNCHER}"
else
  cp "${SRC_LAUNCHER}" "${TMP_LAUNCHER}"
fi
chmod 0755 "${TMP_LAUNCHER}"
mv -f "${TMP_LAUNCHER}" "${LAUNCHER_DEST}"

INSTALLED_MAN=0
if [ -f "${SRC_MAN}" ]; then
  mkdir -p "${MAN_DIR}"
  TMP_MAN="$(mktemp "${MAN_DIR}/.wireprism.1.XXXXXX")"
  cp "${SRC_MAN}" "${TMP_MAN}"
  chmod 0644 "${TMP_MAN}"
  mv -f "${TMP_MAN}" "${MAN_DEST}"
  TMP_MAN=""
  INSTALLED_MAN=1
fi
trap - EXIT

echo "Installed WirePrism to:"
echo "  Launcher: ${LAUNCHER_DEST}"
echo "  JAR:      ${JAR_DEST}"
if [ "${INSTALLED_MAN}" -eq 1 ]; then
  echo "  Man page: ${MAN_DEST}"
fi
echo "  Java:     ${SELECTED_JAVA} (major ${JAVA_MAJOR})"

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo "Add to PATH: export PATH=\"${BIN_DIR}:\$PATH\""
    ;;
esac
if [ "${INSTALLED_MAN}" -eq 1 ]; then
  if command -v man >/dev/null 2>&1 && man -w wireprism >/dev/null 2>&1; then
    echo "Manual page: man wireprism"
  else
    echo "Manual page: man -l ${MAN_DEST}  (or add ${PREFIX}/share/man to MANPATH)"
  fi
fi
echo "Tab completion: source <(wireprism completion bash)  # or zsh"
