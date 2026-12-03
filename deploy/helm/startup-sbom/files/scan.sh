#!/bin/sh
# Scan driver for the startup-sbom Helm chart.
#
#   scan.sh images FILE -- SCAN_ARGS...   scan every "name ref@digest" line of FILE once
#   scan.sh node -- SCAN_ARGS...          scan the node root (and running containers)
#                                         every $INTERVAL seconds, forever
#
# Each run goes to <subject>/<stamp>.partial and is renamed when the scan finished.
# <subject>/LATEST names the newest finished run; project-name and project-version
# are read by the uploaders. A failed scan is logged and skipped, never published.
set -u
umask 002

OUT="${OUT_DIR:-/out}"
KEEP="${KEEP_RUNS:-5}"
HOST="${HOST_ROOT:-/host}"
failures=0

stamp() { date -u +%Y%m%dT%H%M%SZ; }

# Folder-safe version of a name (registry refs and container ids).
slug() { printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-100; }

# Delete all but the newest $KEEP finished runs of a subject.
prune() {
  [ "$KEEP" -gt 0 ] 2>/dev/null || return 0
  ls -1 "$1" | grep -E '^[0-9]{8}T[0-9]{6}Z$' | sort -r | tail -n +"$((KEEP + 1))" |
    while read -r old; do rm -rf "${1:?}/$old"; done
}

# scan_one SUBJECT_DIR TARGET PROJECT_NAME PROJECT_VERSION [SCAN_ARGS...]
scan_one() {
  subject=$1 target=$2 name=$3 version=$4
  shift 4
  run=$(stamp)
  mkdir -p "$subject" || { failures=$((failures + 1)); return 0; }
  rm -rf "$subject/$run.partial"
  echo "startup-sbom: scanning $target"
  startup-sbom scan "$target" --no-live -o "$subject/$run.partial" "$@" </dev/null
  rc=$?
  # Exit 1 only means a --fail-on threshold was reached; the reports are complete.
  if [ "$rc" -gt 1 ]; then
    echo "startup-sbom: scan of $target failed (exit $rc)" >&2
    rm -rf "$subject/$run.partial"
    failures=$((failures + 1))
    return 0
  fi
  rm -rf "$subject/$run" # a run that finished within the same second
  mv "$subject/$run.partial" "$subject/$run"
  # Reports are written 0600; the uploaders share the pod's group, not the user.
  chmod -R g+rX "$subject/$run"
  printf '%s\n' "$name" >"$subject/project-name"
  printf '%s\n' "$version" >"$subject/project-version"
  printf '%s\n' "$run" >"$subject/LATEST"
  prune "$subject"
}

scan_images() {
  file=$1
  shift
  while read -r name target; do
    case "$name" in '' | '#'*) continue ;; esac
    scan_one "$OUT/images/$(slug "$name")" "registry:$target" "${target%@*}" "${target##*@}" "$@"
  done <"$file"
  echo "startup-sbom: done, $failures failed scan(s)"
  [ "$failures" -eq 0 ]
}

scan_node() {
  node="${NODE_NAME:-node}"
  base="$OUT/nodes/$(slug "$node")"
  while :; do
    failures=0
    scan_one "$base/node" "dir:$HOST" "node/$node" "rootfs" "$@"
    if [ -n "${TASK_DIR:-}" ]; then
      for rootfs in "$HOST$TASK_DIR"/*/rootfs; do
        [ -d "$rootfs" ] || continue
        id=$(basename "$(dirname "$rootfs")")
        scan_one "$base/containers/$(slug "$id")" "dir:$rootfs" \
          "node/$node/container/$id" "rootfs" "$@"
      done
    fi
    echo "startup-sbom: node pass done, $failures failed scan(s); next in ${INTERVAL:-86400}s"
    sleep "${INTERVAL:-86400}"
  done
}

mode="${1:-}"
[ $# -gt 0 ] && shift
case "$mode" in
  images)
    file="${1:?targets file}"
    shift
    [ "${1:-}" = "--" ] && shift
    scan_images "$file" "$@"
    ;;
  node)
    [ "${1:-}" = "--" ] && shift
    scan_node "$@"
    ;;
  *)
    echo "usage: scan.sh images FILE -- SCAN_ARGS... | scan.sh node -- SCAN_ARGS..." >&2
    exit 2
    ;;
esac
