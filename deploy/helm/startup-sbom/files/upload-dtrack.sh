#!/bin/sh
# Upload the newest CycloneDX SBOM of every scanned subject to Dependency-Track.
#
#   upload-dtrack.sh once   upload what is new and exit (CronJob)
#   upload-dtrack.sh loop   keep uploading every $INTERVAL seconds (DaemonSet)
#
# Needs DT_URL and DT_API_KEY; DT_CA optionally names a CA bundle. The API key is
# passed to curl on stdin, so it never appears in a process listing.
set -u

OUT="${OUT_DIR:-/out}"

upload_all() {
  rc=0
  for dir in "$OUT"/images/* "$OUT"/nodes/*/node "$OUT"/nodes/*/containers/*; do
    [ -f "$dir/LATEST" ] || continue
    run=$(cat "$dir/LATEST")
    bom="$dir/$run/sbom.cdx.json"
    [ -f "$bom" ] || continue
    [ "$(cat "$dir/UPLOADED" 2>/dev/null)" = "$run" ] && continue
    name=$(cat "$dir/project-name")
    version=$(cat "$dir/project-version")
    if printf 'X-Api-Key: %s\n' "$DT_API_KEY" |
      curl -sS --fail-with-body --proto '=https,http' ${DT_CA:+--cacert "$DT_CA"} \
        -H @- -X POST "${DT_URL%/}/api/v1/bom" \
        --form-string "projectName=$name" \
        --form-string "projectVersion=$version" \
        --form-string "autoCreate=true" \
        -F "bom=@$bom" >/dev/null; then
      printf '%s\n' "$run" >"$dir/UPLOADED"
      echo "dependency-track: uploaded $name $version ($run)"
    else
      echo "dependency-track: upload of $name $version failed" >&2
      rc=1
    fi
  done
  return $rc
}

case "${1:-once}" in
  once) upload_all ;;
  loop)
    while :; do
      upload_all
      sleep "${INTERVAL:-300}"
    done
    ;;
  *)
    echo "usage: upload-dtrack.sh once|loop" >&2
    exit 2
    ;;
esac
