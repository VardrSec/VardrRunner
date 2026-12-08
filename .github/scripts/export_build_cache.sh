#!/usr/bin/env bash
# Persist intermediate native build layers without filling the runner or cache.
set -euo pipefail

cache_dir="$RUNNER_TEMP/runner-build-cache"
export_dir="$RUNNER_TEMP/runner-build-cache-new"
max_bytes=$((4 * 1024 * 1024 * 1024))
reserve_bytes=$((2 * 1024 * 1024 * 1024))
export_pid=""
echo 'ready=false' >> "$GITHUB_OUTPUT"

cleanup() {
  if [[ -n "$export_pid" ]] && kill -0 "$export_pid" 2>/dev/null; then
    kill "$export_pid" 2>/dev/null || true
    wait "$export_pid" 2>/dev/null || true
  fi
  rm -rf "$export_dir"
}
trap cleanup EXIT
trap 'exit 0' INT TERM
rm -rf "$export_dir"

free_bytes() {
  local blocks block_size
  read -r blocks block_size < <(stat -f -c '%a %S' "$RUNNER_TEMP")
  echo "$((blocks * block_size))"
}

if (( $(free_bytes) < max_bytes + reserve_bytes )); then
  echo '::notice::Skipping optional cache export: insufficient disk headroom'
  exit 0
fi

# Reuse the builder already used for both verified images. mode=max keeps the
# native source-build stages that inline/final-image caches would omit.
docker buildx build --target toolkit --build-context gate=./.gate-source \
  --cache-to "type=local,dest=$export_dir,mode=max,ignore-error=true" \
  --output type=cacheonly . &
export_pid=$!
while kill -0 "$export_pid" 2>/dev/null; do
  cache_bytes=0
  if [[ -d "$export_dir" ]]; then
    cache_bytes=$(du -sb "$export_dir" | cut -f1)
  fi
  if (( cache_bytes > max_bytes || $(free_bytes) < reserve_bytes )); then
    echo '::notice::Discarding optional cache export: size or disk budget reached'
    exit 0
  fi
  sleep 2
done
if ! wait "$export_pid"; then
  echo '::notice::Optional cache export failed; verified images are unaffected'
  exit 0
fi
export_pid=""
if [[ ! -f "$export_dir/index.json" ]] || (( $(du -sb "$export_dir" | cut -f1) > max_bytes )); then
  echo '::notice::Skipping incomplete or oversized cache'
  exit 0
fi
rm -rf "$cache_dir"
mv "$export_dir" "$cache_dir"
echo "Prepared $(du -sb "$cache_dir" | cut -f1) bytes of build cache in ${SECONDS}s."
echo 'ready=true' >> "$GITHUB_OUTPUT"
