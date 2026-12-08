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

# Export the two dominant native stages, not the full toolkit's intermediate
# compiler and module trees. Tags share blobs in one bounded OCI store.
# Both targets already ran during the verified core build.
for stage in openssl-build glibc-build; do
  docker buildx build --progress plain --target "$stage" \
    --cache-to "type=local,dest=$export_dir,tag=$stage,mode=min,compression=zstd" \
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
    echo "::notice::Optional $stage cache export failed; verified images are unaffected"
    exit 0
  fi
  export_pid=""
  if [[ ! -f "$export_dir/index.json" ]] || (( $(du -sb "$export_dir" | cut -f1) > max_bytes )); then
    echo '::notice::Skipping incomplete or oversized cache'
    exit 0
  fi
done
# Never publish a store missing either selected stage.
for stage in openssl-build glibc-build; do
  if ! jq -er --arg stage "$stage" \
      '[.manifests[] | select(.annotations["org.opencontainers.image.ref.name"] == $stage) | .digest]
       | select(length == 1) | .[0] | select(test("^sha256:[0-9a-f]{64}$"))' "$export_dir/index.json" >/dev/null; then
    echo '::notice::Skipping cache with incomplete stage index'
    exit 0
  fi
done
if [[ ! -f "$export_dir/index.json" ]] || (( $(du -sb "$export_dir" | cut -f1) > max_bytes )); then
  echo '::notice::Skipping incomplete or oversized cache'
  exit 0
fi
rm -rf "$cache_dir"
mv "$export_dir" "$cache_dir"
echo "Prepared $(du -sb "$cache_dir" | cut -f1) bytes of build cache in ${SECONDS}s."
echo 'ready=true' >> "$GITHUB_OUTPUT"
