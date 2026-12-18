#!/usr/bin/env bash
# Stage 4 (zero docker build / zero docker run): Validate Stage 1 OCI layout archives
# and metadata receipts, push immutable manifests to GHCR, and promote version/default
# tags strictly by verified digest (default tags only on monotonic stable releases).
set -euo pipefail

phase=${1:?Specify push, versions, defaults, or all}
metadata=${2:?Specify the OCI metadata directory}
case "$phase" in
  push|versions|defaults|all) ;;
  *) echo "Unknown promotion phase: $phase" >&2; exit 1 ;;
esac

image="ghcr.io/$(printf '%s' "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY required}" | tr '[:upper:]' '[:lower:]')"
commit=${GITHUB_SHA:?GITHUB_SHA required}
ref_name=${GITHUB_REF_NAME:?GITHUB_REF_NAME required}
promote_defaults=${CAGE_PROMOTE_DEFAULTS:-true}
variants_raw=${CAGE_DOCKER_VARIANTS:-"full slim agent"}
read -r -a variants <<< "$variants_raw"
if (( ${#variants[@]} == 0 )); then
  echo 'CAGE_DOCKER_VARIANTS must list at least one variant' >&2
  exit 1
fi
seen_variants=" "
for variant in "${variants[@]}"; do
  case "$variant" in
    full|slim|agent) ;;
    *) echo "Unknown Docker variant: $variant" >&2; exit 1 ;;
  esac
  if [[ "$seen_variants" == *" $variant "* ]]; then
    echo "Duplicate Docker variant: $variant" >&2
    exit 1
  fi
  seen_variants+="$variant "
done

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# Validate all selected variants completely before touching any remote tag.
for variant in "${variants[@]}"; do
  meta="$metadata/$variant.json"
  [[ -f $meta ]] || { echo "Missing Docker metadata: $meta" >&2; exit 1; }
  jq -e --arg image "$image" --arg commit "$commit" --arg variant "$variant" \
    '.schema == 1 and .variant == $variant and .image == $image and .commit == $commit and (.digest | test("^sha256:[a-f0-9]{64}$"))' \
    "$meta" >/dev/null || { echo "Invalid Docker metadata in $meta" >&2; exit 1; }

  if [[ $phase == push || $phase == all ]]; then
    archive=$(jq -r '.archive // empty' "$meta")
    expected_archive_sha=$(jq -r '.archiveSha256 // empty' "$meta")
    [[ -n $archive && $archive =~ ^[A-Za-z0-9._-]+$ ]] || { echo "Missing or invalid archive name in $meta" >&2; exit 1; }
    [[ $expected_archive_sha =~ ^[a-f0-9]{64}$ ]] || { echo "Missing or invalid archiveSha256 in $meta" >&2; exit 1; }
    archive_path="$metadata/$archive"
    [[ -f $archive_path && ! -L $archive_path ]] || { echo "Missing OCI archive: $archive_path" >&2; exit 1; }
    actual_archive_sha=$(sha256_file "$archive_path")
    if [[ $actual_archive_sha != "$expected_archive_sha" ]]; then
      echo "OCI archive SHA-256 mismatch for $archive: expected $expected_archive_sha, got $actual_archive_sha" >&2
      exit 1
    fi
  fi
done

push_oci_archive() {
  local archive_path=$1
  local target_ref=$2
  local expected_digest=$3
  local tool=${CAGE_OCI_TOOL:-}
  if [[ -z $tool ]]; then
    if command -v skopeo >/dev/null 2>&1; then
      tool=skopeo
    elif command -v regctl >/dev/null 2>&1; then
      tool=regctl
    else
      echo 'Either skopeo or regctl is required to push OCI archives without docker build/run' >&2
      exit 1
    fi
  fi

  case "$tool" in
    skopeo)
      local digest_file
      digest_file=$(mktemp "${TMPDIR:-/tmp}/cage-oci-digest.XXXXXX")
      trap 'rm -f "$digest_file"' RETURN
      skopeo copy --preserve-digests --digestfile "$digest_file" \
        "oci-archive:$archive_path" "docker://$target_ref"
      local pushed_digest
      pushed_digest=$(tr -d '[:space:]' < "$digest_file")
      if [[ -n $pushed_digest && $pushed_digest != "$expected_digest" ]]; then
        echo "Pushed digest mismatch for $target_ref: expected $expected_digest, got $pushed_digest" >&2
        exit 1
      fi
      ;;
    regctl)
      regctl image import "$target_ref" "$archive_path"
      local pushed_digest
      pushed_digest=$(regctl image digest "$target_ref" | tr -d '[:space:]')
      if [[ -n $pushed_digest && $pushed_digest != "$expected_digest" ]]; then
        echo "Pushed digest mismatch for $target_ref: expected $expected_digest, got $pushed_digest" >&2
        exit 1
      fi
      ;;
    *)
      echo "Unsupported CAGE_OCI_TOOL: $tool" >&2
      exit 1
      ;;
  esac
}

for variant in "${variants[@]}"; do
  if [[ $variant == full ]]; then
    suffix=
    latest=latest
  else
    suffix="-$variant"
    latest="$variant"
  fi
  meta="$metadata/$variant.json"
  digest=$(jq -r .digest "$meta")
  source="$image@$digest"

  if [[ $phase == push || $phase == all ]]; then
    archive=$(jq -r .archive "$meta")
    push_oci_archive "$metadata/$archive" "$image:sha-${commit}${suffix}" "$digest"
  fi

  if [[ $phase == versions || $phase == all ]]; then
    docker buildx imagetools create --prefer-index=false \
      --tag "$image:${ref_name}${suffix}" \
      --tag "$image:sha-${commit}${suffix}" "$source"
  fi

  if [[ $phase == defaults || $phase == all ]]; then
    if [[ $promote_defaults == true && $ref_name =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
      docker buildx imagetools create --prefer-index=false --tag "$image:$latest" "$source"
    fi
  fi
done
