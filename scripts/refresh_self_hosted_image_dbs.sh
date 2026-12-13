#!/usr/bin/env bash
# Rebuild the codacy-trivy images that Codacy Self-hosted releases from the last 6 months ship,
# with the vulnerability DB in ./cache and the OpenSSF index built in this pipeline, and push
# each over the same tag on Docker Hub. Self-hosted pulls Trivy's image before every scan, so
# installs get the new databases without upgrading.
#
# scripts/self_hosted_trivy_images.py lists the images. The tag that publish_dockerhub pushes
# in the same workflow (.previous_version) is skipped: that job already ships it with these
# databases.
#
# Each refreshed image keeps everything the published one has except /dist/cache/codacy-trivy
# (scripts/fresh_dbs_dockerfile.py), and is pushed only if its platform and configuration match
# the published image's. Multi-platform images are refused.
#
# Requires a docker login to Docker Hub.
set -euo pipefail

cd "$(dirname "$0")/.."

python3 -c 'import yaml' 2>/dev/null || python3 -m pip install --quiet pyyaml

images=$(python3 scripts/self_hosted_trivy_images.py)
if [[ -z "$images" ]]; then
  echo "No Self-hosted release from the last 6 months ships codacy-trivy"
  exit 0
fi

skip=""
if [[ -f .previous_version ]]; then
  skip="codacy/codacy-trivy:$(cat .previous_version)"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for image in $images; do
  if [[ "$image" == "$skip" ]]; then
    echo "Skipping $image: publish_dockerhub pushes it"
    continue
  fi

  echo "Refreshing the databases of $image"
  docker manifest inspect "$image" | python3 scripts/fresh_dbs_dockerfile.py single-platform
  docker pull --quiet "$image"
  docker image inspect "$image" > "$work/published.json"
  python3 scripts/fresh_dbs_dockerfile.py dockerfile "$work/published.json" > "$work/Dockerfile"
  platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}{{with .Variant}}/{{.}}{{end}}' "$image")

  docker build --pull --provenance=false --platform "$platform" -t "$image" -f "$work/Dockerfile" .
  docker image inspect "$image" > "$work/refreshed.json"
  python3 scripts/fresh_dbs_dockerfile.py same-config "$work/published.json" "$work/refreshed.json"

  docker push "$image"
done
