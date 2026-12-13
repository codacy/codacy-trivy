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

for image in $images; do
  if [[ "$image" == "$skip" ]]; then
    echo "Skipping $image: publish_dockerhub pushes it"
    continue
  fi

  echo "Refreshing the databases of $image"
  docker build --pull -t "$image" --build-arg DEPLOYED_IMAGE="$image" -f - . <<'EOF'
ARG DEPLOYED_IMAGE
FROM ${DEPLOYED_IMAGE} AS deployed

FROM busybox

RUN adduser -u 2004 -D docker

COPY --from=deployed --chown=docker:docker /dist/bin /dist/bin
COPY --from=deployed --chown=docker:docker /docs /docs
COPY --chown=docker:docker cache/ /dist/cache/codacy-trivy
COPY --chown=docker:docker openssf-malicious-packages/openssf-malicious-packages-index.json.gz /dist/cache/codacy-trivy/openssf-malicious-packages-index.json.gz

CMD [ "/dist/bin/codacy-trivy" ]
EOF
  docker push "$image"
done
