#!/usr/bin/env bash
# Rebuild the codacy-trivy image deployed in the current AWS account's ECR with the
# vulnerability DB in ./cache and the OpenSSF index built in this pipeline, and push
# it over the same tag.
#
# The deployed tag is the one pushed most recently: codacy-tools pushes a tag when it
# deploys it, and this script re-pushes it on every run.
#
# Requires ECR_URL and a docker login to it (codacy/publish_docker with ecr_login).
set -euo pipefail

cd "$(dirname "$0")/.."

repository=codacy/codacy-trivy

tag=$(aws ecr describe-images --repository-name "$repository" --filter tagStatus=TAGGED \
  --query 'sort_by(imageDetails,&imagePushedAt)[-1].imageTags[0]' --output text)
if [[ -z "$tag" || "$tag" == "None" ]]; then
  echo "No tagged $repository image in $ECR_URL"
  exit 1
fi
image="$ECR_URL/$repository:$tag"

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

untagged=$(aws ecr list-images --repository-name "$repository" --filter tagStatus=UNTAGGED \
  --query 'imageIds[*].imageDigest' --output text)
if [[ -n "$untagged" && "$untagged" != "None" ]]; then
  echo "Deleting untagged images from $repository"
  image_ids=()
  for digest in $untagged; do
    image_ids+=("imageDigest=$digest")
  done
  aws ecr batch-delete-image --repository-name "$repository" --image-ids "${image_ids[@]}"
fi
