#!/usr/bin/env python3
"""
Helps scripts/refresh_self_hosted_image_dbs.sh refresh a published codacy-trivy image's databases.

The refreshed image keeps everything the published one has (its files, user, environment,
command and the rest of its configuration) except /dist/cache/codacy-trivy, which comes from
this pipeline's cache/ and OpenSSF index. It starts from scratch rather than from the published
image, so the replaced databases don't pile up as extra layers with every refresh.

Usage:
  fresh_dbs_dockerfile.py dockerfile PUBLISHED.json
      Prints the Dockerfile. PUBLISHED.json is `docker image inspect` of the published image.
  fresh_dbs_dockerfile.py same-config PUBLISHED.json REFRESHED.json
      Fails if the two images' platform or configuration differ.
  fresh_dbs_dockerfile.py single-platform < MANIFEST.json
      Fails for a multi-platform image (`docker manifest inspect`): a rebuild would keep one
      platform and drop the others.
"""

import json
import sys

REPOSITORY = "codacy/codacy-trivy"
CACHE_DIR = "dist/cache/codacy-trivy"
CONFIG_KEYS = ["Env", "Entrypoint", "Cmd", "User", "WorkingDir", "Labels", "ExposedPorts", "Volumes", "StopSignal"]
PLATFORM_KEYS = ["Os", "Architecture", "Variant"]


def inspect(path):
    with open(path) as file:
        return json.load(file)[0]


def quoted(value):
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
    return f'"{escaped}"'


def dockerfile(published_path):
    image = inspect(published_path)
    digests = [d for d in image.get("RepoDigests") or [] if d.startswith(f"{REPOSITORY}@")]
    if not digests:
        sys.exit(f"{published_path}: no {REPOSITORY} digest, pull the image first")
    config = image.get("Config") or {}

    lines = [
        "# syntax=docker/dockerfile:1.19",  # the first with COPY --exclude outside labs
        f"FROM {digests[0]} AS published",
        "FROM scratch",
        f"COPY --from=published --exclude={CACHE_DIR} / /",
        f"COPY --chown=docker:docker cache/ /{CACHE_DIR}",
        "COPY --chown=docker:docker openssf-malicious-packages/openssf-malicious-packages-index.json.gz"
        f" /{CACHE_DIR}/openssf-malicious-packages-index.json.gz",
    ]
    for variable in config.get("Env") or []:
        name, _, value = variable.partition("=")
        lines.append(f"ENV {name}={quoted(value)}")
    for name, value in (config.get("Labels") or {}).items():
        lines.append(f"LABEL {quoted(name)}={quoted(value)}")
    for port in config.get("ExposedPorts") or {}:
        lines.append(f"EXPOSE {port}")
    if config.get("Volumes"):
        lines.append(f"VOLUME {json.dumps(sorted(config['Volumes']))}")
    if config.get("WorkingDir"):
        lines.append(f"WORKDIR {config['WorkingDir']}")
    if config.get("User"):
        lines.append(f"USER {config['User']}")
    if config.get("StopSignal"):
        lines.append(f"STOPSIGNAL {config['StopSignal']}")
    if config.get("Entrypoint"):
        lines.append(f"ENTRYPOINT {json.dumps(config['Entrypoint'])}")
    if config.get("Cmd"):
        lines.append(f"CMD {json.dumps(config['Cmd'])}")
    print("\n".join(lines))


def same_config(published_path, refreshed_path):
    def summary(image):
        config = dict(image.get("Config") or {})
        # No working directory and / are the same; BuildKit writes / for an image built from scratch
        config["WorkingDir"] = config.get("WorkingDir") or "/"
        return {key: image.get(key) or None for key in PLATFORM_KEYS} | {
            key: config.get(key) or None for key in CONFIG_KEYS
        }

    published, refreshed = summary(inspect(published_path)), summary(inspect(refreshed_path))
    differences = [key for key in published if published[key] != refreshed[key]]
    if differences:
        for key in differences:
            print(f"{key}: published {published[key]!r}, refreshed {refreshed[key]!r}")
        sys.exit("The refreshed image's configuration differs from the published one")


def single_platform():
    manifest = json.load(sys.stdin)
    platforms = [
        m.get("platform", {})
        for m in manifest.get("manifests") or []
        if m.get("platform", {}).get("architecture") not in (None, "unknown")
    ]
    if len(platforms) > 1:
        sys.exit(f"Multi-platform image ({len(platforms)} platforms): refreshing it would drop all but one")


if __name__ == "__main__":
    command, arguments = sys.argv[1], sys.argv[2:]
    if command == "dockerfile":
        dockerfile(*arguments)
    elif command == "same-config":
        same_config(*arguments)
    elif command == "single-platform":
        single_platform()
    else:
        sys.exit(__doc__)
