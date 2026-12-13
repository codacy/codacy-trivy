#!/usr/bin/env python3
"""Helps scripts/refresh_self_hosted_image_dbs.sh refresh a published codacy-trivy image's databases.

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
OPENSSF_INDEX = "openssf-malicious-packages/openssf-malicious-packages-index.json.gz"
PLATFORM_KEYS = ["Os", "Architecture", "Variant"]


def quoted(value):
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
    return f'"{escaped}"'


# The image configuration the refreshed image restores, as Dockerfile instructions. ENTRYPOINT
# comes before CMD, since ENTRYPOINT resets CMD.
INSTRUCTIONS = {
    "Env": lambda env: [f"ENV {name}={quoted(value)}" for name, _, value in (v.partition("=") for v in env)],
    "Labels": lambda labels: [f"LABEL {quoted(name)}={quoted(value)}" for name, value in labels.items()],
    "ExposedPorts": lambda ports: [f"EXPOSE {port}" for port in ports],
    "Volumes": lambda volumes: [f"VOLUME {json.dumps(sorted(volumes))}"],
    "WorkingDir": lambda directory: [f"WORKDIR {directory}"],
    "User": lambda user: [f"USER {user}"],
    "StopSignal": lambda signal: [f"STOPSIGNAL {signal}"],
    "Entrypoint": lambda entrypoint: [f"ENTRYPOINT {json.dumps(entrypoint)}"],
    "Cmd": lambda cmd: [f"CMD {json.dumps(cmd)}"],
}


def inspect(path):
    with open(path, encoding="utf-8") as file:
        return json.load(file)[0]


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
        f"COPY --chown=docker:docker {OPENSSF_INDEX} /{CACHE_DIR}/{OPENSSF_INDEX.split('/')[-1]}",
    ]
    for key, render in INSTRUCTIONS.items():
        if config.get(key):
            lines += render(config[key])
    print("\n".join(lines))


def summary(image):
    config = dict(image.get("Config") or {})
    # No working directory and / are the same; BuildKit writes / for an image built from scratch
    config["WorkingDir"] = config.get("WorkingDir") or "/"
    platform = {key: image.get(key) or None for key in PLATFORM_KEYS}
    return platform | {key: config.get(key) or None for key in INSTRUCTIONS}


def same_config(published_path, refreshed_path):
    published, refreshed = summary(inspect(published_path)), summary(inspect(refreshed_path))
    differences = [key for key in published if published[key] != refreshed[key]]
    for key in differences:
        print(f"{key}: published {published[key]!r}, refreshed {refreshed[key]!r}")
    if differences:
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


COMMANDS = {"dockerfile": dockerfile, "same-config": same_config, "single-platform": single_platform}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__)
    COMMANDS[sys.argv[1]](*sys.argv[2:])
