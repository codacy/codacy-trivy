#!/usr/bin/env python3
"""
Lists the codacy-trivy images that recent Codacy Self-hosted releases ship.

scripts/refresh_self_hosted_image_dbs.sh rebuilds these images with fresh databases.

Each Self-hosted release (the `codacy` chart in Codacy's stable Helm repository) records the
codacy-trivy image it ships in the chart annotation `codacy.com/trivy-image`, for example
`codacy/codacy-trivy:2.0.38`. This script reads the releases published in the last
MAX_AGE_DAYS days and prints their images, one per line, without duplicates. Releases without
the annotation, Self-hosted 17.x and older, are skipped.

The annotation is read from the repository index, or from the release's chart package when the
index doesn't carry it. Packages are only downloaded from the index's own scheme and host.

CODACY_CHARTS_INDEX_URL overrides the index, for example with a file:// URL in tests.
"""

import datetime
import io
import os
import re
import sys
import tarfile
import urllib.parse
import urllib.request

import yaml

INDEX_URL = os.environ.get("CODACY_CHARTS_INDEX_URL", "https://charts.codacy.com/stable/index.yaml")
CHART = "codacy"
ANNOTATION = "codacy.com/trivy-image"
MAX_AGE_DAYS = 183  # 6 months
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
MAX_CHART_YAML_BYTES = 1024 * 1024
IMAGE_PATTERN = re.compile(r"^codacy/codacy-trivy:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")


def origin(url):
    parts = urllib.parse.urlsplit(url)
    return parts.scheme, parts.netloc


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(MAX_DOWNLOAD_BYTES + 1)
    if len(data) > MAX_DOWNLOAD_BYTES:
        sys.exit(f"{url} is larger than {MAX_DOWNLOAD_BYTES} bytes")
    return data


def created_at(entry):
    # Helm writes RFC 3339 times with nanoseconds, such as 2026-11-24T16:11:27.896134442Z
    return datetime.datetime.strptime(str(entry["created"])[:19], "%Y-%m-%dT%H:%M:%S").replace(
        tzinfo=datetime.timezone.utc
    )


def annotation_from_package(entry):
    url = urllib.parse.urljoin(INDEX_URL, entry["urls"][0])
    # An absolute URL in the index could point anywhere, including file://
    if origin(url) != origin(INDEX_URL):
        sys.exit(f"{CHART} {entry['version']}: package {url} isn't on the index's host")
    with tarfile.open(fileobj=io.BytesIO(fetch(url)), mode="r:gz") as package:
        member = package.getmember(f"{CHART}/Chart.yaml")
        if not member.isfile() or member.size > MAX_CHART_YAML_BYTES:
            sys.exit(f"{CHART} {entry['version']}: unexpected Chart.yaml in {url}")
        metadata = yaml.safe_load(package.extractfile(member)) or {}
    return (metadata.get("annotations") or {}).get(ANNOTATION)


def main():
    if origin(INDEX_URL)[0] not in ("https", "file"):
        sys.exit(f"{INDEX_URL}: the index must be an https:// URL (or file:// in tests)")

    index = yaml.safe_load(fetch(INDEX_URL))
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=MAX_AGE_DAYS)

    images = set()
    for entry in index.get("entries", {}).get(CHART, []):
        if created_at(entry) < cutoff:
            continue
        image = (entry.get("annotations") or {}).get(ANNOTATION) or annotation_from_package(entry)
        if not image:
            continue
        if not IMAGE_PATTERN.match(image):
            sys.exit(f"{CHART} {entry['version']}: unexpected {ANNOTATION} '{image}'")
        images.add(image)

    for image in sorted(images):
        print(image)


if __name__ == "__main__":
    main()
