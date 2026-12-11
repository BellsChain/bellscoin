#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Names and cleanup of the Docker resources of one CI job.

The CI may run on a host whose Docker daemon is shared with other jobs and
with other projects. A job therefore gives its image, containers and network
a name of its own and removes exactly those when it ends. The cache volumes
are shared between the runs of one configuration and are never removed here.

Usage:
  docker_resources.py init      Print CI_DOCKER_NAME and CI_DOCKER_IMAGE lines.
  docker_resources.py cleanup   Remove the resources named by CI_DOCKER_NAME.
"""

import os
import re
import shlex
import subprocess
import sys
import uuid

# Prefix of everything the CI creates in Docker, so that nothing collides
# with the resources of another project on the same host.
PROJECT_PREFIX = "bells"
CI_IMAGE_LABEL = f"{PROJECT_PREFIX}-ci-test"


def init(container_name):
    """Return the name of this invocation's Docker resources.

    A name given in CI_DOCKER_NAME is kept, so that a later workflow step can
    clean up what an earlier step created.
    """
    name = os.environ.get("CI_DOCKER_NAME", "")
    if not name:
        name = "{p}-ci-{c}-{r}-{a}-{u}".format(
            p=PROJECT_PREFIX,
            c=container_name,
            r=os.environ.get("GITHUB_RUN_ID", "local"),
            a=os.environ.get("GITHUB_RUN_ATTEMPT", "0"),
            u=uuid.uuid4().hex,
        )
        name = re.sub(r"[^a-z0-9_.-]", "-", name.lower())
    os.environ["CI_DOCKER_NAME"] = name
    return name


def image_tag(name):
    return f"{name}:latest"


def bind_check_name(name):
    return f"{name}-bind-check"


def network_name(name):
    return f"{name}-net"


def volume_name(container_name, suffix):
    """Name of a cache volume. It is stable across the runs of a configuration."""
    return f"{PROJECT_PREFIX}_{container_name}_{suffix}"


def _quiet(cmd):
    return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def _remove(kind, cmd):
    print("+ " + shlex.join(cmd), flush=True)
    if subprocess.run(cmd).returncode != 0:
        print(f"Warning: could not remove CI {kind}", file=sys.stderr, flush=True)


def cleanup(name):
    """Remove the containers, network and image tag of this invocation.

    Best effort, and safe to call more than once. It never prunes images,
    never removes an image by id and never removes a cache volume: on a
    shared host any of these can take away what another job is using.
    """
    if not name:
        return
    if not _quiet(["docker", "version", "--format", "{{.Server.Version}}"]):
        print(f"Warning: Docker unavailable; could not clean up {name}", file=sys.stderr, flush=True)
        return
    for container in [bind_check_name(name), name]:
        if _quiet(["docker", "container", "inspect", container]):
            _remove(f"container {container}", ["docker", "container", "rm", "--force", container])
    if _quiet(["docker", "network", "inspect", network_name(name)]):
        _remove(f"network {network_name(name)}", ["docker", "network", "rm", network_name(name)])
    if _quiet(["docker", "image", "inspect", image_tag(name)]):
        _remove(f"image tag {image_tag(name)}", ["docker", "image", "rm", "--no-prune", image_tag(name)])


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("init", "cleanup"):
        sys.exit(__doc__)
    if sys.argv[1] == "init":
        name = init(os.environ["CONTAINER_NAME"])
        print(f"CI_DOCKER_NAME={name}")
        print(f"CI_DOCKER_IMAGE={image_tag(name)}")
    else:
        cleanup(os.environ.get("CI_DOCKER_NAME", ""))


if __name__ == "__main__":
    main()
