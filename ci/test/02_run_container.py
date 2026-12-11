#!/usr/bin/env python3
# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

import ipaddress
from pathlib import Path
import os
import random
import shlex
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import docker_resources  # noqa: E402


def run(cmd, **kwargs):
    print("+ " + shlex.join(cmd), flush=True)
    kwargs.setdefault("check", True)
    try:
        return subprocess.run(cmd, **kwargs)
    except Exception as e:
        sys.exit(str(e))


def main():
    print("Export only allowed settings:")
    settings = run(
        ["bash", "-c", "grep export ./ci/test/00_setup_env*.sh"],
        stdout=subprocess.PIPE,
        text=True,
    ).stdout.splitlines()
    settings = set(l.split("=")[0].split("export ")[1] for l in settings)
    # Add "hidden" settings, which are never exported, manually. Otherwise,
    # they will not be passed on.
    settings.update([
        "BASE_BUILD_DIR",
        "BIND_TEST_ROUTABLE_IPV4",
        "BIND_TEST_ROUTABLE_IPV6",
        "CI_FAILFAST_TEST_LEAVE_DANGLING",
    ])

    if os.getenv("DANGER_RUN_CI_ON_HOST"):
        run_ci(settings, docker_name=None)
        return

    # The image, the containers and the network are private to this
    # invocation, so that several jobs can share one Docker daemon, and they
    # are removed however this script ends. CONTAINER_NAME stays the name of
    # the configuration: it names the cache volumes, which are kept.
    docker_name = docker_resources.init(os.environ["CONTAINER_NAME"])

    def on_signal(signum, _frame):
        sys.exit(128 + signum)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        run_ci(settings, docker_name=docker_name)
    finally:
        # A second signal must not interrupt the cleanup.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        docker_resources.cleanup(docker_name)


def create_network(network_name):
    """Create the network of this invocation and return its two subnets.

    The subnet of the configuration is tried first. It can be taken, by a
    second run of the same configuration or by another project on the same
    Docker daemon; then any other free one will do.
    """
    ci_idx = sorted(path.name for path in Path(__file__).parent.glob("00_setup_env_*.sh")).index(Path(os.environ["FILE_ENV"]).name)
    first_id = ci_idx % 256
    subnet_ids = [first_id] + random.sample([i for i in range(256) if i != first_id], 15)
    for subnet_id in subnet_ids:
        ip4_subnet = ipaddress.IPv4Network(f"11.11.{subnet_id}.0/24")
        ip6_subnet = ipaddress.IPv6Network(f"1111:1111:{subnet_id:x}::/112")
        cmd = ["docker", "network", "create", "--ipv6", f"--subnet={ip6_subnet}", f"--subnet={ip4_subnet}", network_name]
        if run(cmd, check=False).returncode == 0:
            return ip4_subnet, ip6_subnet
        print(f"Subnet {subnet_id} is not available")
    sys.exit(f"Error: could not create the Docker network {network_name}")


def write_env_file(file, settings):
    for k, v in os.environ.items():
        if k in settings:
            file.write(f"{k}={v}\n")
    file.flush()
    run(["cat", file.name])


def run_ci(settings, *, docker_name):
    # Concurrent invocations of the same configuration must not overwrite one
    # another's settings before docker reads the file, so the file gets a
    # name of its own. It is removed when this function returns.
    env_file = tempfile.NamedTemporaryFile(mode="w", prefix=f"{docker_resources.PROJECT_PREFIX}-ci-env-", encoding="utf8")
    copy_workspace = False

    if os.getenv("DANGER_RUN_CI_ON_HOST"):
        write_env_file(env_file, settings)
        print("Running on host system without docker wrapper")
        print("Create missing folders")
        for create_dir in [
                os.environ["CCACHE_DIR"],
                os.environ["PREVIOUS_RELEASES_DIR"],
        ]:
            Path(create_dir).mkdir(parents=True, exist_ok=True)

        # Modify PATH to prepend the retry script, needed for CI_RETRY_EXE
        os.environ["PATH"] = f"{os.environ['BASE_ROOT_DIR']}/ci/retry:{os.environ['PATH']}"
    else:
        image_tag = docker_resources.image_tag(docker_name)

        # Use buildx unconditionally
        # Using buildx is required to properly load the correct driver, for use with registry caching. Neither build, nor BUILDKIT=1 currently do this properly
        cmd_build = ["docker", "buildx", "build"]
        cmd_build += [
            f"--file={os.environ['BASE_READ_ONLY_DIR']}/ci/test_imagefile",
            f"--build-arg=CI_IMAGE_NAME_TAG={os.environ['CI_IMAGE_NAME_TAG']}",
            f"--build-arg=FILE_ENV={os.environ['FILE_ENV']}",
            f"--build-arg=BASE_ROOT_DIR={os.environ['BASE_ROOT_DIR']}",
            f"--platform={os.environ['CI_IMAGE_PLATFORM']}",
            f"--label={docker_resources.CI_IMAGE_LABEL}",
            f"--tag={image_tag}",
        ]
        cmd_build += shlex.split(os.getenv("DOCKER_BUILD_CACHE_ARG", ""))
        cmd_build += [os.environ["BASE_READ_ONLY_DIR"]]

        print(f"Building {image_tag} image tag to run in")
        if run(cmd_build, check=False).returncode != 0:
            print(f"Retry building {image_tag} image tag after failure")
            time.sleep(3)
            run(cmd_build)

        volumes = {suffix: docker_resources.volume_name(os.environ["CONTAINER_NAME"], suffix) for suffix in ["ccache", "depends", "depends_sources", "previous_releases"]}
        for volume in volumes.values():
            run(["docker", "volume", "create", volume], check=False)

        CI_CCACHE_MOUNT = f"type=volume,src={volumes['ccache']},dst={os.environ['CCACHE_DIR']}"
        CI_DEPENDS_MOUNT = f"type=volume,src={volumes['depends']},dst={os.environ['DEPENDS_DIR']}/built"
        CI_DEPENDS_SOURCES_MOUNT = f"type=volume,src={volumes['depends_sources']},dst={os.environ['DEPENDS_DIR']}/sources"
        CI_PREVIOUS_RELEASES_MOUNT = f"type=volume,src={volumes['previous_releases']},dst={os.environ['PREVIOUS_RELEASES_DIR']}"
        CI_BUILD_MOUNT = []
        CI_SOURCE_MOUNT = [f"--mount=type=bind,src={os.environ['BASE_READ_ONLY_DIR']},dst={os.environ['BASE_READ_ONLY_DIR']},readonly"]

        # The Docker daemon may not see the files of this job, for example
        # when the job itself runs in a container that only has the socket of
        # the daemon. Then the folders of this job cannot be mounted: the
        # source is copied into the container and the caches use the volumes.
        print("Check that the Docker daemon can mount the source folder")
        copy_workspace = run([
            "docker", "run", "--rm",
            f"--name={docker_resources.bind_check_name(docker_name)}",
            f"--mount=type=bind,src={os.environ['BASE_READ_ONLY_DIR']},dst=/ci-bind-check,readonly",
            f"--platform={os.environ['CI_IMAGE_PLATFORM']}",
            image_tag,
            "test", "-e", "/ci-bind-check/ci/test/03_test_script.sh",
        ], check=False).returncode != 0

        if copy_workspace:
            print("Docker daemon cannot bind-mount the source folder; copying it into the container instead")
            CI_SOURCE_MOUNT = []
        elif os.getenv("DANGER_CI_ON_HOST_FOLDERS"):
            # ensure the directories exist
            for create_dir in [
                    os.environ["CCACHE_DIR"],
                    f"{os.environ['DEPENDS_DIR']}/built",
                    f"{os.environ['DEPENDS_DIR']}/sources",
                    os.environ["PREVIOUS_RELEASES_DIR"],
                    os.environ["BASE_BUILD_DIR"],  # Unset by default, must be defined externally
            ]:
                Path(create_dir).mkdir(parents=True, exist_ok=True)

            CI_CCACHE_MOUNT = f"type=bind,src={os.environ['CCACHE_DIR']},dst={os.environ['CCACHE_DIR']}"
            CI_DEPENDS_MOUNT = f"type=bind,src={os.environ['DEPENDS_DIR']}/built,dst={os.environ['DEPENDS_DIR']}/built"
            CI_DEPENDS_SOURCES_MOUNT = f"type=bind,src={os.environ['DEPENDS_DIR']}/sources,dst={os.environ['DEPENDS_DIR']}/sources"
            CI_PREVIOUS_RELEASES_MOUNT = f"type=bind,src={os.environ['PREVIOUS_RELEASES_DIR']},dst={os.environ['PREVIOUS_RELEASES_DIR']}"
            CI_BUILD_MOUNT = [f"--mount=type=bind,src={os.environ['BASE_BUILD_DIR']},dst={os.environ['BASE_BUILD_DIR']}"]

        if os.getenv("DANGER_CI_ON_HOST_CCACHE_FOLDER") and not copy_workspace:
            if not os.path.isdir(os.environ["CCACHE_DIR"]):
                print(f"Error: Directory '{os.environ['CCACHE_DIR']}' must be created in advance.")
                sys.exit(1)
            CI_CCACHE_MOUNT = f"type=bind,src={os.environ['CCACHE_DIR']},dst={os.environ['CCACHE_DIR']}"

        network_name = docker_resources.network_name(docker_name)
        ip4_subnet, ip6_subnet = create_network(network_name)
        ip4_addr = ip4_subnet[5]
        ip6_addr = ip6_subnet[5]
        os.environ["BIND_TEST_ROUTABLE_IPV4"] = str(ip4_addr)
        os.environ["BIND_TEST_ROUTABLE_IPV6"] = str(ip6_addr)
        write_env_file(env_file, settings)

        if os.getenv("RESTART_CI_DOCKER_BEFORE_RUN"):
            # Only for a host that runs nothing else: this removes every
            # container and every dangling image of the host.
            print("Restart docker before run to stop and clear all containers started with --rm")
            run(["podman", "container", "rm", "--force", "--all"])  # Similar to "systemctl restart docker"
            print("Prune all dangling images")
            run(["podman", "image", "prune", "--force", "--external"])

        # No image is pruned here. A prune, even one filtered by label, can
        # remove what another job on the same daemon is importing. The image
        # tag of this invocation is removed when the script ends.

        cmd_run = ["docker", "run", "--rm", "--interactive", "--detach", "--tty"]
        cmd_run += [
            "--cap-add=LINUX_IMMUTABLE",
            *shlex.split(os.getenv("CI_CONTAINER_CAP", "")),
            *CI_SOURCE_MOUNT,
            f"--mount={CI_CCACHE_MOUNT}",
            f"--mount={CI_DEPENDS_MOUNT}",
            f"--mount={CI_DEPENDS_SOURCES_MOUNT}",
            f"--mount={CI_PREVIOUS_RELEASES_MOUNT}",
            *CI_BUILD_MOUNT,
            f"--env-file={env_file.name}",
            f"--name={docker_name}",
            f"--network={network_name}",
            f"--ip={ip4_addr}",
            f"--ip6={ip6_addr}",
            f"--platform={os.environ['CI_IMAGE_PLATFORM']}",
            image_tag,
        ]

        container_id = run(
            cmd_run,
            stdout=subprocess.PIPE,
            text=True,
        ).stdout.strip()

        if copy_workspace:
            run(["docker", "exec", container_id, "mkdir", "-p", os.environ["BASE_READ_ONLY_DIR"]])
            run(["docker", "cp", f"{os.environ['BASE_READ_ONLY_DIR']}/.", f"{container_id}:{os.environ['BASE_READ_ONLY_DIR']}/"])

    def ci_exec(cmd_inner, **kwargs):
        if os.getenv("DANGER_RUN_CI_ON_HOST"):
            prefix = []
        else:
            prefix = [
                "docker",
                "exec",
                "--env",
                "DANGER_RUN_CI_ON_HOST=1",  # Safe to set *inside* the container
                container_id,
            ]

        return run([*prefix, *cmd_inner], **kwargs)

    # Normalize all folders to BASE_ROOT_DIR
    ci_exec([
        "rsync",
        "--recursive",
        "--perms",
        "--stats",
        "--human-readable",
        f"{os.environ['BASE_READ_ONLY_DIR']}/",
        f"{os.environ['BASE_ROOT_DIR']}",
    ])
    ci_exec([f"{os.environ['BASE_ROOT_DIR']}/ci/test/01_base_install.sh"])
    test_script = f"{os.environ['BASE_ROOT_DIR']}/ci/test/03_test_script.sh"
    if os.environ.get("HOST", "").startswith("x86_64-w64-mingw32"):
        ci_exec([
            "env",
            "NIX_BUILD_SHELL=bash",
            "nix-shell",
            f"{os.environ['BASE_ROOT_DIR']}/contrib/devtools/shell-win64-cross.nix",
            "--run",
            f"echo 'Windows cross compiler:' && \"$CXX\" -v && exec bash {shlex.quote(test_script)}",
        ])
    else:
        ci_exec([test_script])

    if not os.getenv("DANGER_RUN_CI_ON_HOST"):
        if copy_workspace and os.getenv("CI_COPY_BUILD_RESULT_BACK"):
            # Without a mounted build folder the result stays in the
            # container. A job that hands it on asks for a copy.
            Path(os.environ["BASE_BUILD_DIR"]).mkdir(parents=True, exist_ok=True)
            run(["docker", "cp", f"{container_id}:{os.environ['BASE_BUILD_DIR']}/.", f"{os.environ['BASE_BUILD_DIR']}/"])
        # The container, the network and the image tag are removed by the
        # cleanup in main(), also when a step above fails.


if __name__ == "__main__":
    main()
