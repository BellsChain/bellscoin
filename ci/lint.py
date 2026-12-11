#!/usr/bin/env python3
# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

import os
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

import docker_resources


def run(cmd, **kwargs):
    print("+ " + shlex.join(cmd), flush=True)
    kwargs.setdefault("check", True)
    try:
        return subprocess.run(cmd, **kwargs)
    except Exception as e:
        sys.exit(str(e))


def get_worktree_mounts(repo_root):
    git_path = repo_root / ".git"
    if not git_path.is_file():
        return []
    content = git_path.read_text().strip()
    if not content.startswith("gitdir: "):
        return []
    gitdir = (repo_root / content.removeprefix("gitdir: ")).resolve()
    main_gitdir = gitdir.parent.parent
    return [
        f"--volume={gitdir}:{gitdir}",
        f"--volume={main_gitdir}:{main_gitdir}",
    ]


def main():
    # The image and the container are private to this invocation, so that
    # several jobs can share one Docker daemon, and they are removed however
    # this script ends.
    docker_name = docker_resources.init("linter")

    def on_signal(signum, _frame):
        sys.exit(128 + signum)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        lint(docker_name)
    finally:
        # A second signal must not interrupt the cleanup.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        docker_resources.cleanup(docker_name)


def lint(docker_name):
    repo_root = Path(__file__).resolve().parent.parent
    is_ci = os.environ.get("GITHUB_ACTIONS") == "true"
    container = docker_resources.image_tag(docker_name)

    build_cmd = [
        "docker",
        "buildx",
        "build",
        "--platform=linux",
        f"--tag={container}",
        *shlex.split(os.environ.get("DOCKER_BUILD_CACHE_ARG", "")),
        f"--file={repo_root}/ci/lint_imagefile",
        str(repo_root),
    ]
    if run(build_cmd, check=False).returncode != 0:
        if is_ci:
            print("Retry building image after failure")
            time.sleep(3)
        run(build_cmd)

    extra_env = []
    if is_ci:
        if os.environ.get("GITHUB_EVENT_NAME") == "pull_request":
            extra_env = ["--env", "LINT_CI_IS_PR=1"]
        elif os.environ.get("GITHUB_REPOSITORY") == "bitcoin/bitcoin":
            extra_env = ["--env", "LINT_CI_SANITY_CHECK_COMMIT_SIG=1"]

    # The Docker daemon may not see the files of this job, for example when
    # the job itself runs in a container that only has the socket of the
    # daemon. Then the repository is copied into the container.
    can_mount = run(
        [
            "docker",
            "run",
            "--rm",
            f"--name={docker_resources.bind_check_name(docker_name)}",
            f"--volume={repo_root}:/ci-bind-check:ro",
            container,
            "test",
            "-e",
            "/ci-bind-check/ci/lint/06_script.sh",
        ],
        check=False,
    ).returncode == 0

    if can_mount:
        run(
            [
                "docker",
                "run",
                "--rm",
                f"--name={docker_name}",
                *extra_env,
                f"--volume={repo_root}:/bitcoin",
                *get_worktree_mounts(repo_root),
                *([] if is_ci else ["-it"]),
                container,
                "./ci/lint/06_script.sh",
                *sys.argv[1:],
            ]
        )
        return

    print("Docker daemon cannot bind-mount the repository; copying it into the linter container instead")
    run(
        [
            "docker",
            "create",
            f"--name={docker_name}",
            *extra_env,
            container,
            "./ci/lint/06_script.sh",
            *sys.argv[1:],
        ]
    )
    run(["docker", "cp", f"{repo_root}/.", f"{docker_name}:/bitcoin/"])
    exit_code = run(["docker", "start", "--attach", docker_name], check=False).returncode
    if exit_code != 0:
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
