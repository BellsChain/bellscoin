# CI Scripts

This directory contains scripts for each build step in each build stage.

## Running a Stage Locally

Be aware that the tests will be built and run in-place, so please run at your own risk.
If the repository is not a fresh git clone, you might have to clean files from previous builds or test runs first.

The ci needs to perform various sysadmin tasks such as installing packages or writing to the user's home directory.
While it should be fine to run
the ci system locally on your development box, the ci scripts can generally be assumed to have received less review and
testing compared to other parts of the codebase. If you want to keep the work tree clean, you might want to run the ci
system in a virtual machine with a Linux operating system of your choice.

To allow for a wide range of tested environments, but also ensure reproducibility to some extent, the test stage
requires `bash`, `docker`, and `python3` to be installed. To run on different architectures than the host `qemu` is also required. To install all requirements on Ubuntu, run

```
sudo apt install bash docker.io python3 qemu-user-static
```

For some sanitizer builds, the kernel's address-space layout randomization
(ASLR) entropy can cause sanitizer shadow memory mappings to fail. When running
the CI locally you may need to reduce that entropy by running:

```
sudo sysctl -w vm.mmap_rnd_bits=28
```

To run a test that requires emulating a CPU architecture different from the
host, we may rely on the container environment recognizing foreign executables
and automatically running them using `qemu`. The following sets us up to do so
(also works for `podman`):

```
docker run --rm --privileged docker.io/multiarch/qemu-user-static --reset -p yes
```

It is recommended to run the CI system in a clean environment. The `env -i`
command below ensures that *only* specified environment variables are propagated
into the local CI.
To run the test stage with a specific configuration:

```
env -i HOME="$HOME" PATH="$PATH" USER="$USER" FILE_ENV="./ci/test/00_setup_env_arm.sh" ./ci/test_run_all.sh
```

## Configurations

The test files (`FILE_ENV`) are constructed to test a wide range of
configurations, rather than a single pass/fail. This helps to catch build
failures and logic errors that present on platforms other than the ones the
author has tested.

Some builders use the dependency-generator in `./depends`, rather than using
the system package manager to install build dependencies. This guarantees that
the tester is using the same versions as the release builds, which also use
`./depends`.

It is also possible to force a specific configuration without modifying the
file. For example,

```
env -i HOME="$HOME" PATH="$PATH" USER="$USER" MAKEJOBS="-j1" FILE_ENV="./ci/test/00_setup_env_arm.sh" ./ci/test_run_all.sh
```

The files starting with `0n` (`n` greater than 0) are the scripts that are run
in order.

## Cache

In order to avoid rebuilding all dependencies for each build, the binaries are
cached and reused when possible. Changes in the dependency-generator will
trigger cache-invalidation and rebuilds as necessary.

## Running on a shared Docker host

The CI can run on a host whose Docker daemon also serves other jobs and other
projects, including jobs that themselves run in a container and only reach the
daemon through its socket.

Each invocation of `ci/test_run_all.sh` and of `ci/lint.py` creates its image,
its containers and its network under a name of its own. The name is made of
`bells-ci`, the configuration, the workflow run, the attempt and a random
suffix. The script removes exactly these when it ends, also after a failure or
a cancellation, and removes the image by its tag with
`docker image rm --no-prune`. A workflow can choose the name in advance and
repeat the cleanup in a step that always runs:

```
python3 ci/docker_resources.py init >> "$GITHUB_ENV"   # needs CONTAINER_NAME
python3 ci/docker_resources.py cleanup                 # needs CI_DOCKER_NAME
```

The caches live in Docker volumes named `bells_<CONTAINER_NAME>_ccache`,
`_depends` and `_depends_sources`. They are shared by
all runs of one configuration and are never removed by the CI. Nothing limits
the size of the two `depends` volumes; the host's administrator has to watch
them.

Do not prune images from a job. A prune, even one filtered by label, can remove
what another job on the same daemon is importing at that moment (Moby issue
[53321](https://github.com/moby/moby/issues/53321)). A host crash or a killed
runner can leave an image, a container or a network behind; all of them start
with `bells-ci-`. `RESTART_CI_DOCKER_BEFORE_RUN` removes every container of the
host and must not be set on a shared host.

If the Docker daemon cannot mount the source folder of the job, the script
copies the source into the container instead and uses the cache volumes even
when `DANGER_CI_ON_HOST_FOLDERS` asks for folders of the host. In that mode the
build folder stays in the container; set `CI_COPY_BUILD_RESULT_BACK=1` to have
it copied to `BASE_BUILD_DIR` afterwards.

Each configuration has a network with a subnet of its own. If that subnet is
in use, the script takes another free one.

## Configuring a repository for CI

The workflow `../.github/workflows/ci.yml` starts for a push to the branch
named in it, or by hand. It never starts for a pull request: most of its jobs
run on self-hosted runners that have the Docker socket of their host, and a
pull request would let its author run code there.

1. Register self-hosted runners for the repository or its organisation. A
   runner needs the `docker` command and a Docker daemon it can reach. The
   jobs ask for the label `self-hosted` only.
2. If the runners belong to the organisation, allow them for public
   repositories:
   `Org settings -> Actions -> Runner Groups -> Default -> Allow public repos`
3. Permit the following actions to run:
   1. actions/checkout@\*
   1. actions/cache/restore@\*
   1. actions/cache/save@\*
   1. actions/upload-artifact@\*
   1. actions/download-artifact@\*
   1. docker/setup-buildx-action@\*
   1. docker/setup-qemu-action@\*
4. Optional: set the repository variable `BELLS_QA_ASSETS_REPO` to the URL of a
   repository with fuzz inputs and unit test data. Without it the fuzz job on
   Linux fuzzes every target for 60 seconds from an empty corpus, and the fuzz
   jobs on macOS and Windows, which are not built with libFuzzer, build the
   fuzz program and start every target without inputs.

Some jobs run on machines of GitHub, because a self-hosted runner as described
above cannot do what they need: native macOS, native Windows, 32-bit ARM, and
the TSan and MSan jobs, which need the kernel setting `vm.mmap_rnd_bits=28`.
A machine of GitHub is new for every job, so these jobs keep their caches with
the cache actions. A cache belongs to the branch that saved it, and GitHub
removes the oldest caches when a repository holds more than its limit.
