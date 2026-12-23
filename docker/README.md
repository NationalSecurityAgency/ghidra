# Dockerized Ghidra

Build a Docker image from a Ghidra release to run headless analysis, Ghidra Server,
BSim, or PyGhidra. The image also supports the GUI through X11 forwarding.

## Table of Contents

- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Building the Image](#building-the-image)
- [Container Modes](#container-modes)
- [Configuration](#configuration)
- [Usage Examples](#usage-examples)
- [Docker Compose](#docker-compose)
- [Troubleshooting](#troubleshooting)

## Prerequisites

- Docker installed and running. Check with `docker --version` and `docker info`.
- A **built Ghidra release**, including `ghidraRun` and `Ghidra/application.properties`.
  The Dockerfile expects a release layout; it does not build Ghidra from this source checkout.
- Network access to download base images and dependencies during the build.
- Sufficient disk space and memory for the image build and your analysis workload.
- Docker Compose, if using the [Compose example](#docker-compose).

The shell examples below use Bash-compatible syntax. Replace `/path/to/...` with
absolute host paths and `<tag>` with the tag produced by the build script.

## Quick Start

From the root of your **Ghidra release directory**, build the image:

```bash
./docker/build-docker-image.sh
```

Create a host directory for projects, and ensure the container's user can write to
it (see [Volume Permissions](#volume-permissions)). Then import and analyze a binary:

```bash
mkdir -p /path/to/projects

docker run --rm \
    --env MODE=headless \
    --volume /path/to/projects:/home/ghidra/projects \
    --volume /path/to/binary:/home/ghidra/binary:ro \
    ghidra/ghidra:<tag> \
    /home/ghidra/projects demo -import /home/ghidra/binary
```

This creates a project named `demo` in the mounted project directory. `--rm`
removes the container when analysis finishes; the project remains on the host.
The binary mount is read-only because the analyzer only needs to read its input.

## Building the Image

The build script reads `application.version` and `application.release.name` from
`Ghidra/application.properties` and tags the image as
`ghidra/ghidra:<version>_<release>`. Use the full tag printed by the script in the
examples below. Build output is also saved to `docker/docker.log`.

To build manually, run this from the release root, substituting the desired tag:

```bash
docker build -f docker/Dockerfile -t ghidra/ghidra:<tag> .
```

The Dockerfile has three stages:

| Stage | Purpose |
| --- | --- |
| `base` | Alpine Linux with Java, Python, and shared dependencies |
| `build` | Copies the release, builds PostgreSQL for BSim, and installs PyGhidra in `/ghidra/venv` |
| `runtime` | Adds runtime dependencies and copies the prepared installation, owned by `ghidra` |

Confirm the image is available before running it:

```bash
docker image inspect ghidra/ghidra:<tag>
```

## Container Modes

The container runs [entrypoint.sh](entrypoint.sh) at startup. Set `MODE` to select
which component runs. Arguments after the image name are forwarded to that
component, except for `ghidra-server`, which starts `ghidraSvr console` directly.

| `MODE` | Component | Typical Use |
| --- | --- | --- |
| `gui` (default) | Ghidra GUI | Interactive analysis through X11 |
| `headless` | Headless analyzer | Batch analysis and automation |
| `ghidra-server` | Ghidra Server | Shared project repositories |
| `bsim` | BSim CLI | Signature generation and database operations |
| `bsim-server` | `bsim_ctl start` | Starting an initialized BSim PostgreSQL server |
| `pyghidra` | PyGhidra launcher | Python 3 scripts and GUI access |

For headless analyzer or BSim CLI usage, run without arguments:

```bash
docker run --rm --env MODE=headless ghidra/ghidra:<tag>
docker run --rm --env MODE=bsim ghidra/ghidra:<tag>
```

## Configuration

### Container Paths and User

The installation and working directory are `/ghidra`. Ghidra runs as the
non-root user `ghidra`, with UID/GID `1001:1001` and home directory `/home/ghidra`.
The installation and home directory are owned by this user.

Mount projects, inputs, and scripts into the container explicitly. Files written
only to the container's writable layer are lost when that container is removed.
Persist server repositories and BSim data in volumes as well.

### Volume Permissions

Bind mounts retain host filesystem permissions. The container's UID `1001` or
GID `1001` must have read access to inputs, read and search access to mounted
directories, and write access to project and server data directories.

On Linux, one approach for a dedicated project directory is:

```bash
sudo chgrp -R 1001 /path/to/projects
sudo chmod -R g+rwX /path/to/projects
sudo chmod g+s /path/to/projects
```

The group must exist on the host if you also want to add your host user to it.
Adding your user to that group alone does not grant the container access to
host files; the files themselves need suitable ownership and permissions.

With Docker Desktop, make sure the host paths are shared with Docker and verify
that the container can access them. Host permission behavior varies by platform.
Create bind-mount source files and directories before starting containers,
especially configuration files: a missing source path with `--volume` can be
created as a directory.

### Environment Variables

These settings are interpreted by the Docker entrypoint:

| Variable | Default | Scope |
| --- | --- | --- |
| `MODE` | `gui` | Selects the component to run |
| `MAXMEM` | `2G` | Maximum Java heap for `gui`, `headless`, `bsim`, and the `bsim-server` Java control process |
| `LAUNCH_MODE` | `fg` | Java launch mode for `headless`, `bsim`, and `bsim-server`; keep foreground mode for normal container use |
| `DEBUG_ADDRESS` | `127.0.0.1:13002` | Java debugger address for `headless` when a debug launch mode is selected |
| `VMARG_LIST` | Varies by mode | JVM arguments for `headless`, `bsim`, `bsim-server`, and `pyghidra` |
| `DISPLAY` | Unset | Host X11 display for GUI modes |

Setting `VMARG_LIST` replaces that mode's default arguments. Preserve any defaults
your workload needs; see [entrypoint.sh](entrypoint.sh) for their exact values.
For PyGhidra, JVM arguments are passed through its Python launcher.

`MAXMEM` does not configure PyGhidra or Ghidra Server. For PyGhidra, use
`--env VMARG_LIST="-Xmx4G"`. Configure Ghidra Server's heap through
`wrapper.java.maxmemory` in `server.conf`. The BSim PostgreSQL process has its own
memory settings, separate from the Java control process.

For headless analysis, for example, add these options before the image name:

```bash
--memory=6g --env MAXMEM=4G
```

Leave memory available beyond the Java heap for native processes and other
container overhead. Allocate sufficient memory to Docker Desktop as well.

### Networking

| Service | Default Container Ports |
| --- | --- |
| Ghidra Server | TCP `13100`, `13101`, `13102` |
| BSim PostgreSQL | TCP `5432` |

Publish only the ports clients need. Ghidra Server's published host and container
ports must match. To change its ports, change the base port using `-p<port>` in
`server.conf`, and publish the matching three-port range.

Containers on the same user-defined Docker network can address each other by
container name. In a container, `localhost` refers to that container itself.

## Usage Examples

### Headless Analysis with a Script

Mount scripts read-only and use `-scriptPath` and `-postScript` to run a script
after importing and analyzing a binary:

```bash
docker run --rm \
    --env MODE=headless \
    --env MAXMEM=4G \
    --volume /path/to/projects:/home/ghidra/projects \
    --volume /path/to/binary:/home/ghidra/binary:ro \
    --volume /path/to/scripts:/home/ghidra/scripts:ro \
    ghidra/ghidra:<tag> \
    /home/ghidra/projects demo \
    -import /home/ghidra/binary \
    -scriptPath /home/ghidra/scripts \
    -postScript MyScript.java
```

If a script produces output files, mount a writable output directory too. When
running analyses in parallel, use separate projects to avoid project lock conflicts.

### GUI Mode

Running the GUI natively is recommended. Containerized GUI access requires an
X11 server and host-specific display authentication setup.

The following example is for a Linux host with X11, host networking, and an
Xauthority file at `$HOME/.Xauthority`:

```bash
docker run --rm -it \
    --env MODE=gui \
    --network host \
    --env DISPLAY \
    --volume "$HOME/.Xauthority:/home/ghidra/.Xauthority:ro" \
    --volume /path/to/projects:/home/ghidra/projects \
    --volume /path/to/binaries:/home/ghidra/binaries:ro \
    ghidra/ghidra:<tag>
```

`DISPLAY` must be set on the host, and the mounted Xauthority file must contain
valid credentials for that display and be readable by the container's user.
If your session uses another Xauthority path, mount that file instead. macOS,
Windows, and Wayland sessions may require a different X11 setup.

### Ghidra Server

Start with a copy of the release's `server/server.conf`. Adjust its authentication,
keystore, repository directory, and network settings for your deployment. Keep
`ghidra.repositories.dir` pointed at `/ghidra/repositories` (the default
`./repositories` resolves there).

```bash
docker run -d \
    --name ghidra-server \
    --env MODE=ghidra-server \
    --restart unless-stopped \
    --volume /path/to/repositories:/ghidra/repositories \
    --volume /path/to/server.conf:/ghidra/server/server.conf:ro \
    -p 13100:13100 \
    -p 13101:13101 \
    -p 13102:13102 \
    ghidra/ghidra:<tag>
```

Mount any keystore or other files referenced by your configuration as well.
The repository volume persists both repositories and server user data.

Use the server administration tool inside the running container:

```bash
docker exec -it ghidra-server /ghidra/server/svrAdmin
```

For configuration and administration details, consult the
[Ghidra Server README](../Ghidra/RuntimeScripts/server/svrREADME.md), also included
in your Ghidra release's `server` directory.

### BSim Server

`MODE=bsim-server` runs `bsim_ctl start`, so its data directory must already be
initialized. To initialize a new data directory, override the entrypoint and
invoke `bsim_ctl init` with your chosen authentication options:

```bash
docker run --rm -it \
    --volume /path/to/bsim_datadir:/ghidra/bsim_datadir \
    --entrypoint /ghidra/support/bsim_ctl \
    ghidra/ghidra:<tag> \
    init /ghidra/bsim_datadir --auth password
```

This creates a local-only server configuration. For access from the host or other
containers, supply a server keystore with `--keystore` during initialization or
configuration, and mount the required certificate files. Publishing a port alone
does not enable remote connections. See the release's BSim documentation for
keystore creation and authentication setup.

Start the initialized server using the same data volume:

```bash
docker run -d \
    --name bsim-server \
    --env MODE=bsim-server \
    --restart unless-stopped \
    --volume /path/to/bsim_datadir:/ghidra/bsim_datadir \
    -p 5432:5432 \
    ghidra/ghidra:<tag> \
    /ghidra/bsim_datadir
```

The data directory must have permissions suitable for PostgreSQL, including
ownership by the container user. For administration, open a shell and use
`/ghidra/support/bsim_ctl`:

```bash
docker exec -it bsim-server bash
```

### BSim CLI

This example generates signatures from the `demo` repository on `ghidrasvr` and
commits them to the existing `demo` BSim database on `bsimsvr`:

```bash
docker run --rm -it \
    --env MODE=bsim \
    --volume /path/to/signatures:/home/ghidra/signatures \
    ghidra/ghidra:<tag> \
    generatesigs ghidra://ghidrasvr/demo /home/ghidra/signatures \
    --bsim postgresql://bsimsvr/demo \
    --commit --overwrite \
    --user ghidra
```

Both hostnames must be reachable from the container, and authentication must be
configured for both services. If the servers are containers, attach this client
to their Docker network and use their service names. The signature mount preserves
output after the client exits. `--overwrite` replaces existing signature files.

### PyGhidra Headless Mode

Use `-H` to run the headless analyzer with Python 3 scripting support:

```bash
docker run --rm \
    --env MODE=pyghidra \
    --env VMARG_LIST="-Xmx4G" \
    --volume /path/to/projects:/home/ghidra/projects \
    --volume /path/to/binary:/home/ghidra/binary:ro \
    --volume /path/to/scripts:/home/ghidra/scripts:ro \
    ghidra/ghidra:<tag> -H \
    /home/ghidra/projects demo \
    -import /home/ghidra/binary \
    -scriptPath /home/ghidra/scripts \
    -postScript my_script.py
```

The image includes PyGhidra in `/ghidra/venv`. Install any additional Python
packages your scripts require in a derived image.

### PyGhidra GUI Mode

Use the same X11 setup described in [GUI Mode](#gui-mode), with `MODE=pyghidra`
and `--console` to keep the launcher in the foreground:

```bash
docker run --rm -it \
    --env MODE=pyghidra \
    --network host \
    --env DISPLAY \
    --volume "$HOME/.Xauthority:/home/ghidra/.Xauthority:ro" \
    --volume /path/to/projects:/home/ghidra/projects \
    ghidra/ghidra:<tag> --console
```

## Docker Compose

For a persistent Ghidra Server, create `compose.yaml` with the following content.
Replace `<tag>`, create `repositories`, and prepare `server.conf` beside the
Compose file as described in [Ghidra Server](#ghidra-server).

```yaml
services:
  ghidra-server:
    image: ghidra/ghidra:<tag>
    environment:
      MODE: ghidra-server
    volumes:
      - ./repositories:/ghidra/repositories
      - ./server.conf:/ghidra/server/server.conf:ro
    ports:
      - "13100:13100"
      - "13101:13101"
      - "13102:13102"
    restart: unless-stopped
```

Manage the service from the directory containing `compose.yaml`:

```bash
docker compose up -d
docker compose logs -f
docker compose exec ghidra-server /ghidra/server/svrAdmin
docker compose down
```

The bind-mounted repository directory remains after `docker compose down`.

## Troubleshooting

| Symptom | What to Check |
| --- | --- |
| Build script rejects the directory | Use a built release containing `ghidraRun` and `Ghidra/application.properties` |
| Build fails | Read `docker/docker.log` and confirm Docker can download dependencies |
| Image is not found | Use the exact local tag printed by the build script; verify with `docker image inspect` |
| Permission denied | Check host ownership, directory search permissions, and access for UID/GID `1001:1001` |
| Container exits immediately | Check `MODE`, required arguments, and `docker logs <container-name>`; headless usage with no arguments exits normally |
| Java heap exhaustion | Increase `MAXMEM` for supported modes, or use the mode-specific memory setting described above |
| Container is killed | Check Docker's memory allocation and `docker inspect <container-name>` for `OOMKilled`; allow memory beyond the Java heap |
| GUI does not appear | Check the X11 server, `DISPLAY`, and Xauthority credentials and permissions |
| Port is already in use | Stop the conflicting service or change the service configuration and published ports together; Ghidra Server requires matching ports |
| BSim cannot start | Initialize the data directory first and check ownership and PostgreSQL logs |
| BSim cannot be reached remotely | Check keystore/authentication configuration and listening interfaces, in addition to port publication |

For a running server, view logs or open a shell:

```bash
docker logs -f <container-name>
docker exec -it <container-name> bash
```

To inspect the image without starting a Ghidra component:

```bash
docker run --rm -it --entrypoint /bin/bash ghidra/ghidra:<tag>
```

For servers started with the `docker run` examples, stop and remove the container
when it is no longer needed. Bind-mounted data remains on the host:

```bash
docker stop <container-name>
docker rm <container-name>
```
