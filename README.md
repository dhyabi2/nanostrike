# NanoStrike

![NanoStrike Engine Harness — autonomous penetration testing engine](docs/architecture/img/nanostrike-engine-harness.jpeg)

NanoStrike is a Rust web control plane that discovers attack surfaces and runs security adapters from a Docker-based arsenal.

> Run tools only against systems you are authorized to test. Tool dispatch is direct: scope, tier, approval, RoE, and arsenal opt-in settings do not block execution.

## Prerequisites

- [Rust and Cargo](https://rustup.rs/) (stable toolchain)
- [Docker](https://docs.docker.com/get-docker/) with the daemon running
- Git
- Linux or macOS with Bash

## Install and run locally

1. Clone the repository:

   ```bash
   git clone https://github.com/dhyabi2/nanostrike.git
   cd nanostrike
   ```

2. Build the release server:

   ```bash
   cargo build --release
   ```

3. Build the default Docker arsenal:

   ```bash
   ./tools/build.sh
   ```

   For the larger Kali-based toolset, run `./tools/build.sh full` instead. This requires substantially more disk space and build time.

4. Start NanoStrike:

   ```bash
   ./run.sh
   ```

   The launcher builds the release server if necessary, starts it, and attempts to open the UI. Visit **http://127.0.0.1:3333** if the browser does not open.

5. Optional: configure an OpenAI-compatible LLM in the **Settings** UI. Without a key, NanoStrike uses its deterministic planner.

To use another port:

```bash
NANOSTRIKE_PORT=4444 ./run.sh
```

Then open `http://127.0.0.1:4444`.

## Install and run with Docker Compose

1. Clone the repository and enter it:

   ```bash
   git clone https://github.com/dhyabi2/nanostrike.git
   cd nanostrike
   ```

2. Build the server and arsenal images:

   ```bash
   docker compose build arsenal server
   ```

3. Start the control plane:

   ```bash
   docker compose up -d server
   ```

4. Read the generated authentication token:

   ```bash
   docker compose logs server | grep auth
   ```

   The token is also stored in `config/security.json`. Open **http://localhost:3333** and paste the token into the login prompt. To use your own token, set `NANOSTRIKE_API_TOKEN` before starting the server.

5. Stop the services when finished:

   ```bash
   docker compose down
   ```

The Compose deployment mounts `/var/run/docker.sock` so the server can launch disposable arsenal containers. Access to this socket is effectively root-equivalent on the Docker host; use a dedicated, trusted host or VM.

## Common configuration

| Environment variable | Purpose |
|---|---|
| `NANOSTRIKE_PORT` | Web server port; defaults to `3333`. |
| `NANOSTRIKE_BIND` | Bind address; defaults to `127.0.0.1` locally and `0.0.0.0` in the container. |
| `NANOSTRIKE_API_TOKEN` | Sets the API bearer token instead of generating one. |
| `NANOSTRIKE_REQUIRE_AUTH` | Set to `1` to require authentication or `0` to disable it on a trusted loopback interface. |
| `NANOSTRIKE_ARSENAL_IMAGE` | Overrides the default `nanostrike/arsenal:latest` image. |
| `NANOSTRIKE_SOURCE_DIR` | Optional source directory for white-box analysis. |

Authentication is enabled automatically for non-loopback binds. Keep it enabled whenever the UI is reachable by other machines. See [`deploy/README.md`](deploy/README.md) for TLS, offline bundles, appliance deployment, and additional security guidance.
