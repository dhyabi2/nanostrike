# Deploying NanoStrike (enterprise / portable)

Three ways to run the product, from quickest to most locked-down, plus the
security controls that make it safe to expose beyond a single operator's laptop.

> **Authorization still applies.** These are deployment mechanics only. The
> engine refuses live execution until the Rules-of-Engagement are acknowledged
> (operator, scope, RoE), exactly as before. Deployment does not change that gate.

---

## 1. Docker Compose (any Docker host)

```bash
docker compose build arsenal server     # build the two images once
docker compose up -d server             # control plane on :3333
docker compose logs server | grep auth  # read the generated bearer token
```

Because the container binds all interfaces, **authentication turns on
automatically**: a bearer token is generated and written to
`config/security.json` (and printed to the logs). Open `http://<host>:3333` and
paste the token at the login prompt. Pin your own token with
`NANOSTRIKE_API_TOKEN` instead of using the generated one.

The LLM (NanoGPT) key can be provided three ways: `NANOGPT_API_KEY` in the
environment, a mounted `config/llm.json`, or the **in-app Settings screen**
(the key is stored server-side and never returned to the browser).

## 2. Offline / air-gapped bundle (runs anywhere)

```bash
./deploy/build-appliance.sh             # saves images + launcher to deploy/dist
# copy deploy/dist/nanostrike-bundle.tgz to the target host, then:
tar xzf nanostrike-bundle.tgz && cd nanostrike-bundle && ./run.sh
```

No source, no registry, no internet needed on the target — just Docker. This is
the "runs in any place" deliverable.

## 3. Virtual-machine appliance

- **Cloud-init** (`cloud-init/user-data.yaml`): paste as user-data on AWS/GCP/
  Azure/Proxmox/libvirt/multipass to turn a stock Debian/Ubuntu image into an
  appliance on first boot.
- **Packer** (`packer/nanostrike.pkr.hcl`): bake a standalone `qcow2` (convertible
  to OVA/VMDK) on an operator build host with `packer build`.
- **systemd** (`systemd/nanostrike.service`): starts the stack on boot and stops it
  cleanly.

> Building a VM image needs a virtualization toolchain (packer + qemu) and
> several GB — it runs on a build host, not inside the app. The templates here
> are the reproducible definition; run them where that toolchain exists.

---

## Security controls (set at startup via env or `config/security.json`)

| Control | Variable | Default | Notes |
|---|---|---|---|
| **Auth** | `NANOSTRIKE_API_TOKEN`, `NANOSTRIKE_REQUIRE_AUTH` | on when bind ≠ loopback | Bearer token on every `/api/*` except `/api/health`. 401 → UI login prompt. |
| **Bind host** | `NANOSTRIKE_BIND` | `127.0.0.1` (container: `0.0.0.0`) | Loopback = single-operator; `0.0.0.0` = network-exposed (auth forced). |
| **CORS** | `NANOSTRIKE_CORS_ORIGINS` | same-origin only | Comma-separated allowlist; no wildcard by default. |
| **Audit** | `NANOSTRIKE_AUDIT_DIR` | `audit/` | Append-only JSONL, one line per request (who/what/status/latency). Ship to your SIEM. |
| **TLS** | compose `--profile tls` + `NANOSTRIKE_DOMAIN` | off | Caddy terminates HTTPS and proxies to `:3333` (auto certs). |
| **LLM key** | `NANOGPT_API_KEY` / Settings UI | unset | Stored server-side; never sent to the browser. |

`config/security.json` and `config/llm.json` hold secrets and are gitignored —
they are never committed and never baked into an image.

### Threat-model notes (be honest with your security team)

- The server mounts the **Docker socket** to spawn arsenal containers. That is
  root-equivalent on the host. Run it on a dedicated host/VM, keep
  `NANOSTRIKE_ARSENAL_PRIVILEGED` **off** unless an engagement needs it, and put the
  whole box inside the network segment authorized for testing.
- Audit logging records the **presence** of a credential, never its value, and
  the token is compared in constant time. Rotate the token by replacing it in
  `config/security.json` (or the env) and restarting.
- There is still no per-user RBAC — it is a single shared token. Multi-user
  identity (SSO/OIDC) is the next step if several operators need distinct audit
  identities.
