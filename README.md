# NODRIX

**Manage your Linux servers, network tunnels and service connections from one place.**

NODRIX is an open-source, self-hosted network management platform. Instead of maintaining separate configurations and tools on every server, use a central dashboard to organize nodes, manage supported network engines, inspect connections and diagnose problems.

[Download Preview](https://github.com/AChWorks/nodrix/releases) · [Getting started](#getting-started) · [Documentation](#documentation)

> **Preview:** NODRIX is under active development. The current release is intended for evaluation on isolated test servers, not production use. Some onboarding workflows are still incomplete.

## What you can do

- **Manage nodes:** organize Linux servers, inspect available resources and check their management status.
- **Manage network connections:** configure supported private links, tunnels and service forwarding through a shared interface.
- **Use existing engines:** work with compatible [Simple Tun Link](https://github.com/ach1992/simple-tun-link), [Backhaul](https://github.com/Musixal/Backhaul) and [FRP](https://github.com/fatedier/frp) installations instead of replacing their native implementations.
- **Operate and troubleshoot:** inspect supported resources, review operation results, monitor recorded health information and use native lifecycle and recovery workflows.
- **Choose your interface:** use the web dashboard, interactive terminal console or supported API/MCP operations.

These capabilities exist at different stages of qualification. See [Preview limitations](#preview-limitations) and the [implemented coverage](docs/OPERATIONS.md#actual-coverage-boundary) before evaluating a specific workflow.

## How it works

NODRIX separates the management application from the engines that carry network traffic.

- **Controller:** the central management application, including the web dashboard and its PostgreSQL database.
- **Agent:** a small node-local management service that runs on each managed server, with its own local state.
- **Network engines:** independently running services that provide the actual connectivity. NODRIX manages compatible engines; it is not itself a replacement tunnel protocol or a mandatory central traffic relay.

The Controller and Agent are distributed in the same NODRIX executable with different setup roles.

## Getting started

### 1. Choose a test server

The current Preview is distributed for Linux AMD64 with systemd and a compatible libc runtime (GLIBC_2.34 or newer required by the published binary). Debian 13 was used for representative installed testing. Start with a fresh or isolated server that you administer.

### 2. Install the Controller

On the selected test server, run the [Preview bootstrap](scripts/install-preview.sh)
from the trusted NODRIX repository:

```sh
bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/AChWorks/nodrix/main/scripts/install-preview.sh) && test -n "$s" && exec bash -c "$s" -- "$@"' --
```

The installer detects the local server IP automatically. Leave the domain
empty for direct IP HTTPS on port 7788. If using an existing same-host
HTTPS ingress, enter its domain and optional public port (default 443).
The published Preview does not automatically provision domain HTTPS at first
installation. If address discovery is ambiguous, select the server IP;
for NAT or a different public endpoint, pass explicit native options.
The installer requests administrator
access if needed, verifies the pinned published Preview launcher and
executable, prepares native prerequisites, PostgreSQL and the Controller
service, and reports the dashboard and initial owner access details.
No Go compiler or manual database creation is required for the ordinary
supported installation.

The command downloads the complete bootstrap before executing it and returns
a failure status if acquisition or installation fails.

For automation, append `-ip SERVER_IP` and any other native options after
the final `--`.
For existing installations, custom HTTPS/ingress, offline installation,
or independently verified downloads, use the
[Controller setup and release launcher guide](docs/OPERATIONS.md#fresh-controller-host-setup).

### 3. Open the dashboard

The installer reports the dashboard address (normally `https://SERVER_IP:7788`), the public certificate and the protected initial owner password file. Use those values to establish certificate trust and sign in. Initial IP-based HTTPS uses a self-signed certificate unless you select another trusted configuration.

Once signed in, explore the node inventory, connection views, settings and monitoring. See the [HTTPS and setup instructions](docs/OPERATIONS.md#fresh-controller-host-setup) for domain and certificate options.

### 4. Add a test node

The Controller manages enrolled Agents. The earlier published Preview requires an already prepared local Agent configuration. The R1 development candidate adds Install with command and Manual / Offline enrollment through the same native installation workflow; use its matching verified release bundle when available. Follow the [node onboarding guide](docs/OPERATIONS.md#controller-panel-add-node), [manual enrollment guide](docs/OPERATIONS.md#manual-enrollment-of-a-new-or-existing-local-only-agent) and [Agent installation guide](docs/OPERATIONS.md#local-agent-host-installation) for the documented paths.

The Agent launcher is a local installation tool, not an automatic enrollment tool. Native engine executables are not included in the release bundle.

## Preview limitations

The published Preview does not include the newer R1 development onboarding flows or ordinary automatic fresh-node engine acquisition and activation. R1 development and its field acceptance remain separate from Preview publication. Full enrolled-node, connection, lifecycle and operator acceptance remains in progress. Additional planned engines and DNS/CDN functionality are not part of the initial Preview claim.

Check the [release notes](https://github.com/AChWorks/nodrix/releases) for the selected version and [R1 acceptance](https://github.com/AChWorks/nodrix/issues/69) for verified outcomes and remaining work. A successful local installation is not proof of managed-node connectivity or application traffic.

## Documentation

| I want to... | Guide |
| --- | --- |
| Install and configure the Controller | [Controller setup](docs/OPERATIONS.md#fresh-controller-host-setup) |
| Install or enroll an Agent | [Agent installation](docs/OPERATIONS.md#local-agent-host-installation) |
| Use the interactive terminal console | [Local console](docs/OPERATIONS.md#local-interactive-console) |
| Learn supported operations and limitations | [Operations](docs/OPERATIONS.md) |
| Back up or recover an installation | [Recovery](docs/RECOVERY.md) |
| Understand planned features | [Roadmap](docs/ROADMAP.md) |
| Report a bug or request a feature | [GitHub Issues](https://github.com/AChWorks/nodrix/issues) |

## Development

For contributors and technical reviewers, the [project specification](docs/PROJECT-SPEC.md), [architecture](docs/ARCHITECTURE.md), [program](https://github.com/AChWorks/nodrix/issues/1), [recovery acceptance](https://github.com/AChWorks/nodrix/issues/28), [Stage A](validation/stage-a/README.md) and [Stage B](validation/stage-b/README.md) validation guides describe the development requirements, evidence and delivery process. Start with [development instructions](AGENTS.md) and [change-impact validation](validation/README.md). Follow the applicable repository and review/authorization requirements. See also the [project descriptor](achworks.yaml) and [Koinon engineering contracts](https://github.com/AChWorks/koinon).

## License

NODRIX is an [AChWorks](https://github.com/AChWorks) project licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (AGPL-3.0-only). Third-party components retain their respective licenses; matching source and notices are included with the published release assets.
