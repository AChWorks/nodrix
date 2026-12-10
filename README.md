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

### 2. Download and install the Controller

Open the [Preview release page](https://github.com/AChWorks/nodrix/releases) and select a version. Download its `install-controller-linux-amd64.sh`, `nodrix-linux-amd64` and `SHA256SUMS` into the same directory. Establish trust in the selected release and its checksums before execution.

From that directory, verify the downloaded files against the accepted checksums:

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

Confirm that both the executable and Controller launcher report `OK`. Then replace `SERVER_IP` with your test server's IP address and run as a local administrator:

```sh
sudo sh ./install-controller-linux-amd64.sh -ip SERVER_IP
```

If already signed in as root, omit `sudo`.

The native setup prepares the Controller service and local PostgreSQL database. No Go compiler is required on the target. See [Controller setup](docs/OPERATIONS.md#fresh-controller-host-setup) for prerequisites, database and HTTPS options, and [launcher verification](docs/OPERATIONS.md#release-bound-controller-launcher) for alternate artifact sources.

### 3. Open the dashboard

The installer reports the dashboard address (normally `https://SERVER_IP:7788`), the public certificate and the protected initial owner password file. Use those values to establish certificate trust and sign in. Initial IP-based HTTPS uses a self-signed certificate unless you select another trusted configuration.

Once signed in, explore the node inventory, connection views, settings and monitoring. See the [HTTPS and setup instructions](docs/OPERATIONS.md#fresh-controller-host-setup) for domain and certificate options.

### 4. Add a test node

The Controller manages enrolled Agents. In this Preview, Agent installation requires an already prepared local configuration. Follow the [node onboarding guide](docs/OPERATIONS.md#controller-panel-add-node), [manual enrollment guide](docs/OPERATIONS.md#manual-enrollment-of-a-new-or-existing-local-only-agent) and [Agent installation guide](docs/OPERATIONS.md#local-agent-host-installation) for the documented paths.

The Agent launcher is a local installation tool, not an automatic enrollment tool. Native engine executables are not included in the release bundle.

## Preview limitations

The current Preview does not yet provide a fully automatic short install-and-join flow for Agents, all planned Add node entry paths, or ordinary automatic fresh-node engine acquisition and activation. Full enrolled-node, connection, lifecycle and operator acceptance remains in progress. Additional planned engines and DNS/CDN functionality are not part of the initial Preview claim.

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
