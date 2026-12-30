# NODRIX

**Manage your Linux servers, network tunnels and service connections from one place.**

NODRIX is an open-source, self-hosted network management platform. Instead of maintaining separate configurations and tools on every server, use a central dashboard to organize nodes, manage supported network engines, inspect connections and diagnose problems.

[Download Preview](https://github.com/AChWorks/nodrix/releases/tag/v1.0.0-preview.4) · [Getting started](#getting-started) · [Documentation](#documentation)

> **Preview:** NODRIX is under active development. The current release is intended for evaluation on isolated test servers, not production use. Full installed onboarding and operator acceptance is still in progress.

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

The current Preview is distributed for Linux AMD64 with systemd and a compatible libc runtime (GLIBC_2.34 or newer required by the published binary). Debian 13 was used for representative installed testing. Use a fresh or isolated server that you administer. Until Stable, install each Preview afresh; migration from a previous NODRIX Preview and compatibility with its data, profiles and launchers are not supported. A current-release restart and its ordinary backup/recovery are distinct from cross-Preview upgrades.

### 2. Install the Controller

On the selected test server, run the [Preview bootstrap](scripts/install-preview.sh)
from the trusted NODRIX repository:

```sh
bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/AChWorks/nodrix/main/scripts/install-preview.sh) && test -n "$s" && exec bash -c "$s" -- "$@"' --
```

The bootstrap detects the local server IP automatically. If it rejects a
domain, address, port, HTTPS method or certificate path, correct that
field at the next prompt. Ctrl+D cancels at an input prompt. Declining
the certificate authority terms stops setup before installation.
Leave the domain
empty for direct IP HTTPS on port 7788. For a domain, select its public HTTPS port (default 443) and an HTTPS method.
Automatic TLS is the recommended default for public port 443 when DNS
and public TCP 443 reach the server; it requires explicit acceptance of
the certificate authority terms. Select existing HTTPS ingress only if a
same-host reverse proxy already handles the public URL, or provide an
existing service-readable certificate/key for direct HTTPS. Other public
ports use one of those existing ingress/certificate methods.
If address discovery is ambiguous, select the server IP;
for NAT or a different public endpoint, pass explicit native options.
The installer requests administrator
access if needed, verifies the pinned Preview 4 launcher and
executable, prepares native prerequisites, PostgreSQL and the Controller
service, prompts for initial Owner credentials in interactive setup, and reports the dashboard and protected initial access details.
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

**Public checks are enabled on new Controllers.** Check-Host can publish
public node and service ingress IPs, TCP ports and results. Only register
authorized targets. Pause or change the five-minute schedule in Overview
before adding nodes or services. See [public checks](docs/OPERATIONS.md#public-connection-checks).

The installer reports the dashboard address (normally `https://SERVER_IP:7788`), the public certificate and the protected initial owner password file. Use those values to establish certificate trust and sign in. Initial IP-based HTTPS uses a self-signed certificate unless you select another trusted configuration.

Once signed in, explore the node inventory, connection views, settings and monitoring. See the [HTTPS and setup instructions](docs/OPERATIONS.md#fresh-controller-host-setup) for domain and certificate options.

### 4. Add a test node

In the dashboard, open **Add node** and select **Install with command**, **SSH-assisted installation**, **Connect existing Agent**, or **Manual / Offline installation**. Use the matching verified Agent release and follow the [node onboarding guide](docs/OPERATIONS.md#controller-panel-add-node). Verify authenticated Agent contact separately from installation.

The ordinary generated Agent profile prepares the selected supported engine on first authorized managed use. Compatible installed engines can be reused; native engine executables are not bundled. See [managed first-use preparation](docs/OPERATIONS.md#managed-first-use-engine-preparation).

## Preview limitations

The download above installs **Preview 4**. It includes the guided installer and updated operator panel and supports fresh installation, independent enrollment, managed engine preparation and scoped monitoring. Deferred engines and DNS/CDN functionality remain outside R1.

The development branch includes [the panel and monitoring changes in #99](https://github.com/AChWorks/nodrix/pull/99). The [isolated installation results](https://github.com/AChWorks/nodrix/pull/99#issuecomment-8193746674) cover that development build. Running the bootstrap above still selects Preview 4.

The [Preview 4 installation test](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7801430148) verified SSH enrollment and Backhaul TCP forwarding with preconfigured adapters. Earlier [isolated lab checks](https://github.com/AChWorks/nodrix/pull/95) covered SSH installation and retry, a panel-created Backhaul TCP connection between two Agents, scoped access, and Full and Compact recovery. The [operator guide](docs/OPERATIONS.md#connections-in-web-and-interactive-console-r1-development) explains how to verify forwarding. Field evaluation and final Owner acceptance remain open.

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
