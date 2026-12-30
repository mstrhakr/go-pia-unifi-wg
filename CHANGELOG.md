# Changelog

## [0.2.0](https://github.com/mstrhakr/go-pia-unifi-wg/compare/v0.1.1...v0.2.0) (2026-12-30)


### Features

* **cli:** add -init-conf, -list-regions, GHCR Quick Start docs, and Unraid template ([#26](https://github.com/mstrhakr/go-pia-unifi-wg/issues/26)) ([27bda40](https://github.com/mstrhakr/go-pia-unifi-wg/commit/27bda4049b0aaec65d319483274d5a2f875f7d92))
* **docker:** publish multi-arch linux/amd64 and linux/arm64 images ([#27](https://github.com/mstrhakr/go-pia-unifi-wg/issues/27)) ([bd04a00](https://github.com/mstrhakr/go-pia-unifi-wg/commit/bd04a00190900458fcb5ba1a2aa890b2166feb1d))
* **notify:** add optional pure-Go webhook notifications ([#24](https://github.com/mstrhakr/go-pia-unifi-wg/issues/24)) ([ce8e518](https://github.com/mstrhakr/go-pia-unifi-wg/commit/ce8e5188f8f9130756109f60c27819eeb5826eeb))
* **unifi:** create or select WireGuard VPN client during initial setup ([#31](https://github.com/mstrhakr/go-pia-unifi-wg/issues/31)) ([6b34638](https://github.com/mstrhakr/go-pia-unifi-wg/commit/6b3463894f8e94d5508f1ae3905418f0fb74176c)), refs [#23](https://github.com/mstrhakr/go-pia-unifi-wg/issues/23)
* **watchdog:** hydrate dashboard state from UniFi networkconf on startup ([#21](https://github.com/mstrhakr/go-pia-unifi-wg/issues/21)) ([286b0ad](https://github.com/mstrhakr/go-pia-unifi-wg/commit/286b0ad6447022c3f0b820de0b91bf6fc9c215b1))
* **watchdog:** verify tunnel handshake after rotation and fail over faster ([#22](https://github.com/mstrhakr/go-pia-unifi-wg/issues/22)) ([e500387](https://github.com/mstrhakr/go-pia-unifi-wg/commit/e500387e0906b7b44a3a85d9f47d20636f7a6bf0))
* **web:** add guided web Setup Wizard for initial configuration ([#29](https://github.com/mstrhakr/go-pia-unifi-wg/issues/29)) ([7c95a25](https://github.com/mstrhakr/go-pia-unifi-wg/commit/7c95a25cb8c4ce605468bf56ee2b5221fa11866d))


### Bug Fixes

* **docker:** use docker manifest to publish multi-arch OCI index ([#28](https://github.com/mstrhakr/go-pia-unifi-wg/issues/28)) ([36edfd6](https://github.com/mstrhakr/go-pia-unifi-wg/commit/36edfd6e9d2c78213f47d91dea98a476ce30e3f6))

## [0.1.1](https://github.com/mstrhakr/go-pia-unifi-wg/compare/v0.1.0...v0.1.1) (2026-12-30)


### Features

* initial PIA-to-UniFi WireGuard sync and watchdog daemon ([f241a85](https://github.com/mstrhakr/go-pia-unifi-wg/commit/f241a8560d16eac79db6b54ebaadbb15b13565d8))


### Bug Fixes

* **build:** align Go 1.27.5 toolchain and pinned Docker base image ([#5](https://github.com/mstrhakr/go-pia-unifi-wg/issues/5)) ([9b7f1c0](https://github.com/mstrhakr/go-pia-unifi-wg/commit/9b7f1c02dc9843bcde29e4711f120a15142c1e92))
* **security:** resolve CodeQL TLS alerts and harden secret handling ([#10](https://github.com/mstrhakr/go-pia-unifi-wg/issues/10)) ([0f429e2](https://github.com/mstrhakr/go-pia-unifi-wg/commit/0f429e2baf38d5c4f511a73c597596dcd001de5c))
* **unifi:** allow UUID networkconf IDs with hyphens ([#11](https://github.com/mstrhakr/go-pia-unifi-wg/issues/11)) ([cf65d56](https://github.com/mstrhakr/go-pia-unifi-wg/commit/cf65d56a5083484f79aa68982b8d0aff7c451e85))

## 0.1.0 (2026-12-29)


### Features

* initial PIA-to-UniFi WireGuard sync and watchdog daemon ([f241a85](https://github.com/mstrhakr/go-pia-unifi-wg/commit/f241a8560d16eac79db6b54ebaadbb15b13565d8))


### Bug Fixes

* **build:** align Go 1.27.5 toolchain and pinned Docker base image ([#5](https://github.com/mstrhakr/go-pia-unifi-wg/issues/5)) ([9b7f1c0](https://github.com/mstrhakr/go-pia-unifi-wg/commit/9b7f1c02dc9843bcde29e4711f120a15142c1e92))

## Changelog

Release Please maintains normal-release entries from Conventional Commits.
Beta/RC releases are explicitly requested candidates, not normal releases.
