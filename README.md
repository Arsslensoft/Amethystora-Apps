<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/amethystora-wordmark-dark.png">
    <img alt="Amethystora" src=".github/assets/amethystora-wordmark-light.png" width="360">
  </picture>
</p>

<h3 align="center">Apps: the apps and services of Amethystora, in Rust</h3>

<p align="center">
  <a href="https://github.com/Arsslensoft/Amethystora-Apps/actions/workflows/checks.yml"><img alt="Checks" src="https://github.com/Arsslensoft/Amethystora-Apps/actions/workflows/checks.yml/badge.svg?event=merge_group"></a>
  <a href="https://github.com/Arsslensoft/Amethystora-Apps/actions/workflows/publish.yml"><img alt="Publish Apps" src="https://github.com/Arsslensoft/Amethystora-Apps/actions/workflows/publish.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/Arsslensoft/Amethystora-Apps/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/Arsslensoft/Amethystora-Apps/actions/workflows/codeql.yml/badge.svg?branch=main"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Arsslensoft/Amethystora-Apps"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/Arsslensoft/Amethystora-Apps/badge"></a>
  <br>
  <a href="LICENSE"><img alt="Licence: Apache-2.0" src="https://img.shields.io/badge/licence-Apache--2.0-blue"></a>
  <a href="cosign.pub"><img alt="Signed with cosign" src="https://img.shields.io/badge/layers-signed%20with%20cosign-6f42c1"></a>
  <a href="CONTRIBUTING.md#signing-off-dco"><img alt="DCO: signed off" src="https://img.shields.io/badge/DCO-signed--off-3fb950"></a>
  <a href="https://www.conventionalcommits.org/en/v1.0.0/"><img alt="Conventional Commits" src="https://img.shields.io/badge/Conventional%20Commits-1.0.0-fe5196?logo=conventionalcommits&logoColor=white"></a>
  <a href="https://docs.renovatebot.com"><img alt="Renovate" src="https://img.shields.io/badge/renovate-enabled-1a1f6c?logo=renovatebot&logoColor=white"></a>
</p>

# Amethystora Apps

The apps and services of [Amethystora](https://github.com/Arsslensoft/Amethystora), one Cargo workspace in Rust. They are built,
tested, signed and published from here as one layer, and Amethystora pins it by digest instead of compiling it again for
every commit.

> [!NOTE]
> The move out of the Amethystora repository is under way. Until it is done, Amethystora still builds these itself.

## What is here

- [`apps/`](apps): the workspace. One program holds every window (the Manual, Security, Updates, Notes, Logs, Backups,
  Control, Phone, the Shelf, Trim, Help and the Vault); the services, the agent's tools, the plugin host, the PAM module and
  the glass's paint are programs and libraries of their own.
- What the apps are translated into stays in
  [Amethystora](https://github.com/Arsslensoft/Amethystora) (`system_files/shared/usr/lib/amethystora-<app>`), with the
  launchers and the manual, whose words are in the same lists.

## What is published

One image, `ghcr.io/arsslensoft/amethystora-layer-apps`, which is not one to run:

| Folder | What is in it |
|---|---|
| `out/` | the programs, the agent's model and the crates' licences, which Amethystora's build installs |
| `usr/` | the Node that Amethystora's image tests run on |
| `apps/` | the sources the programs were built from, which the image tests read |
| `contract/` | the tests that compare the apps with Amethystora's own files, to be run again on each image's |

```bash
skopeo inspect docker://ghcr.io/arsslensoft/amethystora-layer-apps:45 | jq '.Labels["org.amethystora.apps"] | fromjson'
```

## How it is built

[`plan.sh`](scripts/plan.sh) resolves the base image to a digest and checks it against Universal Blue's key, and
[`inputs.sh`](scripts/inputs.sh) fetches the agent's model and the files of Amethystora's that the tests read, at the commit
[`versions.yml`](versions.yml) names. Then [`build-apps.sh`](build_files/build-apps.sh) runs twice at the same time: once for
every crate's tests, once for the programs. [`layer.sh`](scripts/layer.sh) puts the two together, so a layer exists only
if every test passed.

- **Pull requests and the merge queue** do all of that and publish nothing.
- **`main`** also signs and publishes it, whenever something it is made from changes and every Monday.
- **Amethystora** then proposes the new layer in a pull request of its own, whose tests decide whether it is taken.

To build it on your own machine, as root, with [cosign](https://docs.sigstore.dev), skopeo, jq and podman:

```bash
scripts/plan.sh > /tmp/plan.json && scripts/inputs.sh
sudo scripts/build.sh /tmp/plan.json tests /tmp/halves/tests.tar
sudo scripts/build.sh /tmp/plan.json programs /tmp/halves/programs.tar
sudo scripts/layer.sh /tmp/plan.json /tmp/halves
```

## Signatures

What is published from here is signed with this repository's own [cosign](https://docs.sigstore.dev) key, whose public
half is [`cosign.pub`](cosign.pub). It is not the key Amethystora's images are signed with. Each signature names what it was
made for in the annotation `org.amethystora.layer`:

```bash
cosign verify --key cosign.pub -a org.amethystora.layer=amethystora-layer-apps:45 ghcr.io/arsslensoft/amethystora-layer-apps:45
```

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report a vulnerability privately, as [SECURITY.md](SECURITY.md) says.

## Licence

[Apache-2.0](LICENSE), with the credits in [NOTICE](NOTICE).
