# Security policy

## Reporting a vulnerability

Report a security problem privately, not in a public issue: use
[Report a vulnerability](https://github.com/Arsslensoft/Amethystora-Apps/security/advisories/new) on this
repository's Security tab. The report stays between you and the maintainers until a fixed image is
out, and the advisory is published with it. Please keep the details to yourself until then.

Say as much as you can of:

- the commit, layer or image you found it on (`rpm-ostree status` names an image exactly),
- what an attacker gains, and from where: another user, an app, the network, physical access,
- the steps that show it.

## Scope

A report belongs here when the problem is in something this repository makes:

- the apps, the services and the libraries of this workspace,
- how they are built, signed and published (`.github/workflows/`),
- the published layer itself.

A problem in Amethystora's desktop, its settings or its images belongs to
[Amethystora](https://github.com/Arsslensoft/Amethystora/security/advisories/new), and one in a package that Fedora or
Universal Blue ships unchanged belongs to that project. When it is not clear which it is, report it here.

## Supported versions

Fixes go into a new layer, which Amethystora takes into its next images. An older layer is not patched in place.
