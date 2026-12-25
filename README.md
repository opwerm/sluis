# sluis

sluis is an open-source identity and access broker for people, robots and external systems. It sits between the identity providers that already know who someone is and the systems that need a credential before they let that someone in.

**The name.** *sluis* is Dutch for a sluice or canal lock (plural *sluizen*). Pronounced /slœy̯s/, roughly "slouse", with the Dutch *ui* sound of *huis*. [Hear it](https://commons.wikimedia.org/wiki/File:Nl-sluis.ogg) · [Wiktionary](https://en.wiktionary.org/wiki/sluis)

## Where it stands

v2 is the line on the `main` branch. Its core is being built: `v2.0.0-alpha.1` was published on 2026-11-08. The first goal is one self-hosted installation that runs on v2 instead of v1; the [roadmap](https://sluis.id/roadmap/) shows the stages. v1 runs in production and lives on the `master` branch of [truvity/sluis](https://github.com/truvity/sluis).

## Code, problems and releases

- **The code of v2** is in this repository, [opwerm/sluis](https://github.com/opwerm/sluis), on the branch `main`.
- **Report a problem** or an idea in [its issues](https://github.com/opwerm/sluis/issues). Report a vulnerability privately, as [SECURITY.md](SECURITY.md) says.
- **Issue and pull request numbers** in the texts so far are numbers of [truvity/sluis](https://github.com/truvity/sluis/issues), where the earlier issues stay. The same number here means something else.
- **The Go module** is `sluis.id`, for example `go get sluis.id@latest`. It is in development: until 1.0.0 the interfaces for other programs can change.
- **v1**, its releases and its documentation ([sluis.id/v1](https://sluis.id/v1/)) stay in [truvity/sluis](https://github.com/truvity/sluis). The alpha release [`v2.0.0-alpha.1`](https://github.com/truvity/sluis/releases/tag/v2.0.0-alpha.1) of v2 was published there too.

## The family

sluis shares its design with three products, each with a repository of its own, and [sluis.id](https://sluis.id) is the site of the family: [atoom](https://github.com/opwerm/atoom) (ports, drivers and blocks), [audit](https://github.com/truvity/audit) (the audit log) and [session](https://github.com/truvity/session) (browser sessions for websites).

## Read more

- Documentation: https://sluis.id (start at the [overview](https://sluis.id/overview/)).
- The order of the work: the [roadmap](https://sluis.id/roadmap/).
- Working on sluis: [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md) and [SECURITY.md](SECURITY.md). Report a vulnerability as SECURITY.md says, never in an issue.
- Root custody lives in the sister project [ritueel](https://ritueel.id).

sluis is released under the licence in [LICENSE](LICENSE).
