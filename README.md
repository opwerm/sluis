# sluis

sluis is an open-source identity and access broker. People, programs and AI agents prove who they are with the account they already have, and sluis gives them short-lived access to the systems they may use.

**The name.** *sluis* is Dutch for a sluice or canal lock (plural *sluizen*). Pronounced /slœy̯s/, roughly "slouse", with the Dutch *ui* sound of *huis*. [Hear it](https://commons.wikimedia.org/wiki/File:Nl-sluis.ogg) · [Wiktionary](https://en.wiktionary.org/wiki/sluis)

## Where it stands

Version 1 is in service. It lives on the `master` branch of [truvity/sluis](https://github.com/truvity/sluis).

Version 2 is in test, with test data only. It is the line on the `main` branch of this repository, and its latest release is the alpha [`v0.1.0-alpha.2`](https://github.com/opwerm/sluis/releases/tag/v0.1.0-alpha.2) of 2027-01-01. The first goal is one self-hosted installation that runs on v2 instead of v1; the [roadmap](https://sluis.id/roadmap/) shows what is built and what comes next. Nothing of v2 is ready for real use before real keys are on the boards, which is step 4 there.

## Code, problems and releases

- **The code of v2** is in this repository, [opwerm/sluis](https://github.com/opwerm/sluis), on the branch `main`.
- **Report a problem** or an idea in [its issues](https://github.com/opwerm/sluis/issues). Report a vulnerability privately, as [SECURITY.md](SECURITY.md) says.
- **Issue and pull request numbers** in the texts so far are numbers of [truvity/sluis](https://github.com/truvity/sluis/issues), where the earlier issues stay. The same number here means something else.
- **The Go module** is `sluis.id`, for example `go get sluis.id@latest`. It is in development: until 1.0.0 the interfaces for other programs can change.
- **v1**, its releases and its documentation ([sluis.id/v1](https://sluis.id/v1/)) stay in [truvity/sluis](https://github.com/truvity/sluis).

## The family

sluis is one of a set of projects for a small cloud of your own; [atoom.id/together](https://atoom.id/together) shows how they fit. It shares its design with three products, each with a repository of its own: [atoom](https://github.com/opwerm/atoom) (ports, drivers and blocks), [audit](https://github.com/truvity/audit) (the audit log) and [session](https://github.com/truvity/session) (browser sessions for websites).

## Read more

- Documentation: https://sluis.id (start at the [overview](https://sluis.id/overview/)).
- See the console with nothing to install: the [live demo](https://sluis.id/demo/). To run sluis, build [the local installation](https://sluis.id/runtimes/local/) from this repository.
- The order of the work: the [roadmap](https://sluis.id/roadmap/).
- Working on sluis: [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md) and [SECURITY.md](SECURITY.md). Report a vulnerability as SECURITY.md says, never in an issue.
- The sister project [ritueel](https://ritueel.id) plans and records each use of a root key.

sluis is released under the licence in [LICENSE](LICENSE).
