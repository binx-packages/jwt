# Contributing to jwt

Thanks for helping! jwt is BinX's package for JSON Web Tokens: it makes and checks what people carry after they sign in. A mistake here lets the wrong person in, so the safe way is always the default.

## Reporting a problem or an idea

Questions and open-ended ideas go to the [discussions board](https://github.com/orgs/binx-lang/discussions), shared by every BinX repository. For a bug or a concrete change, use the issue forms: they ask for what's needed to act on it (the smallest program that shows it, with a key made for it and never one in use, `binx --version`, your system). Search the issues first; it may already be there. A security problem (a token accepted that shouldn't be, a crash or a hang on hostile input, a limit that doesn't hold) goes to GitHub's private [Report a vulnerability](https://github.com/binx-packages/jwt/security/advisories/new) form, never a public issue.

## Pull requests

Every change comes with a test, and `./test.sh` passes: it runs the tests, the vectors of the RFCs and of Project Wycheproof among them, and requires every line of the package to run. The package reaches nothing outside the program (`binx check --permissions jwt.bx`), and stays that way: what needs the network goes in the [jwks](https://github.com/binx-packages/jwks) package. A change that makes a check less strict says why in the pull request. A change to how tokens are read or written comes with a run of `interop/run.sh`, which exchanges tokens with two Go packages. Format with `binx fmt`, and say what changed in the README. A change that touches speed comes with the numbers of `bench/run.sh` before and after.

For anything bigger than a fix, open an issue first. One pull request per change.

Everything else (how to behave, what makes a good change) is in the [BinX contributing guide](https://github.com/binx-lang/compiler/blob/main/CONTRIBUTING.md).

## License of contributions

This repository is licensed under the [Apache License, Version 2.0](LICENSE). By sending a pull request, you agree that your contribution is licensed the same way (section 5 of the license), including its patent grant. Only send code you wrote yourself, or code whose license allows it.
