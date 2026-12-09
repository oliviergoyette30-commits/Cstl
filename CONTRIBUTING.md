# Contributing

Issues and pull requests are welcome. A few rules keep the project
trustworthy.

## Claims are measured

Every claim in the README, `AGENTS.md` or the specs comes with the test or
the benchmark that measures it. A change that alters behavior updates the
text, and a new claim comes with its test. If something written does not
match what you observe, that is a bug worth an issue.

## Before a pull request

```bash
cargo build --bin amthe_parser
cargo test && cargo clippy --all-targets
pip install ./sdk/python && (cd sdk/python && python -m pytest -q)   # the SDK suite
cd sdk/typescript && npm install && npm test                 # if you touched TypeScript
cd sdk/go && go test ./...                                   # if you touched Go
cd sdk/java && mvn test                                      # if you touched Java
```

The CI also runs the live suites (real server, real tokens) and the formal
model (`formal/`). A pull request is merged only when they are green.

## Wire changes

The protocol is frozen in `docs/AMTHE_CONTROL_SPEC_v1_EN.md`. A change to
what is signed, or to the wire, also updates the spec and the shared
vectors (`conformance/vectors.json`, `sdk/typescript/test/*.json`), and must
give the same bytes in every SDK.

## Licenses

The server and its components are under the Business Source License 1.1;
the SDKs, the conformance tests and the specification are under Apache 2.0
(`LICENSING.md`). By contributing, you agree that your contribution is
released under the license of the files it touches.

Security flaws go through `SECURITY.md`, not a public issue.
