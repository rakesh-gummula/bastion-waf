# Contributing

Use Node.js 24.14 or later and run `npm test` and `npm run policy:check` from the repository root. The native gateway has no third-party npm dependencies.

Keep an enforcement change close to a regression test. For a new rule, include a benign near-match, rule ID, affected input fields and rationale for its score. Prefer a harmless marker when exercising policy mechanics. Verify that a denied request never reaches the fixture origin.

For changes to Compose or CRS settings, run the layered smoke test described in the README. Document any change to the proxy trust boundary, default policy, persisted data format or operator API. Use the [security reporting process](SECURITY.md) for vulnerabilities.
