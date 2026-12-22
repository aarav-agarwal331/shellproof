# Releasing

## Once

1. **PyPI:** at https://pypi.org/manage/account/publishing/ add a pending publisher. Project `shellproof`, owner `aarav-agarwal331`, repository `shellproof`, workflow `release.yml`, environment `pypi`.
2. **npm, first version only:** download the `npm` file from the release run, then `npm login` and `npm publish shellproof-0.1.0.tgz`.
3. **npm, later versions:** in the package's settings on npmjs.com add a trusted publisher (same owner, repository and workflow, environment `npm`). Then set the GitHub repo variable `NPM_READY` to `true`.

## Every release

1. Change the version in `Cargo.toml` and `crates/js/package.json`, run `cargo build` to update `Cargo.lock`, and add it to `CHANGELOG.md`.
2. Run the `release` workflow by hand first. It builds and tests everything without publishing.
3. Publish a GitHub Release with the tag `vX.Y.Z`.
