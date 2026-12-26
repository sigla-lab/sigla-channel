# Working in this repository

An encrypted channel with one wire format and two implementations. This repository
is public: everything in it, including commit messages and pull requests, is written
in English and can be read by anyone.

## Check your work

```bash
scripts/check
```

CI runs this same script, one group per job: `rust` (Linux and macOS), `npm`,
`browser` and `fuzz`. Pass group names to run only those. You need `rustup`, Node.js
24 or later, `git`, `curl` and a C compiler; the script installs the rest at pinned
versions.

To add a check, add it to `scripts/check`, never to the workflow file alone.

## Layout

| Path | Contents |
|---|---|
| `PROTOCOL.md`, `vectors/` | The source of truth for the wire format |
| `crates/sigla-channel` | Rust implementation |
| `packages/sigla-channel` | TypeScript implementation |
| `fuzz/` | `cargo-fuzz` targets, with their own lockfile |

## Rules

- **The wire format does not change by accident.** Existing vectors never change
  within a wire version. A behavior change goes into `PROTOCOL.md` and both
  implementations in the same pull request. `npm run vectors:write` rewrites the
  files from the TypeScript generators; a diff in an existing entry means the change
  is wrong.
- **Both languages replay the same vectors** and use the same error codes.
- **The responder guarantees in `PROTOCOL.md` are interface**, with a test each in
  both languages.
- **No `unsafe`**, and library code never panics: every byte comes from a peer or a
  relay. Exceptions to a lint are `#[expect(..., reason = "...")]`.
- **The TypeScript core never touches the global `crypto`** and never sees a secret as
  bytes. Every secret goes through `SecretScope`, which releases it.
- **No product dependencies.** Neither package knows about the applications that use
  it.

## Why the handshake is written by hand

`snow`, the common Rust implementation of Noise, produces the same bytes; a test
compares the two. It is not used because it does not wipe keys, does not split the two
directions, panics when encryption fails, and does not expose the handshake hash the
device signature needs. Its audit also came before its P-256 support. Keep it a
development dependency, and keep `default_dh_len_breaks_the_wire_format`, which shows
that the comparison can fail.

## Compatibility checks

`cargo-semver-checks` compares the crate with the newest release on crates.io. While
the crate has never been published the index answers 404 and the check says that it was
skipped. It starts working by itself with the first release. Nothing equivalent runs
for the TypeScript types: review changes to exported types by hand.

## Commits

`<type>(<scope>): <summary>`, imperative, no final period. Types: `feat`, `fix`,
`refactor`, `test`, `docs`, `build`, `ci`, `chore`. The body says why, and ends with
`Refs SIG-123` when there is a ticket. The author email is a GitHub `noreply` address.

`main` takes changes only through a pull request. Read the whole diff once more before
merging: no secret, internal host name or link, or personal email.

## Never

- Publish to crates.io or npm, create a `v*` tag, or make a release, unless a
  maintainer asked for exactly that. None of these can be undone.
- Weaken a check, a ruleset or secret scanning to get a change through.
- Use an action that is not pinned to a full commit SHA.
- Commit a key, certificate, password or token. The fixed scalars in the vectors are
  public test values.

## Releasing

A maintainer does this by hand. Both packages always have the same version.

1. Set the version in `Cargo.toml` and `packages/sigla-channel/package.json`, refresh
   both lockfiles, and merge that with a green `ci-ok`.
2. On that commit, run `cargo publish --dry-run -p sigla-channel` and, in
   `packages/sigla-channel`, `npm ci` and `npm pack --dry-run`. Read both file lists.
3. Run the same commands for real: `cargo publish -p sigla-channel`, then
   `npm publish`.
4. Tag the commit `v<version>`.
