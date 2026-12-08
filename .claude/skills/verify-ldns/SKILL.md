---
name: verify-ldns
description: Prove a change to this ldns fork works by driving its in-tree command line tools (ldns-keygen, ldns-signzone, ldns-verify-zone, ldns-read-zone, ldns-nsec3-hash, ldns-key2ds) on throwaway zones and recording every command, its output and exit code as evidence. Use after changing the library or the example tools (DNSSEC signing, NSEC/NSEC3/NSEC6 chains, ML-DSA-44 keys, RR type parsing) to show the result the way a zone operator sees it.
---

# Verify ldns

ldns is a library. Users reach it through the command line tools in `examples/`, so this skill proves behavior by running those tools on throwaway zones. `drill/drill` needs the network and is not mapped. The tpkg suite in `test/` is the regression harness; this skill is for showing one change working end to end.

All commands below run from the repository root, with:

```sh
V=.claude/skills/verify-ldns/scripts/verify-ldns
```

## Launch

There is no server. Every tool runs once and exits, so launching means building the tools.

Configured checkout (a `Makefile` exists at the repository root):

```sh
$V build
```

`build` runs `make -j<cores> lib examples drill`. The checkout is ready when `$V doctor` exits 0.

Fresh checkout (no `Makefile`), as in `README.git`, with this machine's OpenSSL:

```sh
git submodule update --init
libtoolize -ci
autoreconf -fi
./configure --with-ssl=/opt/homebrew/opt/openssl@3 --with-examples --with-drill
$V build
```

ML-DSA-44 is compiled in only when OpenSSL declares `NID_ML_DSA_44` and `OSSL_PKEY_PARAM_ML_DSA_SEED`; `doctor` reports whether it was.

Teardown is `$V cleanup <run-id>` for each run. Nothing keeps running in the background.

Several runs can drive the tools at the same time, because each run has its own work directory. Never run `$V build` while another agent is driving tools in this checkout: relinking replaces the binaries under it.

## Doctor

```sh
$V doctor
```

Read-only. It prints the branch, commit, number of changed paths and the evidence directory. It then checks that the tree is configured, that OpenSSL and ML-DSA-44 are compiled in, and that the build is up to date (`make -n` has no libtool steps pending). It also checks that every tool exists and that the in-tree `ldns-version` runs. Exit 0 means the checkout is worth driving.

Run it first, and again whenever output looks wrong. If "build is up to date" fails, run `$V build`; otherwise you are proving old code.

## Drive

```sh
RUN=$($V new-run sign-nsec3)
$V run "$RUN" -- ldns-signzone -n -t 0 -f nsec3.signed example.zone Kexample.+018+39938 Kexample.+018+21585
$V run "$RUN" -- ldns-verify-zone nsec3.signed
```

- `new-run <feature-id>` creates a work directory holding the seed data, starts the transcript, and prints the run id.
- `run <run-id> -- <command> [args]` runs the command inside the work directory, with `examples/` and `drill/` first on `PATH`. It prints the command's stdout and stderr, returns its exit code, and appends all of it to the transcript.
- For pipes or redirections, wrap the command: `$V run "$RUN" -- sh -c '...'`.

Seed data, copied into every work directory from `test/22-ml-dsa.tpkg`:

- `example.zone`: origin `example.`, with SOA, NS `ns1`, `ns1 A 192.0.2.1` and `www A 192.0.2.2`.
- ML-DSA-44 key pairs for `example.`: KSK `Kexample.+018+39938` and ZSK `Kexample.+018+21585`.

Per-feature recipes are in [features/README.md](features/README.md).

Never run a bare `ldns-signzone`, `ldns-verify-zone` or `drill` outside `$V run`. Homebrew's ldns is on `PATH` at `/opt/homebrew/bin`; it has no MLDSA44 and none of this branch's changes. Never run `examples/.libs/*` directly either: those binaries look for `/usr/local/lib/libldns.3.dylib` and dyld aborts. The `# resolved:` line under each command in the transcript names the binary that ran, and it must be under this repository's `examples/` or `drill/`.

## Evidence

Evidence for a run lives in `$VERIFY_LDNS_ROOT/evidence/<run-id>/`. The root defaults to `${TMPDIR:-/tmp}/verify-ldns`, and `doctor` prints the resolved path.

- `transcript.txt` starts with the feature id, UTC start time, branch, full commit, changed paths and ldns version. After that, every `run` adds the command, the resolved binary, stdout, stderr and the exit code.
- `$V save "$RUN" <file>...` copies output files from the work directory next to the transcript, such as signed zones, `.key` and `.ds` files. It refuses `.private` files.

Proof standards:

- Drive the tools the way an operator does: keygen, then signzone, then verify-zone. A test program calling library functions belongs in `test/*.tpkg`, not here.
- Show the action and the resulting state. Print the records the command produced (`ldns-read-zone -E <type>`), not only "Zone is verified and complete".
- Check the side effects: the files a command writes exist and parse back with `ldns-read-zone`.
- Prove the negative. Anything that validates must also reject a broken input (a changed record, a gap in a chain) with a nonzero exit.
- Cross-check with an independent tool where one exists, such as `ldns-nsec3-hash` for NSEC3 owner names and `ldns-key2ds` for DS records.
- Give the transcript path in your report.

## Cleanup

```sh
$V cleanup "$RUN"
```

This deletes the run's work directory (inputs, keys including `.private` files, outputs) and keeps its evidence directory. No processes are started, so there is nothing to kill. Delete an old evidence directory by hand only when it is your own run's and no longer needed.

## Helpers

`scripts/verify-ldns` is the only helper:

```
verify-ldns build | doctor | new-run <feature-id> | run <run-id> -- <command> [args] | save <run-id> <file>... | cleanup <run-id>
```

Set `VERIFY_LDNS_ROOT` to move work and evidence directories elsewhere.
