# ldns verification map

This directory is the maintained source for verifying the user-facing behavior of this ldns fork. Read the index before driving the tools, then use the matching feature file as the recipe.

## Baseline preconditions

- Work from the repository root with `V=.claude/skills/verify-ldns/scripts/verify-ldns`.
- `$V doctor` exits 0. A failing "build is up to date" check means run `$V build` first.
- Start each feature with `RUN=$($V new-run <feature-id>)`. The work directory then holds `example.zone` and the ML-DSA-44 key pairs `Kexample.+018+39938` (KSK) and `Kexample.+018+21585` (ZSK).
- Run every tool through `$V run "$RUN" -- <command>`. Homebrew's ldns tools on `PATH` are a different build.

## Driving conventions

- Treat every command as literal. Keep quoting, flags and file names unchanged.
- Wrap pipes and redirections in `sh -c '...'` inside `$V run`.
- Name output files after the sub-feature (`nsec.signed`, `nsec3.signed`) so the transcript reads in order.
- ML-DSA-44 DNSKEY and RRSIG lines run to thousands of characters. Select records with `ldns-read-zone -E <type>` or print chosen fields with `awk`, instead of dumping whole signed zones.

## Proof and skip reporting

- Every tool run lands in `evidence/<run-id>/transcript.txt` with the command, the resolved binary, stdout, stderr and exit code.
- Save each produced file that the proof relies on with `$V save "$RUN" <file>`, except `.private` files.
- Pair each positive result with its negative: a validator must also reject the broken input in the recipe.
- Assert failures as a nonzero exit. The exit code is an ldns status number that differs between failures (11, 35, 36 have all been seen).
- Report an unreachable path with the attempted command and the unmet precondition. Do not report a sub-feature as verified through a different sub-feature's commands.
- Finish with `$V cleanup "$RUN"` and give the evidence path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior. It then uses exactly four H2 sections in this order.

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with verify-ldns` starts with `Preconditions:` and uses labeled bullets that pair each user action with an exact command and observable result.
4. `Gotchas` lists traps that can waste or invalidate a verification run.

Keep implementation details out of the map. Name only user paths, required state, commands, and observable proof.

## Features

- [Key generation](./keygen.md) covers listing algorithms, ML-DSA-44 and classic KSK/ZSK generation, DS output, and rejecting an unknown algorithm.
- [Sign a zone with NSEC](./sign-nsec.md) covers signing, the NSEC chain, verification, validity dates, and rejecting changed data and expired signatures.
- [Sign a zone with NSEC3](./sign-nsec3.md) covers NSEC3 parameters, salt, opt-out, owner-name hashes, and rejecting a broken chain.
- [Read and print zones](./read-zone.md) covers parsing, canonical sorting, type filters, unknown-type format, and rejecting bad rdata.

## Not mapped yet

- NSEC6 signing. When `ldns-signzone` gets its NSEC6 option, add `sign-nsec6.md`, modeled on `sign-nsec3.md`.
- `drill` queries. They need network access or a local server.
