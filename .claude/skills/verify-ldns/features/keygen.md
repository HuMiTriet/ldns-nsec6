# Key generation

`ldns-keygen` lets an operator create DNSSEC key pairs for a zone, as a key-signing key (with its DS record) or a zone-signing key. It prints the key's base name, writes `.key`, `.private` and (for a KSK) `.ds` files, and refuses an algorithm it does not know.

## Sub-features

- `keygen-list` lists the supported algorithms, including MLDSA44.
- `keygen-ksk` creates an ML-DSA-44 KSK with flags 257 and a SHA-256 DS file.
- `keygen-zsk` creates an ML-DSA-44 ZSK with flags 256 and no DS file.
- `keygen-classic` creates an ED25519 KSK, algorithm 15.
- `keygen-ds` derives the same DS from the public key with `ldns-key2ds`.
- `keygen-usable` signs and verifies a zone with the new pair.
- `keygen-bad-algo` rejects an unknown algorithm name.

## How to get to it (user POV)

- Run `ldns-keygen -a list` to see the algorithms.
- Run `ldns-keygen -a <algorithm> [-k] <zone>` to create a key pair in the current directory.
- Run `ldns-key2ds -n -2 <base>.key` to print a key's SHA-256 DS record.

## Driving it with verify-ldns

Preconditions:

- `$V doctor` exits 0 and reports "ML-DSA-44 compiled in".
- `RUN=$($V new-run keygen)` printed a run id.

- **List algorithms.** Run `$V run "$RUN" -- ldns-keygen -a list`. Exit code 0, and the list includes `MLDSA44` and `ED25519`.
- **ML-DSA-44 KSK.** Run `KSK=$($V run "$RUN" -- ldns-keygen -a MLDSA44 -k example.)`. Exit code 0, and `$KSK` has the form `Kexample.+018+<5 digits>`.
- **ML-DSA-44 ZSK.** Run `ZSK=$($V run "$RUN" -- ldns-keygen -a MLDSA44 example.)`. Exit code 0, and `$ZSK` has the form `Kexample.+018+<5 digits>`.
- **Files written.** Run `$V run "$RUN" -- sh -c "ls $KSK.* $ZSK.*"`. The KSK has `.ds`, `.key` and `.private` files; the ZSK has only `.key` and `.private`.
- **Flags and algorithm.** Run `$V run "$RUN" -- sh -c "awk '{print \$1, \$3, \$4, \$5, \$6}' $KSK.key $ZSK.key"`. The output is `example. DNSKEY 257 3 18`, then `example. DNSKEY 256 3 18`.
- **DS cross-check.** Run `$V run "$RUN" -- cat $KSK.ds` and `$V run "$RUN" -- ldns-key2ds -n -2 $KSK.key`. Both DS lines end in the same key tag, `18 2` and the same 64-hex-digit digest. Only the TTL column differs.
- **Classic algorithm.** Run `ED=$($V run "$RUN" -- ldns-keygen -a ED25519 -k example.)`. `$ED` has the form `Kexample.+015+<5 digits>`.
- **Usable pair.** Run `$V run "$RUN" -- ldns-signzone -f fresh.signed example.zone $KSK $ZSK`, then `$V run "$RUN" -- ldns-verify-zone fresh.signed`. Both exit 0, and the second prints `Zone is verified and complete`.
- **Unknown algorithm.** Run `$V run "$RUN" -- ldns-keygen -a NOPE example.`. The exit code is nonzero, and stderr starts with `Algorithm NOPE not found`.
- **Proof.** Run `$V save "$RUN" $KSK.key $KSK.ds $ZSK.key`. The evidence directory holds the public files and the transcript.

## Gotchas

- `ldns-keygen` writes into the current directory and prints only the base name. Capture it with `$( ... )` or the later steps have nothing to refer to.
- Key tags are random, so never hard-code a generated base name. The seed keys `Kexample.+018+39938` and `Kexample.+018+21585` are the fixed ones.
- `.key` and `.ds` files from `ldns-keygen` have no TTL, while `ldns-key2ds` prints `3600`. Compare the key tag, algorithm, digest type and digest, not whole lines.
- An ML-DSA-44 public key is 1312 bytes. Print chosen fields of a `.key` file, not the whole line.
- `ldns-keygen -a ML-DSA-44` is accepted as an alias of `MLDSA44`.
