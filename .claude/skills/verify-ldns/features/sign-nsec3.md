# Sign a zone with NSEC3

`ldns-signzone -n` lets an operator sign a zone with an NSEC3 chain, which proves which names exist using hashed owner names. The operator chooses iterations, salt and opt-out. `ldns-nsec3-hash` gives an independent hash of a name, and `ldns-verify-zone` must reject a chain with a gap.

## Sub-features

- `sign-nsec3-sign` signs with NSEC3, zero extra iterations and no salt.
- `sign-nsec3-param` publishes the chosen parameters in NSEC3PARAM.
- `sign-nsec3-chain` links every hashed name in one closed chain.
- `sign-nsec3-hash` gives NSEC3 owners that match `ldns-nsec3-hash` for each name.
- `sign-nsec3-salt` applies a salt and iteration count to every hash.
- `sign-nsec3-optout` sets the opt-out flag on every NSEC3.
- `sign-nsec3-verify` reports the signed zone verified and complete.
- `sign-nsec3-gap` rejects a zone with one NSEC3 record removed.

## How to get to it (user POV)

- Run `ldns-signzone -n [-a <algorithm>] [-t <iterations>] [-s <salt>] [-p] [-f <file>] <zonefile> <ksk> <zsk>`.
- Run `ldns-nsec3-hash [-t <iterations>] [-s <salt>] <name>`.
- Run `ldns-verify-zone <signed zonefile>`.

## Driving it with verify-ldns

Preconditions:

- `$V doctor` exits 0.
- `RUN=$($V new-run sign-nsec3)` printed a run id.

- **Sign.** Run `$V run "$RUN" -- ldns-signzone -n -t 0 -f nsec3.signed example.zone Kexample.+018+39938 Kexample.+018+21585`. Exit code 0.
- **Parameters.** Run `$V run "$RUN" -- ldns-read-zone -E NSEC3PARAM nsec3.signed`. The output is `example. 3600 IN NSEC3PARAM 1 0 0 -` (SHA-1, no flags, 0 iterations, no salt).
- **Chain.** Run `$V run "$RUN" -- ldns-read-zone -E NSEC3 nsec3.signed`. There are three NSEC3 records, each `1 0 0 -`. Each record's next hashed name is the owner label of another record, and following them returns to the start. The record with `NS SOA RRSIG DNSKEY NSEC3PARAM` is the apex.
- **Hash cross-check.** Run `$V run "$RUN" -- ldns-nsec3-hash -t 0 www.example.`. It prints `9kqnrpnekplbct2m3k9jh3cljviok2b5.`, which is the owner label of one of the NSEC3 records. Likewise `ns1.example.` hashes to `m1o89lfdo9rrf2f8r8ss42d81d09v48m` (the other record with `A RRSIG`), and `example.` hashes to `3msev9usmd4br9s97v51r2tdvmr9iqo1` (the apex record).
- **Verify.** Run `$V run "$RUN" -- ldns-verify-zone nsec3.signed`. Exit code 0 and `Zone is verified and complete`.
- **Gap.** Run `$V run "$RUN" -- sh -c "awk '\$4 == \"NSEC3\" && !done { done = 1; next } { print }' nsec3.signed > nsec3-gap.signed"`, then `$V run "$RUN" -- ldns-verify-zone nsec3-gap.signed`. The exit code is nonzero, with an error that an NSEC3 record is missing or points to the wrong next hashed owner name.
- **Salt.** Run `$V run "$RUN" -- ldns-signzone -n -t 1 -s 0a1b -f salt.signed example.zone Kexample.+018+39938 Kexample.+018+21585`. `ldns-read-zone -E NSEC3PARAM salt.signed` prints `1 0 1 0a1b`. `ldns-nsec3-hash -t 1 -s 0a1b www.example.` prints `9uf28qqkpntp5t9kvj11501smkn7regm.`, which is one of the NSEC3 owner labels in `salt.signed`.
- **Opt-out.** Run `$V run "$RUN" -- ldns-signzone -n -t 0 -p -f optout.signed example.zone Kexample.+018+39938 Kexample.+018+21585`. `ldns-read-zone -E NSEC3 optout.signed` shows `1 1 0 -` on every record, and `ldns-verify-zone optout.signed` exits 0.
- **Proof.** Run `$V save "$RUN" nsec3.signed salt.signed optout.signed`. The evidence directory holds the three signed zones and the transcript.

## Gotchas

- Without `-t`, `ldns-signzone -n` uses 1 iteration (NSEC3PARAM `1 0 1 -`). Pass `-t 0` for the RFC 9276 setting, and give `ldns-nsec3-hash` the same `-t` and `-s`, or the hashes will not match.
- `ldns-nsec3-hash` prints the hash as a label with a trailing dot. NSEC3 owners carry the zone name after it, as in `9kqnrpnekplbct2m3k9jh3cljviok2b5.example.`.
- The gap recipe removes an NSEC3 record but leaves its RRSIG, so the error is about the chain, not a signature.
- The verifier errors on opted-out delegations in general. `example.zone` has no delegations, so the opt-out recipe still verifies.
