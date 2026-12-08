# Sign a zone with NSEC

`ldns-signzone` lets an operator sign a zone file with a KSK and a ZSK, producing a signed zone with DNSKEY, RRSIG and an NSEC chain that proves which names exist. `ldns-verify-zone` checks the result, and must reject a signed zone whose data was changed or whose signatures expired.

## Sub-features

- `sign-nsec-sign` signs `example.zone` with the seed ML-DSA-44 keys.
- `sign-nsec-chain` links every name in one closed NSEC chain.
- `sign-nsec-validity` uses inception now and expiration four weeks later by default.
- `sign-nsec-verify` reports the signed zone verified and complete.
- `sign-nsec-tamper` rejects a signed zone whose A record was changed.
- `sign-nsec-dates` signs with explicit dates and verifies inside and after that window.

## How to get to it (user POV)

- Run `ldns-signzone [-i <date>] [-e <date>] [-f <file>] <zonefile> <ksk> <zsk>`, giving keys by base name without `.private`.
- Run `ldns-verify-zone [-t <time>] <signed zonefile>`.

## Driving it with verify-ldns

Preconditions:

- `$V doctor` exits 0.
- `RUN=$($V new-run sign-nsec)` printed a run id.

- **Sign.** Run `$V run "$RUN" -- ldns-signzone -f nsec.signed example.zone Kexample.+018+39938 Kexample.+018+21585`. Exit code 0 and no output.
- **Chain.** Run `$V run "$RUN" -- ldns-read-zone -E NSEC nsec.signed`. There are three NSEC records: `example.` points to `ns1.example.`, `ns1.example.` to `www.example.`, and `www.example.` back to `example.`. The apex lists `NS SOA RRSIG NSEC DNSKEY`.
- **Validity.** Run `$V run "$RUN" -- sh -c "ldns-read-zone -E RRSIG nsec.signed | awk '{print \$5, \$9, \$10}' | sort -u"`. There is one line per covered type (A, DNSKEY, NS, NSEC, SOA). Column 2 is the expiration, 28 days after column 3, the inception, which is the current UTC time.
- **Verify.** Run `$V run "$RUN" -- ldns-verify-zone nsec.signed`. Exit code 0 and `Zone is verified and complete`.
- **Tamper.** Run `$V run "$RUN" -- sh -c "sed 's/192\.0\.2\.2\$/192.0.2.99/' nsec.signed > tampered.signed && ! cmp -s nsec.signed tampered.signed"` (exit 0 proves the A record changed). Then run `$V run "$RUN" -- ldns-verify-zone tampered.signed`. The exit code is nonzero.
- **Explicit dates.** Run `$V run "$RUN" -- ldns-signzone -i 20260101000000 -e 20371231000000 -f dated.signed example.zone Kexample.+018+39938 Kexample.+018+21585`. Then run `$V run "$RUN" -- ldns-verify-zone -t 20270601000000 dated.signed`, which exits 0. Then run `$V run "$RUN" -- ldns-verify-zone -t 20380101000000 dated.signed`, which exits nonzero and prints `DNSSEC signature has expired`.
- **Proof.** Run `$V save "$RUN" nsec.signed dated.signed`. The evidence directory holds both signed zones and the transcript.

## Gotchas

- Keys are given by base name. Passing `Kexample.+018+39938.private` or `.key` fails.
- `example.zone` sets `$ORIGIN`, so `-o` is not needed. A zone file without `$ORIGIN` needs `-o <zone>`.
- Without `-f`, the output goes to `<zonefile>.signed`.
- Default signatures expire four weeks after signing, so a saved signed zone stops verifying later. Use the explicit-dates recipe and `-t` for anything kept as a fixture.
- ML-DSA-44 RRSIG lines are about 3300 characters long. Use `ldns-read-zone -E` and `awk`, not `grep` and `cat`.
