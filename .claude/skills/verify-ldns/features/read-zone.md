# Read and print zones

`ldns-read-zone` lets an operator parse a zone file and print it back in normalized presentation format. It can sort and canonicalize, select or exclude RR types, and print types in the RFC 3597 unknown-type format. It must refuse a record whose rdata does not parse.

## Sub-features

- `read-print` prints every record with an absolute owner name, TTL and class.
- `read-generic` parses an RR type given as `TYPE<n> \# <len> <hex>`, such as NSEC6's code point 65324.
- `read-canonical` lowercases owner names and sorts the zone with `-z`.
- `read-filter` prints only the selected types with `-E`.
- `read-unknown-format` prints a known type in unknown-type format with `-u`.
- `read-bad-rdata` rejects an unparsable record and names its line.

## How to get to it (user POV)

- Run `ldns-read-zone [-z] [-E <type>] [-u <type>] <zonefile>`.

## Driving it with verify-ldns

Preconditions:

- `$V doctor` exits 0.
- `RUN=$($V new-run read-zone)` printed a run id.

- **Write the input.** Run `$V run "$RUN" -- sh -c 'cp example.zone generic.zone && printf "%s\n" "x IN TYPE65324 \# 3 010203" "WWW IN a 192.0.2.3" >> generic.zone && tail -2 generic.zone'`. The last two lines are `x IN TYPE65324 \# 3 010203` and `WWW IN a 192.0.2.3`.
- **Print.** Run `$V run "$RUN" -- ldns-read-zone generic.zone`. Exit code 0. Every record has an absolute owner name and `3600 IN`, including `x.example. 3600 IN TYPE65324 \# 3 010203` and `WWW.example. 3600 IN A 192.0.2.3`.
- **Canonical sort.** Run `$V run "$RUN" -- ldns-read-zone -z generic.zone`. `WWW.example.` is printed as `www.example.`, next to the other `www.example.` A record, and `x.example.` comes last.
- **Type filter and unknown-type format.** Run `$V run "$RUN" -- ldns-read-zone -E A -u A example.zone`. Only the two A records are printed, as `TYPE1 \# 4 c0000201` (ns1) and `TYPE1 \# 4 c0000202` (www).
- **Bad rdata.** Run `$V run "$RUN" -- sh -c 'printf "%s\n" "\$ORIGIN example." "\$TTL 3600" "www IN A 999.0.2.2" > bad.zone'`, then `$V run "$RUN" -- ldns-read-zone bad.zone`. The exit code is nonzero, with `Syntax error, could not parse the RR's rdata at line 3`.
- **Proof.** Run `$V save "$RUN" generic.zone bad.zone`. The evidence directory holds the inputs, and the transcript holds the printed zones.

## Gotchas

- Type 65324 is NSEC6. It prints as `TYPE65324` because the NSEC6 row in `rr.c` is still commented out. Once that row is enabled, this recipe must change: the generic input has to be valid NSEC6 rdata, and the output should say `NSEC6`.
- Without `-z`, owner-name case is kept as written (`WWW.example.`).
- In `sh -c '...'`, the double-quoted `printf` arguments need `\$ORIGIN` and `\$TTL`, or the inner shell expands them to nothing and the zone loses its origin and TTL.
