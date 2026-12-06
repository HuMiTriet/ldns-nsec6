/*
 */

#include "config.h"

#include <ldns/ldns.h>


ldns_status
check_ldns_calc_keytag_part(const char *key_str, uint16_t expected_keytag)
{
	ldns_rr *key_rr = NULL;
	uint16_t keytag;

	ldns_status result = LDNS_STATUS_OK;

	if (ldns_rr_new_frm_str(&key_rr, key_str, 0, NULL, NULL) !=
			LDNS_STATUS_OK) {
		printf("Key creation failed.");
		printf("Key: %s\n", key_str);
		result = LDNS_STATUS_ERR;
	} else {
		keytag = ldns_calc_keytag(key_rr);
		if (keytag == expected_keytag) {
			printf("Keytag 1 correct.");
		} else {
			printf("Bad keytag, should be %u (got %u)for:\n", expected_keytag, keytag);
			printf("%s\n", key_str);
			result = LDNS_STATUS_ERR;
		}
	}

	if (key_rr)
		ldns_rr_free(key_rr);

	return result;
}

ldns_status
check_ldns_calc_keytag(void)
{
	const char *key_str;
	uint16_t expected_keytag;

	ldns_status result = LDNS_STATUS_OK;

	key_str = "jelte.nlnetlabs.nl. IN DNSKEY 256 3 5 AQOraLfzarHAlFskVGwAGnX0LRjlcOiO6y5WM4Kz+QvZ9vX28h4lOvnf d5tkxnZm7ERLTAJoFq+1w/wl7VXs2Isz75BSZ7LQh3OT2xXnS6VT5ZxX ko/UCOdoGiKZZ63jHZ0jNSTCYy8+5rfvwRD8s3gGuErp5KcHg3V8VLUK SDNNEQ==";
	expected_keytag = 42860;
	if (check_ldns_calc_keytag_part(key_str, expected_keytag) != LDNS_STATUS_OK) {
		result = LDNS_STATUS_ERR;
	}

	key_str = "sub.jelte.nlnetlabs.nl. IN DNSKEY 256 3 3 CI4CujZjrw4hjpAP8zMyntKEQJBV96M0OhZ5HCeZ5K46eGHEJUG6RglQ M2OVYY/qRqALDs/Ptzk+Hdb0oV3RF0+fUA5+R5gX1avgbhsEPhvIInYB OPsNaXWKMJarpH2b8xHkF4XQT4TdqAf8maQcKk/RujeKR6VnXbadZUNK +SZsNWSbaDuCHbT0rWpO9nVbfoQUnNWpk1hmOh4oIlFdBtBTPck3ND+g dQrj5eJcSx0zwqjJBJIC+JxWt2rFtIEztfHxmmjbeddC2TL41O/AFPJM vUh85dnd3b1gZRc5UvA7Z2I2+ZD16FjNrmuNkNEjnlet7oiJAC0fezzX sZYCjwHfEyeaS2YXGzzZCeQpMBzeBRh3eq8pVn8r4AaRcNt1gnXbVdjd TQvp5deIGoaAHMl3yy4n0QmXgRscSIsyfK9Gn7NrlGRlCxs9rfVwcWCD Nj2MuIComXGIUYJW+ck0Rhk9Sq6M3onhSjITY9/y/SpwBna6SLpFdpEm bLYKES4gShTxjtmhJSytH0pooq9qxJ8kyH+I";
	expected_keytag = 13026;
	if (check_ldns_calc_keytag_part(key_str, expected_keytag) != LDNS_STATUS_OK) {
		result = LDNS_STATUS_ERR;
	}

	key_str = "sub.sub.jelte.nlnetlabs.nl. IN DNSKEY 256 3 1 AQPIQ2SNclMqdHu8afxVdbIVR/20vlDp2ZcEK5xFxDKVTunuq8BLAPr4 FvnbBQ4AkNYchecNcmQvKi/jJ7xwWqyqMAU1l+d6mZUTF6sC0ug9WQ/Q zG93nOBVLwGbmGTTXhrE/pRhS/o16Ab20zsbcdAb7PChQXSgByJKvT8W XumJ3FdOLhwmqQAnFuMnZC71/HAc4WjA+2zG1SNXnbTnC8Q/4/Fg/ygh 2GjT9Cj0hhFR+A2Hf+RXvkKsDwhdxWwJfW+IhAHUtwNKydsEvZM5UR2I PSytfzZ/fWKEx5BlxLZZNKzoeBtFHjHSeZU5Lb5DFnQJx5lcsd5MP2e8 +ppjVlg3";
	expected_keytag = 22104;
	if (check_ldns_calc_keytag_part(key_str, expected_keytag) != LDNS_STATUS_OK) {
		result = LDNS_STATUS_ERR;
	}

	key_str = "jelte.nlnetlabs.nl. IN CDNSKEY 256 3 5 AQOraLfzarHAlFskVGwAGnX0LRjlcOiO6y5WM4Kz+QvZ9vX28h4lOvnf d5tkxnZm7ERLTAJoFq+1w/wl7VXs2Isz75BSZ7LQh3OT2xXnS6VT5ZxX ko/UCOdoGiKZZ63jHZ0jNSTCYy8+5rfvwRD8s3gGuErp5KcHg3V8VLUK SDNNEQ==";
	expected_keytag = 42860;
	if (check_ldns_calc_keytag_part(key_str, expected_keytag) != LDNS_STATUS_OK) {
		result = LDNS_STATUS_ERR;
	}

/* template for adding extra keys
	key_str = "";
	expected_keytag = ;
	if (check_ldns_calc_keytag_part(key_str, expected_keytag) != LDNS_STATUS_OK) {
		result = LDNS_STATUS_ERR;
	}
*/

	return result;
}

ldns_status
check_ldns_canonicalization(void)
{
	const char rr_str1[] = "bla.nl. 1000 IN NS ns1.bla.nl.";
	const char rr_str2[] = "BLA.NL. 1000 IN NS NS1.BlA.Nl.";

	ldns_rr *rr1 = NULL, *rr2 = NULL;
	ldns_status status = LDNS_STATUS_ERR;
	int diff;

	status = ldns_rr_new_frm_str(&rr1, rr_str1, 0, NULL, NULL);

	if (status != LDNS_STATUS_OK) {
		fprintf(stdout, "Error constructing rr: %s\n", rr_str1);
	}

	status = ldns_rr_new_frm_str(&rr2, rr_str2, 0, NULL, NULL);

	if (status != LDNS_STATUS_OK) {
		fprintf(stdout, "Error constructing rr: %s\n", rr_str2);
	}

	ldns_rr2canonical(rr1);
	ldns_rr2canonical(rr2);

	diff = ldns_rr_compare(rr1, rr2);
	if (diff != 0) {
		printf("Error, canonicalization does not work\n");
		status = LDNS_STATUS_ERR;
	} else {
		status = LDNS_STATUS_OK;
	}

	if (rr1)
		ldns_rr_free(rr1);

	if (rr2)
		ldns_rr_free(rr2);

	return status;
}

#if LDNS_BUILD_CONFIG_USE_ML_DSA
/*
 * Test vectors from Section 6 of draft-westerbaan-dnssec-mldsa-03: an
 * algorithm 18 (MLDSA44) DNSKEY generated from the seed 00 01 .. 1f, its
 * DS, and a (deterministic) RRSIG over an MX RRset.
 */
static const char *mldsa44_dnskey_str =
	"example.com. 3600 IN DNSKEY 257 3 18 "
	"17K0clSq4NtF55MNSpjSyX2PE5fReJ2voXAksxbpvslPyZRtQvGbeadBO7qjPnFJ"
	"y0LtURVpOsBB+suYit61/g4dhjEYSZW1ksOX0ilOLhT5CqQUujgmiZrEP0zMrLwm"
	"6agyuVEY1ctDPL75ZgsAE44IF/YediyidMNq1VTrIqrBFi5KsBrLoeOMTv2PgLZb"
	"Mz0PcuVd/nHOnB67mInnxWEGwP1zgDoq7P6v3teqPLLO2lTRK9jNNqeM+XWUO0er"
	"0l6ICsRS5XQu0ejRqCr6huWQx1jBWuTShA2SvKGlCQ9ASWWX/KfYuVE/GhvabpUK"
	"qpjeRnUH1KT1pPBZkhZYLDVy9i7aiQWrNYFnDEoCd3oz4Mpylf2PT/bRoKOnaD1l"
	"9fX3/GDaAj6CbF+SFEwC99G6EHWYdVPqk2f8122ZC3+pnNRa/biDbUPkWfUYffBY"
	"R5cJoB6mg1k1+nBGCZDNPcG6QBupS6sd3kGsZ6szGdysoGBI1MTu8n7hOpwX0FOP"
	"Qw8tZC3CQVZg3niHfY2KvHJSOXjAQuQoX0MZhGxEEmJCl2hEwQ5Va6IVtacZ5Z0M"
	"ayqW05hZBx/cws3nUkp77a5U6FsxjoVOj+Ky8+36yXGRKCcKr9HlBEw6T9r9n/Mf"
	"kHhLjo5FlhRKDa9YZRHT2ZYrnqla8Ze05fxg8rHtFd46W+9fib3HnZEFHZsoFudP"
	"pUUx79wcvnTUSIV/R2vNWPIcC2U7O3ak4HamVZowJxhVXMY/dIWaq6uSXwI4YcqM"
	"0Pe62yhx9n1VMm10URNa1F9KG6aRGPuyyKMO7JOS7z+XcGbJrdXHEMxkexUU0hfZ"
	"WMcBfD6Q/SDATmdLkEhuk3CjGgAdMvRzl55JBnSefkd/oLdFCPil8jeDErg8Jb04"
	"jKCw//dHi69CtxZn7arJfEaxKWQ+WG5bBVoMIRlG1PNuZ1vtWGD6BCoxXZgmFk1q"
	"kjfDWl+/SVSQpb1N8ki5XEqud4S2BWcxZqxCRbW0sIKgnpMj5i8geMW3Z4NEbe/X"
	"Nq06NwLUmwiYRJAKYYMzl7xEGbMNepegs4fBkRR0xNQbU+Mql3rLbw6nXbZbs55Z"
	"5wHnaVfe9vLURVnDGncSK1IE47XCGfFoixTtC8C4AbPm6C3NQ+nA6fQXRM2YFb0b"
	"yIINi7Ej8E+s0bG2hd1aKxuNu/PtkzZw8JWhgLTxktCLELj6u9/MKyRRjjLuoKXg"
	"yQTKhEeACD87DNLQuLavZ7w1W5SUAl3HsKePqA46Lb/rUTKIUdYHgZjpSTZRrnh+"
	"wCUfkiujDp9R32Km1yeEzz3SBTkxdt+jJKUSvZSXCjbdNKUUqGeR8Os28BRbCatk"
	"ZRtKAxOymWEaKhxIiRYnWYdooxFAYLpEQ0ht9RUioc6IswmFwhb45u0XjdVnswSg"
	"1Mr7qIKig0LxepqiauWNtjAIPSw1j99WbD9dYqQoVnvJ6ozpXKoPNUdLC/qPM5ol"
	"CrTfzyCDvo7vvBBV4Y/hU3DuyyYFZtg/8GshGq7EPKKbVMzQD4gVokZe8LRlFcx+"
	"QfMSTwnv/3OTCatYspoUWaALzlA46TjJZ49y6w5O5f2q5m2fhXP8l/xCtJWfS/i2"
	"HXhDPoawM11ukZHE2L9IezkFwQjP1qwksM633LfPUfhNDtaHuV6uscUzwG8NlwI9"
	"kqcIJYN7Wbpst9TlawqHwgOGKujzFbpZJejt76Z5NpoiAnZhUfFqll+fgeznbMBw"
	"tVhp5NuXhM8FyDCzJCyDEg==";

static const char *mldsa44_ds_str =
	"example.com. 3600 IN DS 59829 18 2 812cb1a22af04380e2f72d91c06c14eb1a918cf30037a8a9c67497e9264b4bfa";

static const char *mldsa44_mx_str =
	"example.com. 3600 IN MX 10 mail.example.com.";
static const char *mldsa44_mx_changed_str =
	"example.com. 3600 IN MX 20 mail.example.com.";

static const char *mldsa44_rrsig_str =
	"example.com. 3600 IN RRSIG MX 18 2 3600 1440021600 1438207200 59829 example.com. "
	"kdySHzwB7NftjQSAF7snCeKau3NoqpLNg16h/eHZV8L3Zpi30lkRyiS4FLMMZqTj"
	"zbf1A/bShg4qZpYlnfqXN8uqFWF9GEEJOgte1CFdF4GC05gEBU88KryfnGAcpXKa"
	"fw9htDxZrqmqVSWN+1guW7HyUUFo1IuWTnZKuhZptDJkq+Ml+5ZHy4p+2Tdwk8MH"
	"7tJlTYk/UVaM1wIXPB2YgJ++kD0zhys5c38rztcaOmMXt6ejyAEY37Dc1Z/KsrRQ"
	"ZWv+XZ/CTliuh+dGJHoGuTm5KwS0us884ukWNC/wIU/SdlGoBDVXsT163Tr6lTf8"
	"pJ4xixcKIN8nsKSFxP9j+AbaN5SofIAvp4LGIFLgMKsRV/cqeYo8PegVD2EhAQ2/"
	"HVTO3uO8vlqLK7nWVVK2+2aYKIL2EqzjhRYKU5DhMwS9ZgbG0niszGXpvZcNcOyA"
	"BXysdVuaDjnUuamYVACOUrV786LNmt8IWDnXWoPPMErPk5vNyHq6+ZHg79UeZpSz"
	"x0Ae/1aIfi2WEta9Or5sGItBn6vFWi9kJRuhuoMIXf9CLBV/LHL/PIenBxXSnr2O"
	"wg54AuSN2tmk2lDy8BfKzzvxTOoKXx4edo96Xv6QWASAxO9JmyEvhnF3SBI6HG3f"
	"n2+k8rgJLIHpsr4pZhMh4/SQWaojxt51nEIFi1bl7P6sAmCdMP81LSNx05hIkKcP"
	"eO33hA2VSDO7GzOEsnBOzbhUX9gbFr3aNV/Wrbs/cZMAL1I0IKG20jkmEfZ9PeKN"
	"0hXCxHJo4hPFL2mm9ciGpuXS7oN8f7YublNTwRY8b4plScVICpyBT5UDOgezR9/+"
	"DnklL0fzIORMTRnpD1hq4BqZMgNMwvczFg3DrSLQP/cBiKLn3toJrkSuU9aXodEq"
	"W3lhRdMvDUqTtHgMKas5velmabpENAbixiB8n5zoENnMLV6w/13a+yOTT2WUvESg"
	"HqF92FfQMdQl36noyewmjUFZopirCGV6AkebdVsTY27DtYkGWamLXcm3w2d6AYV/"
	"LssvyK/Jlnw/E7YRJWkO+8PvHA2tvfQSr8fNC4ll/KHdwr8d0Q8spPcOHMMui20X"
	"DYeprPmp64hSt4IBuiQusdm3SQsWjQvaUsg8sykZd24S/wNQiGswXaoG6oWYYCZu"
	"pfvGc0sgb+9qxZU5fSAYKwx5LjYajruvQ5flebAtrUdLuPbGMb2I7Z8c4IvDmbA6"
	"ljqMK60w1XI+wU7jSWzoEaiIeAUR1aT925KFMEhmFG3kTr5ZPI57wM7pEI9jBME8"
	"0lu7D3f4z++icSHSJ5YNa/+kp7eSIT94m4Tj7nelmN0WnKFgzGZKnuiDGJew5FFn"
	"fB0qfvqUNUPt1rVaIr7rzBBL4j8WQHqOo17A+0pnIqKTe1Z8MxFnPwP1eWHa3T/7"
	"JeEPSD5JFOpEWxs12twxTC42BrTCckSmrfmksfxmJa0mfflaOPHkjahTprrItJzG"
	"1efHYCu5nP5rsclZF0hDOR1OZrgK2IhnG1VotIPB4+/+70+uD0qcqY3L2yonxFlQ"
	"S8sEmMcXi9xQTxdFG4NOk/TQG50Oly1tRp9UoLjwTDtlIjh71Lz9lajbAabV4WtI"
	"vd7cwaREO0kFAtzIgfJRVMasWvUo6e93qQBThzvkCNs8ngsa0jXJL1HrERP+qkiU"
	"LCDMr19FVimWmIzLCkR9pg9WWjruY5krgdVbINUqjsyyGriPEhy2JneNWdOdFoAw"
	"kWtGbIpQhHs2bLHpG9xPPF+ElqLmjNa76BhXv4caurHYn7K0m4NMVgDywGXoh0OG"
	"e/PoXQ4gHt7EbHgbCQO9V8+/1+MWw9ZrU6btOGJ2JVXeyRXYyJarn+cnPL1nWOlq"
	"7bMD3mazOTNZPc5UENSvDL51hmd3WD71i2u9btqIzjnmSxggPHRsVcOaGXHM3aUJ"
	"nrDtwi1EY7THlJatS+ItjWQMCDh8g/4LF9S2UWGFc21MimswWvgh1jB/4hYI9C8P"
	"SCpAeV26dXoANntR/lLms42488dVJ1wyNGjaNNX1itiqFYsNUn3LyT3TdVUgBwkf"
	"zO1I4UnhDIbsHJWbs7Dl/52Ei4MbpPJXnL1gMNc6SD1EkT1CeY9fesHF20wr8tb7"
	"V+qPO2TCE26syB9lZ41OSOYgqPYK/OHyoLedQmTOFls0QMj2F0bks3pJm/TDDMEu"
	"UdhulPatnZBNIXexqNImQUFyipcJ9W5KnD6Wr5+jyULyVBQRpWPzipfPFACb5d5l"
	"WPtrvh4kurYt3sSdUy+WJKuYb1roxXTZJqP0QDgnVEYL5nJnxqSRD9fx7HMRHXOD"
	"kVioBFmSUgwP5XBljn/YpIgG8Ix42hyKMCtiyv1gIY3/m8cfHyj5I6xcDHUTZHyM"
	"9+KSZeipf6wUnngoZuYzP9N3Nozo8LI+w3Mo6s/VjhmsALOYcus720s0MQY5prhk"
	"cZYUvgv9YL9R+1Fm7Kxy3cjpnGqyWwxN6YmNw/f6C+21Dlex7+09o2ygi0M1NEZZ"
	"0FhdaBmxVxtSjbBm3uKu9taW0zO534HXlifFkxf6GhboxbGdm1yekVIjDLnC+iod"
	"QyLwIi0vvc435Xk4GRBs8D5Pxf3vT3tgPy5sDXbJ3lT58MekKdT/HobugDOdu0lt"
	"GenFjnKFhdJudvQ/FFjqJk1HYnjxxdP3QYKlSHOv2ADtRqgI0VHLJmECOifYr90u"
	"Wml1uzaUzK0XTulm8fn6lfpF3EWJYSsq1iXQWuiRw9u6dxiS02+c4Z8Nzumoh48W"
	"+z0GFy+qClyhqdedA6k3WZIJi919e5b24mj5rqzcgrA6KMqnTJDKh2cuoKC1fI88"
	"w774co0XPDyg+v/RD2ET1fquDGHjeVyVBsknNZQ5lwvLeAy/uH+Ql5qECQ9WCIJP"
	"ydZZhB906hkHZ+vch1fG+vhgMtoXhtZ4UXzQwbJBL/4wxtOau3IgWGkJEImJPK3K"
	"E+7phfn5YmGSjVCp8o1t2QxpwJ1ZPBuTrUWy15gruIP8e415f0UPUZjFG+p6JqsU"
	"zaBzgZvAg9nY/vHEC0sXuC7lnqmDxr8LU9JMD77XrBccXMP199d/10bJW8TH+yzq"
	"E4syjdUPEalQnwP/fh9us92eSdv50vr0/KPhzfWzcRwWFxofS15zlJe3xNj+BAUR"
	"HCApKjBkh5emuLy+w9zn6vn6/QsbXWp6hZWcoLO6ytLf6/H+DhguNzs/VFVbg5SX"
	"o62wztPoAAAAAAAAAAAAAA0jNEY=";

static ldns_status
check_mldsa44_rrsig(const char *mx_str, ldns_rr *rrsig, ldns_rr *dnskey)
{
	ldns_rr *mx = NULL;
	ldns_rr_list *rrset;
	ldns_status status;
	/* inside the RRSIG validity period 1438207200 - 1440021600 */
	time_t check_time = 1439000000;

	status = ldns_rr_new_frm_str(&mx, mx_str, 0, NULL, NULL);
	if (status != LDNS_STATUS_OK)
		return status;
	rrset = ldns_rr_list_new();
	if (!rrset) {
		ldns_rr_free(mx);
		return LDNS_STATUS_MEM_ERR;
	}
	(void) ldns_rr_list_push_rr(rrset, mx);
	status = ldns_verify_rrsig_time(rrset, rrsig, dnskey, check_time);
	ldns_rr_list_deep_free(rrset);
	return status;
}

ldns_status
check_mldsa44_draft_vectors(void)
{
	ldns_rr *dnskey = NULL, *ds = NULL, *rrsig = NULL, *ds_calc = NULL;
	ldns_status status, result = LDNS_STATUS_ERR;
	uint16_t keytag;
	size_t i;

	if (ldns_rr_new_frm_str(&dnskey, mldsa44_dnskey_str, 0, NULL, NULL)
			!= LDNS_STATUS_OK ||
	    ldns_rr_new_frm_str(&ds, mldsa44_ds_str, 0, NULL, NULL)
			!= LDNS_STATUS_OK ||
	    ldns_rr_new_frm_str(&rrsig, mldsa44_rrsig_str, 0, NULL, NULL)
			!= LDNS_STATUS_OK) {
		printf("MLDSA44: could not parse the draft records\n");
		goto out;
	}
	keytag = ldns_calc_keytag(dnskey);
	if (keytag != 59829) {
		printf("MLDSA44: keytag is %u, expected 59829\n",
			(unsigned) keytag);
		goto out;
	}
	ds_calc = ldns_key_rr2ds(dnskey, LDNS_SHA256);
	if (!ds_calc || ldns_rr_rd_count(ds_calc) != ldns_rr_rd_count(ds)) {
		printf("MLDSA44: could not make the DS\n");
		goto out;
	}
	for (i = 0; i < ldns_rr_rd_count(ds); i++) {
		if (ldns_rdf_compare(ldns_rr_rdf(ds_calc, i),
					ldns_rr_rdf(ds, i)) != 0) {
			printf("MLDSA44: DS differs from the draft\n");
			goto out;
		}
	}
	status = check_mldsa44_rrsig(mldsa44_mx_str, rrsig, dnskey);
	if (status != LDNS_STATUS_OK) {
		printf("MLDSA44: the draft RRSIG does not verify: %s\n",
			ldns_get_errorstr_by_id(status));
		goto out;
	}
	status = check_mldsa44_rrsig(mldsa44_mx_changed_str, rrsig, dnskey);
	if (status == LDNS_STATUS_OK) {
		printf("MLDSA44: the draft RRSIG verifies a changed MX\n");
		goto out;
	}
	result = LDNS_STATUS_OK;
out:
	ldns_rr_free(dnskey);
	ldns_rr_free(ds);
	ldns_rr_free(rrsig);
	ldns_rr_free(ds_calc);
	return result;
}
#endif /* LDNS_BUILD_CONFIG_USE_ML_DSA */


int main(void)
{
	int result = EXIT_SUCCESS;

	if (check_ldns_calc_keytag() != LDNS_STATUS_OK) {
		printf("ldns_calc_keytag() failed.\n");
		result = EXIT_FAILURE;
	}

	if (check_ldns_canonicalization() != LDNS_STATUS_OK) {
		printf("ldns_rr2canonical() failed.\n");
		result = EXIT_FAILURE;
	}

#if LDNS_BUILD_CONFIG_USE_ML_DSA
	if (check_mldsa44_draft_vectors() != LDNS_STATUS_OK) {
		printf("MLDSA44 draft-westerbaan-dnssec-mldsa test vectors failed.\n");
		result = EXIT_FAILURE;
	}
#endif

	exit(result);
}
