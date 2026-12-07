/**
 * \file
 * Merkle tree with a power-of-two number of leaves, stored as one array.
 */

#ifndef LDNS_MERKLE_H_
#define	LDNS_MERKLE_H_

#include <ldns/common.h>
#if LDNS_BUILD_CONFIG_HAVE_SSL
#include <openssl/evp.h>
#endif /* LDNS_BUILD_CONFIG_HAVE_SSL */
#include <ldns/error.h>

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#if LDNS_BUILD_CONFIG_HAVE_SSL
typedef struct ldns_merkle_t ldns_merkle_t;

struct ldns_merkle_t {
	const EVP_MD *md;
	size_t leaf_count;
	uint8_t *leaves;
	const void* hash_key;
};

ldns_merkle_t *ldns_merkle_create(const EVP_MD *md, const size_t leaf_count, const void* hash_key);

void ldns_merkle_init(ldns_merkle_t *merkle, const uint8_t *leaf_inputs);

uint8_t** ldns_merkle_get_all_poi(const ldns_merkle_t *merkle);

void ldns_merkle_free(ldns_merkle_t *merkle);

#endif /* LDNS_BUILD_CONFIG_HAVE_SSL */

#ifdef __cplusplus
}
#endif

#endif /* LDNS_MERKLE_H_ */
