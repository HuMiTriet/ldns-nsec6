/**
 * \file
 * Merkle tree with a power-of-two number of leaves, stored as one array.
 */

#ifndef LDNS_MERKLE_H_
#define LDNS_MERKLE_H_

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


static const uint8_t MERKLE_LEAF_PREFIX = 0x00;
static const uint8_t MERKLE_NODE_PREFIX = 0x01;

typedef struct hash_func_t hash_func_t;

/* ctx_new runs once per thread; ancillary is shared by every thread */
struct hash_func_t {
	size_t digest_size;

	void *(*ctx_new)(void *ancillary);
	void (*ctx_free)(void *ctx);

	int (*init)(void *ctx, void *ancillary);
	int (*update)(void *ctx, const uint8_t *data, size_t len);
	int (*final)(void *ctx, uint8_t *out, size_t out_len);

	void *ancillary;
};

typedef struct ldns_merkle_t ldns_merkle_t;

struct ldns_merkle_t {
	hash_func_t hash_func;
	size_t depth;
	size_t leaf_count;
	uint8_t *nodes;
};

ldns_merkle_t *ldns_merkle_create(
	const hash_func_t hash_func, const size_t leaf_count);


ldns_status ldns_merkle_build(ldns_merkle_t *merkle,
	const uint8_t *const *const data, const size_t *const data_len,
	const size_t threads);

ldns_status ldns_merkle_get_proof(
	const ldns_merkle_t *merkle, const size_t leaf_idx, uint8_t *proof);

void ldns_merkle_free(ldns_merkle_t *merkle);

#if LDNS_BUILD_CONFIG_HAVE_SSL
hash_func_t ldns_merkle_shake128(size_t digest_size);
#endif /* LDNS_BUILD_CONFIG_HAVE_SSL */


#ifdef __cplusplus
}
#endif

#endif /* LDNS_MERKLE_H_ */
