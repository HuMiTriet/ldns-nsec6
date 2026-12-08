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

#define LDNS_MERKLE_LEAF_PREFIX 0x00
#define LDNS_MERKLE_NODE_PREFIX 0x01

typedef struct hash_func_t hash_func_t;

/* state_new runs once per thread; user_data is shared by every thread */
struct hash_func_t {
	size_t digest_size;

	void *(*state_new)(void *user_data);
	void (*state_free)(void *state);

	int (*init)(void *state, void *user_data);
	int (*update)(void *state, const unsigned char *data, size_t len);
	int (*final)(void *state, unsigned char *out, size_t out_len);

	void *user_data;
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


uint8_t *ldns_merkle_build(ldns_merkle_t *merkle, size_t threads);

ldns_status ldns_merkle_get_poi(
	const ldns_merkle_t *merkle, const size_t i, uint8_t *poi);

void ldns_merkle_free(ldns_merkle_t *merkle);

#if LDNS_BUILD_CONFIG_HAVE_SSL
hash_func_t ldns_merkle_shake128(size_t digest_size);
#endif /* LDNS_BUILD_CONFIG_HAVE_SSL */


#ifdef __cplusplus
}
#endif

#endif /* LDNS_MERKLE_H_ */
