#include <ldns/config.h>
#include <ldns/merkle.h>
#include <ldns/util.h>

#include <stdlib.h>

#ifdef HAVE_SSL

ldns_merkle_t *
ldns_merkle_create(
	const EVP_MD *md, const size_t leaf_count, const void *hash_key)
{
	ldns_merkle_t *merkle;

	int digest_size = EVP_MD_get_size(md);
	if (digest_size == 0 || leaf_count == 0 ||
		(leaf_count & (leaf_count - 1)) !=
			0 || // check if leaf count is power of two
		leaf_count > SIZE_MAX / 2 / digest_size) {
		return NULL;
	}
	merkle = LDNS_MALLOC(ldns_merkle_t);
	if (!merkle) {
		return NULL;
	}
	merkle->leaves =
		LDNS_XMALLOC(uint8_t, (2 * leaf_count - 1) * digest_size);
	if (!merkle->leaves) {
		LDNS_FREE(merkle);
		return NULL;
	}
	merkle->md = md;
	merkle->leaf_count = leaf_count;
	merkle->hash_key = hash_key;
	return merkle;
}


void
ldns_merkle_build(ldns_merkle_t *merkle, const uint8_t *leaf_inputs)
{
}


void
ldns_merkle_free(ldns_merkle_t *merkle)
{
	if (!merkle) {
		return;
	}
	LDNS_FREE(merkle->leaves);
}
#endif /* HAVE_SSL */
