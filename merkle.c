#include <ldns/config.h>
#include <ldns/merkle.h>
#include <ldns/util.h>

#include <stdlib.h>

// vodoo magic got from https://stackoverflow.com/questions/3272424/compute-fast-log-base-2-ceiling
static size_t
ceil_log2(size_t x)
{
	static const unsigned long long t[6] = {0xFFFFFFFF00000000ull,
		0x00000000FFFF0000ull, 0x000000000000FF00ull,
		0x00000000000000F0ull, 0x000000000000000Cull,
		0x0000000000000002ull};
	size_t y = (((x & (x - 1)) == 0) ? 0 : 1);
	size_t j = 32;
	int i;

	for (i = 0; i < 6; i++) {
		size_t k = (((x & t[i]) == 0) ? 0 : j);
		y += k;
		x >>= k;
		j >>= 1;
	}
	return y;
}


ldns_merkle_t *
ldns_merkle_create(const hash_func_t hash_func, const size_t leaf_count)
{
	ldns_merkle_t *merkle;
	size_t digest_size = hash_func.digest_size;

	if (!hash_func.state_new || !hash_func.state_free || !hash_func.init ||
		!hash_func.update || !hash_func.final || digest_size == 0 ||
		leaf_count == 0 ||
		(leaf_count & (leaf_count - 1)) !=
			0 || // check if leaf count is power of two
		leaf_count > SIZE_MAX / 2 / digest_size) {
		return NULL;
	}
	merkle = LDNS_MALLOC(ldns_merkle_t);
	if (!merkle) {
		return NULL;
	}
	merkle->nodes =
		LDNS_XMALLOC(uint8_t, (2 * leaf_count - 1) * digest_size);
	if (!merkle->nodes) {
		LDNS_FREE(merkle);
		return NULL;
	}
	merkle->hash_func = hash_func;
	merkle->leaf_count = leaf_count;
	merkle->depth = ceil_log2(leaf_count);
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
	LDNS_FREE(merkle->nodes);
}
