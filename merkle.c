#include <ldns/config.h>
#include <ldns/merkle.h>


/* x must be nonzero */
static inline unsigned
floor_log2(size_t x)
{
	return 63u - (unsigned)__builtin_clzll(x);
}

/* x must be nonzero */
static inline unsigned
ceil_log2(size_t x)
{
	return floor_log2(x) + ((x & (x - 1)) != 0);
}


ldns_merkle_t *
ldns_merkle_create(const hash_func_t hash_func, const size_t leaf_count)
{
	ldns_merkle_t *merkle;
	size_t digest_size = hash_func.digest_size;

	if (!hash_func.ctx_new || !hash_func.ctx_free || !hash_func.init ||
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


ldns_status
ldns_merkle_build(ldns_merkle_t *merkle, const uint8_t *const *const data,
	const size_t *const data_len, const size_t threads)

{
	const hash_func_t *hash_func = &merkle->hash_func;
	size_t size = hash_func->digest_size;
	int ctx_failed = 0;
	ldns_status status = LDNS_STATUS_OK;

#pragma omp parallel num_threads(threads > 0 ? threads : 1)
	{
		void *ctx = hash_func->ctx_new(hash_func->ancillary);

		if (!ctx) {
#pragma omp atomic write
			ctx_failed = 1;
		}
#pragma omp barrier
		if (!ctx_failed) {
			// handle the leaves first
#pragma omp for schedule(static)
			for (size_t i = 0; i < merkle->leaf_count; ++i) {
				if (!hash_func->init(
					    ctx, hash_func->ancillary) ||
					!hash_func->update(
						ctx, &MERKLE_LEAF_PREFIX, 1) ||
					!hash_func->update(
						ctx, data[i], data_len[i]) ||
					!hash_func->final(ctx,
						merkle->nodes +
							(merkle->leaf_count -
								1 + i) *
								size,
						size)) {
#pragma omp atomic write
					status = LDNS_STATUS_ERR;
				}
			}
			for (size_t width = merkle->leaf_count / 2; width > 0;
				width /= 2) {
#pragma omp for schedule(static)
				for (size_t i = width - 1; i < 2 * width - 1;
					++i) {
					if (!hash_func->init(ctx,
						    hash_func->ancillary) ||
						!hash_func->update(ctx,
							&MERKLE_NODE_PREFIX,
							1) ||
						!hash_func->update(ctx,
							merkle->nodes +
								(2 * i + 1) *
									size,
							2 * size) ||
						!hash_func->final(ctx,
							merkle->nodes +
								i * size,
							size)) {
#pragma omp atomic write
						status = LDNS_STATUS_ERR;
					}
				}
			}
		}
		if (ctx) {
			hash_func->ctx_free(ctx);
		}
	}

	return ctx_failed ? LDNS_STATUS_ERR : status;
}

ldns_status
ldns_merkle_get_proof(
	const ldns_merkle_t *merkle, const size_t leaf_idx, uint8_t *proof)
{
	size_t size = merkle->hash_func.digest_size;

	if (leaf_idx >= merkle->leaf_count) {
		return LDNS_STATUS_ERR;
	}
	for (size_t i = merkle->leaf_count - 1 + leaf_idx; i > 0;
		i = (i - 1) / 2) {
		size_t sibling = i % 2 ? i + 1 : i - 1;

		memcpy(proof, merkle->nodes + sibling * size, size);
		proof += size;
	}
	return LDNS_STATUS_OK;
}

void
ldns_merkle_free(ldns_merkle_t *merkle)
{
	if (!merkle) {
		return;
	}
	LDNS_FREE(merkle->nodes);
	LDNS_FREE(merkle);
}


#ifdef HAVE_SSL
static void *
merkle_shake128_new(ATTR_UNUSED(void *ancillary))
{
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();

	if (ctx && !EVP_DigestInit_ex(ctx, EVP_shake128(), NULL)) {
		EVP_MD_CTX_free(ctx);
		return NULL;
	}
	return ctx;
}

static void
merkle_shake128_free(void *state)
{
	EVP_MD_CTX_free(state);
}

static int
merkle_shake128_init(void *state, ATTR_UNUSED(void *ancillary))
{
	return EVP_DigestInit_ex(state, NULL, NULL);
}

static int
merkle_shake128_update(void *state, const uint8_t *data, size_t len)
{
	return EVP_DigestUpdate(state, data, len);
}

static int
merkle_shake128_final(void *state, uint8_t *out, size_t out_len)
{
	return EVP_DigestFinalXOF(state, out, out_len);
}

hash_func_t
ldns_merkle_shake128(size_t digest_size)
{
	hash_func_t hash_func;

	hash_func.digest_size = digest_size;
	hash_func.ctx_new = merkle_shake128_new;
	hash_func.ctx_free = merkle_shake128_free;
	hash_func.init = merkle_shake128_init;
	hash_func.update = merkle_shake128_update;
	hash_func.final = merkle_shake128_final;
	hash_func.ancillary = NULL;
	return hash_func;
}
#endif /* HAVE_SSL */
