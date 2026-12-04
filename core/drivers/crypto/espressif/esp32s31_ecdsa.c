// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2026 Espressif Systems (Shanghai) Co. Ltd.
 *
 * ESP32-S31 ECDSA accelerator: sign and verify on P-192, P-256 and P-384
 * with software keys. Key generation, the other curves, ECDH and SM2 stay
 * in software: this driver only allocates the keys it can handle.
 */

#include <crypto/crypto.h>
#include <crypto/crypto_impl.h>
#include <drvcrypt.h>
#include <drvcrypt_acipher.h>
#include <io.h>
#include <kernel/delay.h>
#include <mm/core_memprot.h>
#include <platform_config.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_defines.h>
#include <trace.h>
#include <utee_defines.h>

#include "esp32s31_crypto.h"

/* ECDSA registers */
#define ECDSA_CONF			0x04
#define ECDSA_START			0x1c
#define ECDSA_STATE			0x20
#define ECDSA_RESULT			0x24
#define ECDSA_KEY			0x40
#define ECDSA_R_MEM			0x3e0
#define ECDSA_S_MEM			0x410
#define ECDSA_Z_MEM			0x440
#define ECDSA_QAX_MEM			0x470
#define ECDSA_QAY_MEM			0x4a0
#define ECDSA_REG_SIZE			0x1000

#define CONF_MODE_VERIFY		0
#define CONF_MODE_SIGN			1
#define CONF_CURVE(x)			SHIFT_U32(x, 2)
#define CONF_SOFTWARE_SET_Z		BIT(5)
#define CONF_DETERMINISTIC_K		BIT(6)

#define START_CALC			BIT(0)
#define START_LOAD_DONE			BIT(1)
#define START_GET_DONE			BIT(2)

#define STATE_MASK			GENMASK_32(1, 0)
#define STATE_IDLE			0
#define STATE_LOAD			1
#define STATE_GET			2

#define RESULT_OK			BIT(0)

#define ECDSA_MAX_BYTES			48
#define ECDSA_TIMEOUT_US		1000000

struct ecdsa_curve {
	uint32_t curve;
	uint32_t hw_curve;
	size_t bytes;
	/* Group order n, big endian */
	const uint8_t *order;
};

static const uint8_t p192_order[24] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0x99, 0xde, 0xf8, 0x36,
	0x14, 0x6b, 0xc9, 0xb1, 0xb4, 0xd2, 0x28, 0x31,
};

static const uint8_t p256_order[32] = {
	0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
	0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
};

static const uint8_t p384_order[48] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
	0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a,
	0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
};

static const struct ecdsa_curve curves[] = {
	{ TEE_ECC_CURVE_NIST_P192, 0, 24, p192_order },
	{ TEE_ECC_CURVE_NIST_P256, 1, 32, p256_order },
	{ TEE_ECC_CURVE_NIST_P384, 2, 48, p384_order },
};

static struct io_pa_va ecdsa_base = { .pa = ESP32S31_ECDSA_BASE };

/* Software ECDSA, for key generation */
static const struct crypto_ecc_keypair_ops *sw_pair_ops;
static const struct crypto_ecc_public_ops *sw_pub_ops;

static const struct ecdsa_curve *find_curve(uint32_t curve)
{
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(curves); n++)
		if (curves[n].curve == curve)
			return curves + n;
	return NULL;
}

static const struct ecdsa_curve *find_curve_by_bits(size_t bits)
{
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(curves); n++)
		if (curves[n].bytes * 8 == bits)
			return curves + n;
	return NULL;
}

/* Big-endian bytes to the little-endian layout of the engine */
static void be_to_le(uint8_t *le, const uint8_t *be, size_t len)
{
	size_t n = 0;

	for (n = 0; n < len; n++)
		le[n] = be[len - 1 - n];
}

static TEE_Result bn_to_le(struct bignum *bn, uint8_t *le, size_t len)
{
	uint8_t be[ECDSA_MAX_BYTES] = { };
	size_t num = crypto_bignum_num_bytes(bn);

	if (num > len)
		return TEE_ERROR_BAD_PARAMETERS;
	crypto_bignum_bn2bin(bn, be + len - num);
	be_to_le(le, be, len);
	memzero_explicit(be, sizeof(be));
	return TEE_SUCCESS;
}

/* z: the leftmost bits of the digest, as many as the order has */
static void digest_to_le(const uint8_t *msg, size_t msg_len, uint8_t *le,
			 size_t len)
{
	uint8_t be[ECDSA_MAX_BYTES] = { };

	if (msg_len >= len)
		memcpy(be, msg, len);
	else
		memcpy(be + len - msg_len, msg, msg_len);
	be_to_le(le, be, len);
}

/* 1 <= v < n, big endian */
static bool in_range(const uint8_t *v, const struct ecdsa_curve *c)
{
	uint8_t zero[ECDSA_MAX_BYTES] = { };

	return memcmp(v, zero, c->bytes) && memcmp(v, c->order, c->bytes) < 0;
}

static void write_mem(uint32_t off, const uint8_t *le, size_t len)
{
	uint32_t word = 0;
	size_t n = 0;

	for (n = 0; n < len; n += 4) {
		memcpy(&word, le + n, 4);
		io_write32(ecdsa_base.va + off + n, word);
	}
}

static void read_mem(uint32_t off, uint8_t *le, size_t len)
{
	uint32_t word = 0;
	size_t n = 0;

	for (n = 0; n < len; n += 4) {
		word = io_read32(ecdsa_base.va + off + n);
		memcpy(le + n, &word, 4);
	}
}

static TEE_Result wait_state(uint32_t state)
{
	uint64_t tmo = timeout_init_us(ECDSA_TIMEOUT_US);

	while ((io_read32(ecdsa_base.va + ECDSA_STATE) & STATE_MASK) != state)
		if (timeout_elapsed(tmo))
			return TEE_ERROR_BUSY;
	return TEE_SUCCESS;
}

/* The reset also clears a software key left in the key registers */
static void ecdsa_reset(void)
{
	esp32s31_crypto_enable(CRYPTO_ECDSA_CLK_EN, CRYPTO_ECDSA_RST_EN);
}

static TEE_Result ecdsa_sign(struct drvcrypt_sign_data *sdata)
{
	struct ecc_keypair *key = sdata->key;
	const struct ecdsa_curve *c = find_curve(key->curve);
	uint8_t d[ECDSA_MAX_BYTES] = { };
	uint8_t z[ECDSA_MAX_BYTES] = { };
	uint8_t le[ECDSA_MAX_BYTES] = { };
	uint8_t *sig = sdata->signature.data;
	TEE_Result res = TEE_SUCCESS;

	if (!c || TEE_ALG_GET_MAIN_ALG(sdata->algo) != TEE_MAIN_ALGO_ECDSA)
		return TEE_ERROR_NOT_SUPPORTED;
	if (sdata->signature.length < 2 * c->bytes) {
		sdata->signature.length = 2 * c->bytes;
		return TEE_ERROR_SHORT_BUFFER;
	}

	res = bn_to_le(key->d, d, c->bytes);
	if (res)
		return res;
	digest_to_le(sdata->message.data, sdata->message.length, z, c->bytes);

	mutex_lock(&esp32s31_sha_hw_lock);
	io_write32(ecdsa_base.va + ECDSA_CONF,
		   CONF_MODE_SIGN | CONF_CURVE(c->hw_curve) |
		   CONF_SOFTWARE_SET_Z | CONF_DETERMINISTIC_K);
	io_write32(ecdsa_base.va + ECDSA_START, START_CALC);
	res = wait_state(STATE_LOAD);
	if (res)
		goto out;
	/* Key registers only take writes in the LOAD state */
	write_mem(ECDSA_KEY, d, c->bytes);
	write_mem(ECDSA_Z_MEM, z, c->bytes);
	io_write32(ecdsa_base.va + ECDSA_START, START_LOAD_DONE);
	res = wait_state(STATE_GET);
	if (res)
		goto out;
	read_mem(ECDSA_R_MEM, le, c->bytes);
	be_to_le(sig, le, c->bytes);
	read_mem(ECDSA_S_MEM, le, c->bytes);
	be_to_le(sig + c->bytes, le, c->bytes);
	io_write32(ecdsa_base.va + ECDSA_START, START_GET_DONE);
	res = wait_state(STATE_IDLE);
	if (!res)
		sdata->signature.length = 2 * c->bytes;
out:
	ecdsa_reset();
	mutex_unlock(&esp32s31_sha_hw_lock);
	memzero_explicit(d, sizeof(d));
	return res;
}

static TEE_Result ecdsa_verify(struct drvcrypt_sign_data *sdata)
{
	struct ecc_public_key *key = sdata->key;
	const struct ecdsa_curve *c = find_curve(key->curve);
	const uint8_t *sig = sdata->signature.data;
	uint8_t qx[ECDSA_MAX_BYTES] = { };
	uint8_t qy[ECDSA_MAX_BYTES] = { };
	uint8_t z[ECDSA_MAX_BYTES] = { };
	uint8_t r[ECDSA_MAX_BYTES] = { };
	uint8_t s[ECDSA_MAX_BYTES] = { };
	TEE_Result res = TEE_SUCCESS;

	if (!c || TEE_ALG_GET_MAIN_ALG(sdata->algo) != TEE_MAIN_ALGO_ECDSA)
		return TEE_ERROR_NOT_SUPPORTED;
	if (sdata->signature.length != 2 * c->bytes ||
	    !in_range(sig, c) || !in_range(sig + c->bytes, c))
		return TEE_ERROR_SIGNATURE_INVALID;

	res = bn_to_le(key->x, qx, c->bytes);
	if (!res)
		res = bn_to_le(key->y, qy, c->bytes);
	if (res)
		return res;
	digest_to_le(sdata->message.data, sdata->message.length, z, c->bytes);
	be_to_le(r, sig, c->bytes);
	be_to_le(s, sig + c->bytes, c->bytes);

	mutex_lock(&esp32s31_sha_hw_lock);
	io_write32(ecdsa_base.va + ECDSA_CONF,
		   CONF_MODE_VERIFY | CONF_CURVE(c->hw_curve) |
		   CONF_SOFTWARE_SET_Z);
	io_write32(ecdsa_base.va + ECDSA_START, START_CALC);
	res = wait_state(STATE_LOAD);
	if (res)
		goto out;
	write_mem(ECDSA_Z_MEM, z, c->bytes);
	write_mem(ECDSA_R_MEM, r, c->bytes);
	write_mem(ECDSA_S_MEM, s, c->bytes);
	write_mem(ECDSA_QAX_MEM, qx, c->bytes);
	write_mem(ECDSA_QAY_MEM, qy, c->bytes);
	io_write32(ecdsa_base.va + ECDSA_START, START_LOAD_DONE);
	res = wait_state(STATE_IDLE);
	if (!res && !(io_read32(ecdsa_base.va + ECDSA_RESULT) & RESULT_OK))
		res = TEE_ERROR_SIGNATURE_INVALID;
out:
	ecdsa_reset();
	mutex_unlock(&esp32s31_sha_hw_lock);
	return res;
}

static TEE_Result ecdsa_alloc_keypair(struct ecc_keypair *key, uint32_t type,
				      size_t size_bits)
{
	if (type != TEE_TYPE_ECDSA_KEYPAIR || !find_curve_by_bits(size_bits))
		return TEE_ERROR_NOT_IMPLEMENTED;
	if (crypto_asym_alloc_ecc_keypair(key, type, size_bits))
		return TEE_ERROR_NOT_IMPLEMENTED;
	/* Operations on this key come to this driver */
	key->ops = NULL;
	return TEE_SUCCESS;
}

static TEE_Result ecdsa_alloc_publickey(struct ecc_public_key *key,
					uint32_t type, size_t size_bits)
{
	if (type != TEE_TYPE_ECDSA_PUBLIC_KEY || !find_curve_by_bits(size_bits))
		return TEE_ERROR_NOT_IMPLEMENTED;
	if (crypto_asym_alloc_ecc_public_key(key, type, size_bits))
		return TEE_ERROR_NOT_IMPLEMENTED;
	key->ops = NULL;
	return TEE_SUCCESS;
}

static void ecdsa_free_publickey(struct ecc_public_key *key)
{
	sw_pub_ops->free(key);
}

static TEE_Result ecdsa_gen_keypair(struct ecc_keypair *key, size_t size_bits)
{
	return sw_pair_ops->generate(key, size_bits);
}

/* ECDSA keys do no ECDH or encryption */
static TEE_Result ecdsa_shared_secret(struct drvcrypt_secret_data *sdata
				      __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}

static TEE_Result ecdsa_crypt(struct drvcrypt_ecc_ed *cdata __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}

static struct drvcrypt_ecc driver_ecdsa = {
	.alloc_keypair = ecdsa_alloc_keypair,
	.alloc_publickey = ecdsa_alloc_publickey,
	.free_publickey = ecdsa_free_publickey,
	.gen_keypair = ecdsa_gen_keypair,
	.sign = ecdsa_sign,
	.verify = ecdsa_verify,
	.shared_secret = ecdsa_shared_secret,
	.encrypt = ecdsa_crypt,
	.decrypt = ecdsa_crypt,
};

TEE_Result esp32s31_ecdsa_register(void)
{
	sw_pair_ops = crypto_asym_get_ecc_keypair_ops(TEE_TYPE_ECDSA_KEYPAIR);
	sw_pub_ops = crypto_asym_get_ecc_public_ops(TEE_TYPE_ECDSA_PUBLIC_KEY);
	if (!sw_pair_ops || !sw_pub_ops)
		return TEE_ERROR_GENERIC;

	ecdsa_base.va = (vaddr_t)core_mmu_add_mapping(MEM_AREA_IO_SEC,
						       ecdsa_base.pa,
						       ECDSA_REG_SIZE);
	if (!ecdsa_base.va)
		return TEE_ERROR_GENERIC;

	/* ECDSA computes on the ECC engine */
	esp32s31_crypto_enable(CRYPTO_ECC_CLK_EN | CRYPTO_ECDSA_CLK_EN,
			       CRYPTO_ECC_RST_EN | CRYPTO_ECDSA_RST_EN);

	return drvcrypt_register_ecc(&driver_ecdsa);
}
