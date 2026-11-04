// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2026 Espressif Systems (Shanghai) Co. Ltd.
 *
 * ESP32-S31 HMAC accelerator: HMAC-SHA256 with a read-protected eFuse key
 * (upstream mode), and the hardware unique key derived from it.
 */

#include <io.h>
#include <kernel/mutex.h>
#include <kernel/panic.h>
#include <kernel/tee_common_otp.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <trace.h>
#include <utee_defines.h>
#include <util.h>

#include "esp32s31_crypto.h"

/* HMAC registers */
#define HMAC_SET_START			0x40
#define HMAC_SET_PARA_PURPOSE		0x44
#define HMAC_SET_PARA_KEY		0x48
#define HMAC_SET_PARA_FINISH		0x4c
#define HMAC_SET_MESSAGE_ONE		0x50
#define HMAC_SET_MESSAGE_ING		0x54
#define HMAC_SET_RESULT_FINISH		0x5c
#define HMAC_QUERY_ERROR		0x68
#define HMAC_QUERY_BUSY			0x6c
#define HMAC_WR_MESSAGE_MEM		0x80
#define HMAC_RD_RESULT_MEM		0xc0
#define HMAC_SET_MESSAGE_PAD		0xf0
#define HMAC_ONE_BLOCK			0xf4
#define HMAC_SIZE			0x100

/* eFuse key purpose HMAC_UP: the result is returned to software */
#define HMAC_PURPOSE_UP			8
#define HMAC_RESULT_FINISH		2

/* Key Manager: per key type, use the eFuse key instead of a deployed one */
#define KEYMNG_STATIC			0x18
#define KEYMNG_USE_EFUSE_KEY_HMAC	BIT(2)
#define KEYMNG_SIZE			0x100

#define HMAC_BLOCK_SIZE			64
#define HMAC_LEN_SIZE			8
#define HMAC_TIMEOUT_US			1000

static struct esp32s31_hmac {
	struct io_pa_va base;
	struct io_pa_va keymng;
} hmac = {
	.base.pa = ESP32S31_HMAC_BASE,
	.keymng.pa = ESP32S31_KEYMNG_BASE,
};

static TEE_Result hmac_wait_idle(void)
{
	uint32_t busy = 0;

	if (IO_READ32_POLL_TIMEOUT(hmac.base.va + HMAC_QUERY_BUSY, busy, !busy,
				   0, HMAC_TIMEOUT_US))
		return TEE_ERROR_BUSY;

	return TEE_SUCCESS;
}

static TEE_Result hmac_write_block(const uint8_t *block)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t word = 0;
	size_t i = 0;

	res = hmac_wait_idle();
	if (res)
		return res;

	for (i = 0; i < HMAC_BLOCK_SIZE; i += sizeof(word)) {
		memcpy(&word, block + i, sizeof(word));
		io_write32(hmac.base.va + HMAC_WR_MESSAGE_MEM + i, word);
	}
	io_write32(hmac.base.va + HMAC_SET_MESSAGE_ONE, 1);

	return TEE_SUCCESS;
}

/* Signal the next step to the engine once it is idle */
static TEE_Result hmac_next(unsigned int reg)
{
	TEE_Result res = hmac_wait_idle();

	if (!res)
		io_write32(hmac.base.va + reg, 1);

	return res;
}

/* Select eFuse key @key_id in upstream mode */
static TEE_Result hmac_configure(uint32_t key_id)
{
	TEE_Result res = TEE_SUCCESS;

	io_setbits32(hmac.keymng.va + KEYMNG_STATIC, KEYMNG_USE_EFUSE_KEY_HMAC);

	res = hmac_next(HMAC_SET_START);
	if (res)
		return res;

	io_write32(hmac.base.va + HMAC_SET_PARA_PURPOSE, HMAC_PURPOSE_UP);
	io_write32(hmac.base.va + HMAC_SET_PARA_KEY, key_id);
	io_write32(hmac.base.va + HMAC_SET_PARA_FINISH, 1);

	res = hmac_wait_idle();
	if (res)
		return res;

	if (io_read32(hmac.base.va + HMAC_QUERY_ERROR)) {
		io_write32(hmac.base.va + HMAC_SET_RESULT_FINISH,
			   HMAC_RESULT_FINISH);
		return TEE_ERROR_BAD_STATE;
	}

	return TEE_SUCCESS;
}

/*
 * Feed @msg as SHA-256 blocks. The key block is hashed by the engine, so
 * the length in the final padding counts it as well.
 */
static TEE_Result hmac_feed(const uint8_t *msg, size_t len)
{
	uint64_t bits = TEE_U64_TO_BIG_ENDIAN((uint64_t)len * 8 +
					      HMAC_BLOCK_SIZE * 8);
	uint8_t block[HMAC_BLOCK_SIZE] = { };
	size_t nblocks = len / HMAC_BLOCK_SIZE;
	size_t rem = len % HMAC_BLOCK_SIZE;
	TEE_Result res = TEE_SUCCESS;
	size_t i = 0;

	/* Message and padding fit in one block */
	if (len + 1 + HMAC_LEN_SIZE <= HMAC_BLOCK_SIZE) {
		if (len)
			memcpy(block, msg, len);
		block[len] = 0x80;
		memcpy(block + HMAC_BLOCK_SIZE - HMAC_LEN_SIZE, &bits,
		       sizeof(bits));
		res = hmac_write_block(block);
		if (!res)
			res = hmac_next(HMAC_ONE_BLOCK);
		goto out;
	}

	for (i = 0; i < nblocks; i++, msg += HMAC_BLOCK_SIZE) {
		if (i) {
			res = hmac_next(HMAC_SET_MESSAGE_ING);
			if (res)
				goto out;
		}
		res = hmac_write_block(msg);
		if (res)
			goto out;
	}

	if (rem)
		memcpy(block, msg, rem);
	block[rem] = 0x80;

	/* No room left for the length: one more block with the rest */
	if (rem + 1 + HMAC_LEN_SIZE > HMAC_BLOCK_SIZE) {
		if (nblocks) {
			res = hmac_next(HMAC_SET_MESSAGE_ING);
			if (res)
				goto out;
		}
		res = hmac_write_block(block);
		if (res)
			goto out;
		memset(block, 0, sizeof(block));
	}

	memcpy(block + HMAC_BLOCK_SIZE - HMAC_LEN_SIZE, &bits, sizeof(bits));
	res = hmac_next(HMAC_SET_MESSAGE_PAD);
	if (!res)
		res = hmac_write_block(block);

out:
	memzero_explicit(block, sizeof(block));
	return res;
}

TEE_Result esp32s31_hmac_calculate(uint32_t key_id, const uint8_t *msg,
				   size_t len, uint8_t *mac)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t word = 0;
	size_t i = 0;

	if ((!msg && len) || !mac)
		return TEE_ERROR_BAD_PARAMETERS;

	/* The HMAC engine runs on the SHA accelerator */
	mutex_lock(&esp32s31_sha_hw_lock);

	res = hmac_configure(key_id);
	if (res)
		goto out;

	res = hmac_feed(msg, len);
	if (res)
		goto out;

	res = hmac_wait_idle();
	if (res)
		goto out;

	for (i = 0; i < ESP32S31_HMAC_SIZE; i += sizeof(word)) {
		word = io_read32(hmac.base.va + HMAC_RD_RESULT_MEM + i);
		memcpy(mac + i, &word, sizeof(word));
	}
	io_write32(hmac.base.va + HMAC_SET_RESULT_FINISH, HMAC_RESULT_FINISH);

out:
	mutex_unlock(&esp32s31_sha_hw_lock);

	return res;
}

/* PBKDF2-HMAC-SHA256 (RFC 8018) with the eFuse key as password */
TEE_Result esp32s31_hmac_pbkdf2(uint32_t key_id, const uint8_t *salt,
				size_t salt_len, unsigned int iterations,
				uint8_t *key, size_t key_len)
{
	uint8_t in[ESP32S31_HMAC_SALT_MAX + 4] = { };
	uint8_t u[ESP32S31_HMAC_SIZE] = { };
	uint8_t t[ESP32S31_HMAC_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t blk = 0;
	size_t n = 0;
	size_t i = 0;
	size_t j = 0;

	if (!salt || salt_len > ESP32S31_HMAC_SALT_MAX || !iterations ||
	    !key || !key_len)
		return TEE_ERROR_BAD_PARAMETERS;

	memcpy(in, salt, salt_len);

	for (blk = 1; key_len; blk++) {
		in[salt_len] = blk >> 24;
		in[salt_len + 1] = blk >> 16;
		in[salt_len + 2] = blk >> 8;
		in[salt_len + 3] = blk;

		res = esp32s31_hmac_calculate(key_id, in, salt_len + 4, u);
		if (res)
			goto out;
		memcpy(t, u, sizeof(t));

		for (i = 1; i < iterations; i++) {
			res = esp32s31_hmac_calculate(key_id, u, sizeof(u), u);
			if (res)
				goto out;
			for (j = 0; j < sizeof(t); j++)
				t[j] ^= u[j];
		}

		n = MIN(key_len, sizeof(t));
		memcpy(key, t, n);
		key += n;
		key_len -= n;
	}

out:
	memzero_explicit(u, sizeof(u));
	memzero_explicit(t, sizeof(t));
	return res;
}

#ifdef CFG_ESP32S31_HUK
static struct tee_hw_unique_key huk;
static bool huk_valid;

TEE_Result tee_otp_get_hw_unique_key(struct tee_hw_unique_key *hwkey)
{
	if (!huk_valid)
		return TEE_ERROR_NO_DATA;

	memcpy(hwkey->data, huk.data, sizeof(hwkey->data));

	return TEE_SUCCESS;
}

/* Derived once: every subkey derivation asks for the HUK */
static void huk_init(void)
{
	static const uint8_t salt[] = "OP-TEE HUK";
	TEE_Result res = TEE_SUCCESS;

	res = esp32s31_hmac_pbkdf2(CFG_ESP32S31_HUK_HMAC_KEY_ID, salt,
				   sizeof(salt) - 1,
				   CFG_ESP32S31_HUK_PBKDF2_ITER, huk.data,
				   sizeof(huk.data));
	if (res) {
		EMSG("HUK from eFuse HMAC key %d failed: %#"PRIx32,
		     CFG_ESP32S31_HUK_HMAC_KEY_ID, res);
		return;
	}

	huk_valid = true;
}
#else
static void huk_init(void)
{
}
#endif

TEE_Result esp32s31_hmac_register(void)
{
	hmac.base.va = (vaddr_t)core_mmu_add_mapping(MEM_AREA_IO_SEC,
						     hmac.base.pa, HMAC_SIZE);
	hmac.keymng.va = (vaddr_t)core_mmu_add_mapping(MEM_AREA_IO_SEC,
						       hmac.keymng.pa,
						       KEYMNG_SIZE);
	if (!hmac.base.va || !hmac.keymng.va)
		panic("HMAC mapping");

	/* HMAC hashes on the SHA engine and takes its key usage from KM */
	esp32s31_crypto_enable(CRYPTO_SHA_CLK_EN, CRYPTO_SHA_RST_EN);
	esp32s31_crypto_enable(CRYPTO_HMAC_CLK_EN, CRYPTO_HMAC_RST_EN);
	esp32s31_key_manager_enable();

	huk_init();

	return TEE_SUCCESS;
}
