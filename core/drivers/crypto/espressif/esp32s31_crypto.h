/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2026 Espressif Systems (Shanghai) Co. Ltd.
 */

#ifndef __ESP32S31_CRYPTO_H__
#define __ESP32S31_CRYPTO_H__

#include <kernel/mutex.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <util.h>

/* Per-engine clock enable and reset bits in HP_SYS_CLKRST CRYPTO_CTRL0 */
#define CRYPTO_AES_CLK_EN		BIT(4)
#define CRYPTO_AES_RST_EN		BIT(5)
#define CRYPTO_SHA_CLK_EN		BIT(6)
#define CRYPTO_SHA_RST_EN		BIT(7)
#define CRYPTO_ECC_CLK_EN		BIT(12)
#define CRYPTO_ECC_RST_EN		BIT(13)
#define CRYPTO_HMAC_CLK_EN		BIT(14)
#define CRYPTO_HMAC_RST_EN		BIT(15)
#define CRYPTO_ECDSA_CLK_EN		BIT(16)
#define CRYPTO_ECDSA_RST_EN		BIT(17)

/* HMAC-SHA256 result size and the longest PBKDF2 salt */
#define ESP32S31_HMAC_SIZE		32
#define ESP32S31_HMAC_SALT_MAX		64

/* The SHA engine, shared by the SHA driver and the HMAC engine */
extern struct mutex esp32s31_sha_hw_lock;

/* Enable the clock of one engine and pulse its reset */
void esp32s31_crypto_enable(uint32_t clk_en, uint32_t rst_en);
/* Clock the Key Manager without resetting its key usage selection */
void esp32s31_key_manager_enable(void);

TEE_Result esp32s31_sha_register(void);
TEE_Result esp32s31_aes_register(void);
TEE_Result esp32s31_hmac_register(void);
TEE_Result esp32s31_ecdsa_register(void);

/* HMAC-SHA256 of @msg with eFuse key @key_id (purpose HMAC_UP) */
TEE_Result esp32s31_hmac_calculate(uint32_t key_id, const uint8_t *msg,
				   size_t len, uint8_t *mac);
/* PBKDF2-HMAC-SHA256 with eFuse key @key_id as the password */
TEE_Result esp32s31_hmac_pbkdf2(uint32_t key_id, const uint8_t *salt,
				size_t salt_len, unsigned int iterations,
				uint8_t *key, size_t key_len);

#endif /* __ESP32S31_CRYPTO_H__ */
