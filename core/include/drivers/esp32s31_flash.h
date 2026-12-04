/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2026 Espressif Systems (Shanghai) Co. Ltd.
 */

#ifndef __DRIVERS_ESP32S31_FLASH_H
#define __DRIVERS_ESP32S31_FLASH_H

#include <stddef.h>
#include <tee_api_types.h>

#define ESP32S31_FLASH_SECTOR_SIZE	4096

/*
 * Offsets are relative to the OP-TEE storage area
 * (CFG_ESP32S31_FLASH_STORAGE_OFFSET/SIZE); offsets and lengths are
 * 4-byte aligned. Erase works on whole sectors; a write only clears bits.
 */
TEE_Result esp32s31_flash_read(size_t offs, void *buf, size_t len);
TEE_Result esp32s31_flash_write(size_t offs, const void *buf, size_t len);
TEE_Result esp32s31_flash_erase(size_t offs, size_t len);

#endif /* __DRIVERS_ESP32S31_FLASH_H */
