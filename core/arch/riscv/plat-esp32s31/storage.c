// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2026 Espressif Systems (Shanghai) Co. Ltd.
 */

#include <compiler.h>
#include <drivers/esp32s31_flash.h>
#include <kernel/nv_counter.h>
#include <tee/tee_fs_lfs.h>
#include <trace.h>
#include <util.h>

#define LFS_PAGE_SIZE		256
#define LFS_BLOCK_COUNT		(CFG_ESP32S31_FLASH_STORAGE_SIZE / \
				 ESP32S31_FLASH_SECTOR_SIZE)

static uint8_t read_buf[LFS_PAGE_SIZE] __aligned(4);
static uint8_t prog_buf[LFS_PAGE_SIZE] __aligned(4);
static uint8_t lookahead_buf[ROUNDUP(LFS_BLOCK_COUNT / 8, 8)] __aligned(4);

static size_t lfs_addr(lfs_block_t block, lfs_off_t off)
{
	return block * ESP32S31_FLASH_SECTOR_SIZE + off;
}

static int lfs_read(const struct lfs_config *c __unused, lfs_block_t block,
		    lfs_off_t off, void *buffer, lfs_size_t size)
{
	if (esp32s31_flash_read(lfs_addr(block, off), buffer, size))
		return LFS_ERR_IO;
	return LFS_ERR_OK;
}

static int lfs_prog(const struct lfs_config *c __unused, lfs_block_t block,
		    lfs_off_t off, const void *buffer, lfs_size_t size)
{
	if (esp32s31_flash_write(lfs_addr(block, off), buffer, size))
		return LFS_ERR_IO;
	return LFS_ERR_OK;
}

static int lfs_erase(const struct lfs_config *c __unused, lfs_block_t block)
{
	if (esp32s31_flash_erase(lfs_addr(block, 0),
				 ESP32S31_FLASH_SECTOR_SIZE))
		return LFS_ERR_IO;
	return LFS_ERR_OK;
}

static int lfs_sync(const struct lfs_config *c __unused)
{
	return LFS_ERR_OK;
}

static const struct lfs_config lfs_cfg = {
	.read = lfs_read,
	.prog = lfs_prog,
	.erase = lfs_erase,
	.sync = lfs_sync,
	.read_size = LFS_PAGE_SIZE,
	.prog_size = LFS_PAGE_SIZE,
	.block_size = ESP32S31_FLASH_SECTOR_SIZE,
	.block_count = LFS_BLOCK_COUNT,
	.block_cycles = 500,
	.cache_size = LFS_PAGE_SIZE,
	.lookahead_size = sizeof(lookahead_buf),
	.read_buffer = read_buf,
	.prog_buffer = prog_buf,
	.lookahead_buffer = lookahead_buf,
};

const struct lfs_config *tee_fs_lfs_config(void)
{
	return &lfs_cfg;
}

/* Erased NOR flash reads as all ones */
bool tee_fs_lfs_storage_is_blank(void)
{
	uint32_t buf[LFS_PAGE_SIZE / sizeof(uint32_t)] = { };
	size_t offs = 0;
	size_t n = 0;

	for (offs = 0; offs < CFG_ESP32S31_FLASH_STORAGE_SIZE;
	     offs += sizeof(buf)) {
		if (esp32s31_flash_read(offs, buf, sizeof(buf)))
			return false;
		for (n = 0; n < ARRAY_SIZE(buf); n++)
			if (buf[n] != UINT32_MAX)
				return false;
	}

	return true;
}

#ifdef CFG_ESP32S31_REE_FS_NO_ROLLBACK_ANCHOR
/*
 * No monotonic counter outside the storage flash: REE FS still detects
 * partial rollback, but not a replay of the whole storage area.
 */
TEE_Result nv_counter_get_ree_fs(uint32_t *value)
{
	static bool once;

	if (!once) {
		IMSG("Secure storage has no rollback anchor");
		once = true;
	}
	*value = 0;
	return TEE_SUCCESS;
}

TEE_Result nv_counter_incr_ree_fs_to(uint32_t value __unused)
{
	return TEE_SUCCESS;
}
#endif
