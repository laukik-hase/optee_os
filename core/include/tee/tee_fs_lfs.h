/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2026 Espressif Systems (Shanghai) Co. Ltd.
 */

#ifndef __TEE_TEE_FS_LFS_H
#define __TEE_TEE_FS_LFS_H

#include <lfs.h>
#include <stdbool.h>

/*
 * With CFG_REE_FS_LFS the REE FS files live in a littlefs file system on
 * storage owned by OP-TEE. The platform provides the block device and
 * tells whether the storage is blank: only blank storage gets formatted,
 * a mount failure on anything else leaves secure storage unavailable.
 */
const struct lfs_config *tee_fs_lfs_config(void);
bool tee_fs_lfs_storage_is_blank(void);

#endif /* __TEE_TEE_FS_LFS_H */
