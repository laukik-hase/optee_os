/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2026 Espressif Systems (Shanghai) Co. Ltd.
 */

/* littlefs port definitions for the OP-TEE core (LFS_DEFINES) */
#ifndef __LFS_OPTEE_H
#define __LFS_OPTEE_H

#include <trace.h>

#define LFS_TRACE(...)
#define LFS_DEBUG(...)	DMSG(__VA_ARGS__)
#define LFS_WARN(...)	IMSG(__VA_ARGS__)
#define LFS_ERROR(...)	EMSG(__VA_ARGS__)

#endif /* __LFS_OPTEE_H */
