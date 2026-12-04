// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2026 Espressif Systems (Shanghai) Co. Ltd.
 */

/*
 * REE FS file operations (tee_fs_rpc_*) on a littlefs file system owned by
 * OP-TEE instead of tee-supplicant. The REE FS hash tree above still
 * provides encryption and integrity; littlefs provides power-safe updates
 * and wear leveling on the platform storage.
 */

#include <kernel/mutex.h>
#include <kernel/thread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <tee/fs_dirfile.h>
#include <tee/tee_fs.h>
#include <tee/tee_fs_lfs.h>
#include <tee/tee_fs_rpc.h>
#include <trace.h>
#include <util.h>

enum lfs_state { LFS_STATE_INIT, LFS_STATE_MOUNTED, LFS_STATE_FAILED };

struct lfs_fd {
	int fd;
	lfs_file_t file;
	struct lfs_file_config cfg;
	TAILQ_ENTRY(lfs_fd) link;
	uint8_t cache[];
};

/* Data buffer per thread, valid from *_init() until the next call */
struct data_buf {
	void *va;
	size_t size;
};

static struct mutex lfs_mutex = MUTEX_INITIALIZER;
static enum lfs_state state;
static lfs_t lfs;
static TAILQ_HEAD(, lfs_fd) fds = TAILQ_HEAD_INITIALIZER(fds);
static int next_fd;
static struct data_buf data_bufs[CFG_NUM_THREADS];

static TEE_Result lfs_to_tee(int err)
{
	switch (err) {
	case LFS_ERR_OK:
		return TEE_SUCCESS;
	case LFS_ERR_NOENT:
		return TEE_ERROR_ITEM_NOT_FOUND;
	case LFS_ERR_NOSPC:
		return TEE_ERROR_STORAGE_NO_SPACE;
	case LFS_ERR_NOMEM:
		return TEE_ERROR_OUT_OF_MEMORY;
	case LFS_ERR_CORRUPT:
		return TEE_ERROR_CORRUPT_OBJECT;
	default:
		return TEE_ERROR_GENERIC;
	}
}

/* Called with lfs_mutex held; a refused mount stays refused until reset */
static TEE_Result mount_once(void)
{
	const struct lfs_config *cfg = NULL;
	int err = 0;

	if (state == LFS_STATE_MOUNTED)
		return TEE_SUCCESS;
	if (state == LFS_STATE_FAILED)
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;

	cfg = tee_fs_lfs_config();
	err = lfs_mount(&lfs, cfg);
	if (err && tee_fs_lfs_storage_is_blank()) {
		IMSG("Formatting blank secure storage");
		err = lfs_format(&lfs, cfg);
		if (!err)
			err = lfs_mount(&lfs, cfg);
	}
	if (err) {
		EMSG("Secure storage mount failed (%d), not formatting", err);
		state = LFS_STATE_FAILED;
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;
	}

	state = LFS_STATE_MOUNTED;
	return TEE_SUCCESS;
}

static struct lfs_fd *find_fd(int fd)
{
	struct lfs_fd *f = NULL;

	TAILQ_FOREACH(f, &fds, link)
		if (f->fd == fd)
			return f;
	return NULL;
}

static void *get_data_buf(size_t len)
{
	struct data_buf *b = data_bufs + thread_get_id();
	void *va = NULL;

	if (len <= b->size)
		return b->va;

	va = realloc(b->va, len);
	if (!va)
		return NULL;
	b->va = va;
	b->size = len;
	return va;
}

static TEE_Result open_dfh(const struct tee_fs_dirfile_fileh *dfh, int flags,
			   int *fd)
{
	const struct lfs_config *cfg = tee_fs_lfs_config();
	char name[TEE_FS_NAME_MAX] = { '/' };
	size_t l = sizeof(name) - 1;
	struct lfs_fd *f = NULL;
	TEE_Result res = TEE_SUCCESS;
	int err = 0;

	res = tee_fs_dirfile_fileh_to_fname(dfh, name + 1, &l);
	if (res)
		return res;

	f = calloc(1, sizeof(*f) + cfg->cache_size);
	if (!f)
		return TEE_ERROR_OUT_OF_MEMORY;
	f->cfg.buffer = f->cache;

	mutex_lock(&lfs_mutex);
	res = mount_once();
	if (res)
		goto out;
	err = lfs_file_opencfg(&lfs, &f->file, name, flags, &f->cfg);
	res = lfs_to_tee(err);
	if (res)
		goto out;
	f->fd = next_fd++;
	if (next_fd < 0)
		next_fd = 0;
	TAILQ_INSERT_TAIL(&fds, f, link);
	*fd = f->fd;
	f = NULL;
out:
	mutex_unlock(&lfs_mutex);
	free(f);
	return res;
}

TEE_Result tee_fs_rpc_open_dfh(uint32_t id __unused,
			       const struct tee_fs_dirfile_fileh *dfh, int *fd)
{
	return open_dfh(dfh, LFS_O_RDWR, fd);
}

TEE_Result tee_fs_rpc_create_dfh(uint32_t id __unused,
				 const struct tee_fs_dirfile_fileh *dfh,
				 int *fd)
{
	return open_dfh(dfh, LFS_O_RDWR | LFS_O_CREAT | LFS_O_TRUNC, fd);
}

TEE_Result tee_fs_rpc_close(uint32_t id __unused, int fd)
{
	TEE_Result res = TEE_ERROR_BAD_PARAMETERS;
	struct lfs_fd *f = NULL;

	mutex_lock(&lfs_mutex);
	f = find_fd(fd);
	if (f) {
		res = lfs_to_tee(lfs_file_close(&lfs, &f->file));
		TAILQ_REMOVE(&fds, f, link);
	}
	mutex_unlock(&lfs_mutex);
	free(f);
	return res;
}

TEE_Result tee_fs_rpc_read_init(struct tee_fs_rpc_operation *op,
				uint32_t id, int fd, tee_fs_off_t offset,
				size_t data_len, void **out_data)
{
	void *va = NULL;

	if (offset < 0)
		return TEE_ERROR_BAD_PARAMETERS;

	va = get_data_buf(data_len);
	if (!va)
		return TEE_ERROR_OUT_OF_MEMORY;

	*op = (struct tee_fs_rpc_operation){
		.id = id, .num_params = 2, .params = {
			[0] = THREAD_PARAM_VALUE(IN, fd, offset, 0),
			[1] = THREAD_PARAM_VALUE(INOUT, (vaddr_t)va, data_len,
						 0),
		},
	};
	*out_data = va;
	return TEE_SUCCESS;
}

TEE_Result tee_fs_rpc_read_final(struct tee_fs_rpc_operation *op,
				 size_t *data_len)
{
	void *va = (void *)(vaddr_t)op->params[1].u.value.a;
	size_t len = op->params[1].u.value.b;
	TEE_Result res = TEE_ERROR_BAD_PARAMETERS;
	struct lfs_fd *f = NULL;
	lfs_ssize_t n = 0;

	mutex_lock(&lfs_mutex);
	f = find_fd(op->params[0].u.value.a);
	if (!f)
		goto out;
	n = lfs_file_seek(&lfs, &f->file, op->params[0].u.value.b,
			  LFS_SEEK_SET);
	if (n >= 0)
		n = lfs_file_read(&lfs, &f->file, va, len);
	if (n < 0) {
		res = lfs_to_tee(n);
		goto out;
	}
	*data_len = n;
	res = TEE_SUCCESS;
out:
	mutex_unlock(&lfs_mutex);
	return res;
}

TEE_Result tee_fs_rpc_write_init(struct tee_fs_rpc_operation *op,
				 uint32_t id, int fd, tee_fs_off_t offset,
				 size_t data_len, void **data)
{
	return tee_fs_rpc_read_init(op, id, fd, offset, data_len, data);
}

/* Every write is synced: REE FS orders its commits on that */
TEE_Result tee_fs_rpc_write_final(struct tee_fs_rpc_operation *op)
{
	const void *va = (void *)(vaddr_t)op->params[1].u.value.a;
	size_t len = op->params[1].u.value.b;
	TEE_Result res = TEE_ERROR_BAD_PARAMETERS;
	struct lfs_fd *f = NULL;
	lfs_ssize_t n = 0;

	mutex_lock(&lfs_mutex);
	f = find_fd(op->params[0].u.value.a);
	if (!f)
		goto out;
	n = lfs_file_seek(&lfs, &f->file, op->params[0].u.value.b,
			  LFS_SEEK_SET);
	if (n >= 0)
		n = lfs_file_write(&lfs, &f->file, va, len);
	if (n >= 0 && (size_t)n != len)
		n = LFS_ERR_NOSPC;
	if (n >= 0)
		n = lfs_file_sync(&lfs, &f->file);
	res = lfs_to_tee(n < 0 ? n : 0);
out:
	mutex_unlock(&lfs_mutex);
	return res;
}

TEE_Result tee_fs_rpc_truncate(uint32_t id __unused, int fd,
			       tee_fs_off_t len)
{
	TEE_Result res = TEE_ERROR_BAD_PARAMETERS;
	struct lfs_fd *f = NULL;
	int err = 0;

	if (len < 0)
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&lfs_mutex);
	f = find_fd(fd);
	if (f) {
		err = lfs_file_truncate(&lfs, &f->file, len);
		if (!err)
			err = lfs_file_sync(&lfs, &f->file);
		res = lfs_to_tee(err);
	}
	mutex_unlock(&lfs_mutex);
	return res;
}

TEE_Result tee_fs_rpc_remove_dfh(uint32_t id __unused,
				 const struct tee_fs_dirfile_fileh *dfh)
{
	char name[TEE_FS_NAME_MAX] = { '/' };
	size_t l = sizeof(name) - 1;
	TEE_Result res = TEE_SUCCESS;

	res = tee_fs_dirfile_fileh_to_fname(dfh, name + 1, &l);
	if (res)
		return res;

	mutex_lock(&lfs_mutex);
	res = mount_once();
	if (!res)
		res = lfs_to_tee(lfs_remove(&lfs, name));
	mutex_unlock(&lfs_mutex);
	return res;
}
