// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2026 Espressif Systems (Shanghai) Co. Ltd.
 *
 * ESP32-S31 SPI flash through the BootROM esp_flash driver, as used by
 * ESP-IDF with CONFIG_SPI_FLASH_ROM_IMPL, limited to the OP-TEE storage
 * area. The host and chip driver tables, the SPI1 HAL context and the OS
 * hooks are OP-TEE's own; every operation reprograms SPI1 from that HAL
 * context, so no state left by earlier boot stages is relied upon.
 *
 * The ROM code works on physical addresses (its data in the ROM reserve,
 * the MSPI1 registers), so it runs with translation off, on a stack of its
 * own: OP-TEE thread stacks are virtually mapped, the core image (code,
 * data, this stack, the bounce buffer) is identity mapped. Interrupts stay
 * masked meanwhile, which also keeps the REE, executing in place from the
 * same flash, away from a busy chip.
 *
 * The ROM reserve stays shared with the REE, so the ROM driver's global
 * pointers in it are REE-writable. Each call points them at the values
 * read at boot, before the REE ran, and restores the REE values afterwards.
 */

#include <assert.h>
#include <compiler.h>
#include <drivers/esp32s31_flash.h>
#include <initcall.h>
#include <kernel/mutex.h>
#include <kernel/thread.h>
#include <riscv.h>
#include <string.h>
#include <trace.h>
#include <types_ext.h>
#include <util.h>

/* BootROM esp_flash API (ROM jump table) */
#define ROM_ESP_FLASH_ERASE_REGION	0x2f800224
#define ROM_ESP_FLASH_READ		0x2f80023c
#define ROM_ESP_FLASH_WRITE		0x2f800240
#define ROM_ESP_FLASH_READ_CHIP_ID	0x2f800258

/* Generic chip driver */
#define ROM_CHIP_GENERIC_PROBE		0x2f800264
#define ROM_CHIP_GENERIC_DETECT_SIZE	0x2f800268
#define ROM_CHIP_GENERIC_WRITE		0x2f80026c
#define ROM_CHIP_GENERIC_WRITE_ENC	0x2f800270
#define ROM_CHIP_GENERIC_SET_WP		0x2f800274
#define ROM_CHIP_GENERIC_RESET		0x2f80027c
#define ROM_CHIP_GENERIC_ERASE_CHIP	0x2f800280
#define ROM_CHIP_GENERIC_ERASE_SECTOR	0x2f800284
#define ROM_CHIP_GENERIC_ERASE_BLOCK	0x2f800288
#define ROM_CHIP_GENERIC_PAGE_PROGRAM	0x2f80028c
#define ROM_CHIP_GENERIC_GET_WP		0x2f800290
#define ROM_CHIP_GENERIC_READ_REG	0x2f800298
#define ROM_CHIP_GENERIC_YIELD		0x2f80029c
#define ROM_CHIP_GENERIC_WAIT_IDLE	0x2f8002a4
#define ROM_CHIP_GENERIC_CONFIG_HOST_IO	0x2f8002a8
#define ROM_CHIP_GENERIC_READ		0x2f8002ac
#define ROM_CHIP_GENERIC_GET_IO_MODE	0x2f8002b4
#define ROM_CHIP_GENERIC_SET_IO_MODE	0x2f8002c8
#define ROM_CHIP_GENERIC_READ_UID	0x2f8002cc
#define ROM_CHIP_GENERIC_GET_CAPS	0x2f8002d0
#define ROM_CHIP_GENERIC_SUS_CMD_CONF	0x2f8002d4

/* memspi host and SPI1 HAL */
#define ROM_MEMSPI_READ_ID_HS		0x2f8002e4
#define ROM_MEMSPI_READ_STATUS_HS	0x2f8002e8
#define ROM_MEMSPI_READ_DATA_SLICER	0x2f80030c
#define ROM_MEMSPI_WRITE_DATA_SLICER	0x2f800310
#define ROM_HAL_POLL_CMD_DONE		0x2f800314
#define ROM_HAL_DEVICE_CONFIG		0x2f800318
#define ROM_HAL_CONFIGURE_HOST_IO_MODE	0x2f80031c
#define ROM_HAL_COMMON_COMMAND		0x2f800320
#define ROM_HAL_READ			0x2f800324
#define ROM_HAL_ERASE_CHIP		0x2f800328
#define ROM_HAL_ERASE_SECTOR		0x2f80032c
#define ROM_HAL_ERASE_BLOCK		0x2f800330
#define ROM_HAL_PROGRAM_PAGE		0x2f800334
#define ROM_HAL_SET_WRITE_PROTECT	0x2f800338
#define ROM_HAL_CHECK_STATUS		0x2f800340
#define ROM_HAL_SETUP_READ_SUSPEND	0x2f800344
#define ROM_HAL_RESUME			0x2f800348
#define ROM_HAL_SUSPEND			0x2f80034c

/* Global pointers of the ROM driver, in the ROM reserve */
#define ROM_PTR_FLASH_ENCRYPTION	0x2f07ffd0
#define ROM_PTR_GENERIC_CONFIG_DATA	0x2f07ffd4
#define ROM_PTR_FLASH_API_FUNCS		0x2f07ffd8
#define ROM_PTR_COUNT			3

/* ROM image: the pointers above must point at its constant tables */
#define ROM_START			0x2f800000
#define ROM_END				0x2f850000

#define SPI1_BASE			0x20501000
#define SPI1_CLOCK_EQU_SYSCLK		BIT(31)
#define SPI1_FREQ_MHZ			80

/* esp_flash_io_mode_t */
#define FLASH_IO_SLOWRD			0
#define FLASH_IO_QIO			5

#define FLASH_BUF_SIZE			256

/* spi_flash_host_driver_t */
struct rom_host_driver {
	vaddr_t dev_config;
	vaddr_t common_command;
	vaddr_t read_id;
	vaddr_t erase_chip;
	vaddr_t erase_sector;
	vaddr_t erase_block;
	vaddr_t read_status;
	vaddr_t set_write_protect;
	vaddr_t program_page;
	vaddr_t supports_direct_write;
	vaddr_t write_data_slicer;
	vaddr_t read;
	vaddr_t supports_direct_read;
	vaddr_t read_data_slicer;
	vaddr_t host_status;
	vaddr_t configure_host_io_mode;
	vaddr_t poll_cmd_done;
	vaddr_t flush_cache;
	vaddr_t check_suspend;
	vaddr_t resume;
	vaddr_t suspend;
	vaddr_t sus_setup;
};

/* spi_flash_hal_context_t, starting with spi_flash_host_inst_t */
struct rom_hal_ctx {
	const struct rom_host_driver *driver;
	vaddr_t spi;
	int cs_num;
	uint8_t extra_dummy;
	uint8_t fdummy_rin;
	uint8_t cs_setup;
	uint8_t cs_hold;
	uint32_t clock_conf;
	uint32_t base_io_mode;
	uint32_t flags;
	uint32_t sus_mask;
	uint32_t sus_cmds;
	uint32_t slicer_flags;
	int freq_mhz;
	uint8_t tsus_val;
	uint8_t trs_val;
	bool auto_waiti_pes;
};

/* flash_chip_op_timeout_t, in microseconds */
struct rom_chip_timeout {
	uint32_t idle;
	uint32_t chip_erase;
	uint32_t block_erase;
	uint32_t sector_erase;
	uint32_t page_program;
};

/* spi_flash_chip_t */
struct rom_chip_driver {
	vaddr_t name;
	const struct rom_chip_timeout *timeout;
	vaddr_t probe;
	vaddr_t reset;
	vaddr_t detect_size;
	vaddr_t erase_chip;
	vaddr_t erase_sector;
	vaddr_t erase_block;
	uint32_t sector_size;
	uint32_t block_erase_size;
	vaddr_t get_chip_write_protect;
	vaddr_t set_chip_write_protect;
	uint8_t num_protectable_regions;
	vaddr_t protectable_regions;
	vaddr_t get_protected_regions;
	vaddr_t set_protected_regions;
	vaddr_t read;
	vaddr_t write;
	vaddr_t program_page;
	uint32_t page_size;
	vaddr_t write_encrypted;
	vaddr_t wait_idle;
	vaddr_t set_io_mode;
	vaddr_t get_io_mode;
	vaddr_t read_id;
	vaddr_t read_reg;
	vaddr_t yield;
	vaddr_t sus_setup;
	vaddr_t read_unique_id;
	vaddr_t get_chip_caps;
	vaddr_t config_host_io_mode;
};

/* esp_flash_os_functions_t */
struct rom_os_funcs {
	vaddr_t start;
	vaddr_t end;
	vaddr_t region_protected;
	vaddr_t delay_us;
	vaddr_t get_temp_buffer;
	vaddr_t release_temp_buffer;
	vaddr_t check_yield;
	vaddr_t yield;
	vaddr_t get_system_time;
	vaddr_t set_flash_op_status;
};

/* esp_flash_t */
struct rom_chip {
	struct rom_hal_ctx *host;
	const struct rom_chip_driver *chip_drv;
	const struct rom_os_funcs *os_func;
	void *os_func_data;
	uint32_t read_mode;
	uint32_t size;
	uint32_t chip_id;
	uint32_t flags;
	int clock_source;
};

/* Layout checks against the offsets the ROM code uses */
static_assert(offsetof(struct rom_hal_ctx, clock_conf) == 16);
static_assert(offsetof(struct rom_hal_ctx, flags) == 24);
static_assert(offsetof(struct rom_host_driver, supports_direct_read) == 48);
static_assert(offsetof(struct rom_chip_driver, read) == 64);
static_assert(offsetof(struct rom_os_funcs, get_temp_buffer) == 16);
static_assert(offsetof(struct rom_chip, size) == 20);

typedef int (*rom_read_fn)(struct rom_chip *chip, void *buf, uint32_t addr,
			   uint32_t len);
typedef int (*rom_write_fn)(struct rom_chip *chip, const void *buf,
			    uint32_t addr, uint32_t len);
typedef int (*rom_erase_fn)(struct rom_chip *chip, uint32_t addr,
			    uint32_t len);
typedef int (*rom_read_chip_id_fn)(struct rom_chip *chip, uint32_t *id);

/* Run in bare mode on rom_stack, called back by the ROM */
static bool host_supports_direct(void *host __unused, const void *p __unused)
{
	return true;
}

static int os_delay_us(void *arg __unused, uint32_t us)
{
	uint64_t end = read_time() +
		       (uint64_t)us * (CFG_RISCV_MTIME_RATE / 1000000);

	while (read_time() < end)
		;
	return 0;
}

static void os_release_temp_buffer(void *arg __unused, void *buf __unused)
{
}

static const struct rom_host_driver host_driver = {
	.dev_config = ROM_HAL_DEVICE_CONFIG,
	.common_command = ROM_HAL_COMMON_COMMAND,
	.read_id = ROM_MEMSPI_READ_ID_HS,
	.erase_chip = ROM_HAL_ERASE_CHIP,
	.erase_sector = ROM_HAL_ERASE_SECTOR,
	.erase_block = ROM_HAL_ERASE_BLOCK,
	.read_status = ROM_MEMSPI_READ_STATUS_HS,
	.set_write_protect = ROM_HAL_SET_WRITE_PROTECT,
	.program_page = ROM_HAL_PROGRAM_PAGE,
	.supports_direct_write = (vaddr_t)host_supports_direct,
	.write_data_slicer = ROM_MEMSPI_WRITE_DATA_SLICER,
	.read = ROM_HAL_READ,
	.supports_direct_read = (vaddr_t)host_supports_direct,
	.read_data_slicer = ROM_MEMSPI_READ_DATA_SLICER,
	.host_status = ROM_HAL_CHECK_STATUS,
	.configure_host_io_mode = ROM_HAL_CONFIGURE_HOST_IO_MODE,
	.poll_cmd_done = ROM_HAL_POLL_CMD_DONE,
	/* Nothing maps the storage area through the cache */
	.flush_cache = 0,
	.resume = ROM_HAL_RESUME,
	.suspend = ROM_HAL_SUSPEND,
	.sus_setup = ROM_HAL_SETUP_READ_SUSPEND,
};

static const struct rom_chip_timeout chip_timeout = {
	.idle = 200 * 1000,
	.chip_erase = 4000 * 1000,
	.block_erase = 4100 * 1000,
	.sector_erase = 600 * 1000,
	.page_program = 500 * 1000,
};

static const char chip_name[] = "generic";

static const struct rom_chip_driver chip_driver = {
	.name = (vaddr_t)chip_name,
	.timeout = &chip_timeout,
	.probe = ROM_CHIP_GENERIC_PROBE,
	.reset = ROM_CHIP_GENERIC_RESET,
	.detect_size = ROM_CHIP_GENERIC_DETECT_SIZE,
	.erase_chip = ROM_CHIP_GENERIC_ERASE_CHIP,
	.erase_sector = ROM_CHIP_GENERIC_ERASE_SECTOR,
	.erase_block = ROM_CHIP_GENERIC_ERASE_BLOCK,
	.sector_size = ESP32S31_FLASH_SECTOR_SIZE,
	.block_erase_size = 64 * 1024,
	.get_chip_write_protect = ROM_CHIP_GENERIC_GET_WP,
	.set_chip_write_protect = ROM_CHIP_GENERIC_SET_WP,
	.read = ROM_CHIP_GENERIC_READ,
	.write = ROM_CHIP_GENERIC_WRITE,
	.program_page = ROM_CHIP_GENERIC_PAGE_PROGRAM,
	.page_size = 256,
	.write_encrypted = ROM_CHIP_GENERIC_WRITE_ENC,
	.wait_idle = ROM_CHIP_GENERIC_WAIT_IDLE,
	.set_io_mode = ROM_CHIP_GENERIC_SET_IO_MODE,
	.get_io_mode = ROM_CHIP_GENERIC_GET_IO_MODE,
	.read_reg = ROM_CHIP_GENERIC_READ_REG,
	.yield = ROM_CHIP_GENERIC_YIELD,
	.sus_setup = ROM_CHIP_GENERIC_SUS_CMD_CONF,
	.read_unique_id = ROM_CHIP_GENERIC_READ_UID,
	.get_chip_caps = ROM_CHIP_GENERIC_GET_CAPS,
	.config_host_io_mode = ROM_CHIP_GENERIC_CONFIG_HOST_IO,
};

static const struct rom_os_funcs os_funcs = {
	.delay_us = (vaddr_t)os_delay_us,
	.release_temp_buffer = (vaddr_t)os_release_temp_buffer,
};

/* As ESP-IDF esp_flash_init_default_chip() at 80 MHz, quad reads */
static struct rom_hal_ctx hal_ctx = {
	.driver = &host_driver,
	.spi = SPI1_BASE,
	.cs_setup = 1,
	.clock_conf = SPI1_CLOCK_EQU_SYSCLK,
	.base_io_mode = FLASH_IO_SLOWRD,
	.freq_mhz = SPI1_FREQ_MHZ,
};

static struct rom_chip chip = {
	.host = &hal_ctx,
	.chip_drv = &chip_driver,
	.os_func = &os_funcs,
	.read_mode = FLASH_IO_QIO,
	.size = CFG_ESP32S31_FLASH_SIZE,
};

static const vaddr_t rom_ptr_addr[ROM_PTR_COUNT] = {
	ROM_PTR_FLASH_ENCRYPTION,
	ROM_PTR_GENERIC_CONFIG_DATA,
	ROM_PTR_FLASH_API_FUNCS,
};

static struct mutex flash_lock = MUTEX_INITIALIZER;
static uint32_t flash_buf[FLASH_BUF_SIZE / sizeof(uint32_t)];
static uint32_t tee_ptr[ROM_PTR_COUNT];

enum rom_op { ROM_ERASE, ROM_WRITE, ROM_READ, ROM_READ_ID, ROM_SNAPSHOT };

struct rom_req {
	enum rom_op op;
	uint32_t addr;
	size_t len;
	uint32_t id;
	int ret;
};

#define ROM_STACK_SIZE		2048

static struct rom_req rom_req;
static uint8_t rom_stack[ROM_STACK_SIZE] __aligned(16);

void esp32s31_flash_bare_call(void (*fn)(void *arg), void *arg,
			      vaddr_t stack_top);

/* Runs with translation off on rom_stack: identity-mapped data only */
static void rom_call_bare(void *arg)
{
	uint32_t ree_ptr[ROM_PTR_COUNT] = { };
	struct rom_req *req = arg;
	size_t n = 0;

	for (n = 0; n < ROM_PTR_COUNT; n++)
		ree_ptr[n] = *(volatile uint32_t *)rom_ptr_addr[n];

	if (req->op == ROM_SNAPSHOT) {
		for (n = 0; n < ROM_PTR_COUNT; n++)
			tee_ptr[n] = ree_ptr[n];
		req->ret = 0;
		return;
	}

	for (n = 0; n < ROM_PTR_COUNT; n++)
		*(volatile uint32_t *)rom_ptr_addr[n] = tee_ptr[n];

	switch (req->op) {
	case ROM_ERASE:
		req->ret = ((rom_erase_fn)ROM_ESP_FLASH_ERASE_REGION)
			(&chip, req->addr, req->len);
		break;
	case ROM_WRITE:
		req->ret = ((rom_write_fn)ROM_ESP_FLASH_WRITE)
			(&chip, flash_buf, req->addr, req->len);
		break;
	case ROM_READ:
		req->ret = ((rom_read_fn)ROM_ESP_FLASH_READ)
			(&chip, flash_buf, req->addr, req->len);
		break;
	case ROM_READ_ID:
		req->ret = ((rom_read_chip_id_fn)ROM_ESP_FLASH_READ_CHIP_ID)
			(&chip, &req->id);
		break;
	default:
		req->ret = -1;
	}

	for (n = 0; n < ROM_PTR_COUNT; n++)
		*(volatile uint32_t *)rom_ptr_addr[n] = ree_ptr[n];
}

/* Callers serialize on flash_lock, except the init at boot */
static TEE_Result rom_call(enum rom_op op, uint32_t addr, size_t len)
{
	uint32_t exceptions = thread_mask_exceptions(THREAD_EXCP_ALL);

	rom_req = (struct rom_req){ .op = op, .addr = addr, .len = len };
	esp32s31_flash_bare_call(rom_call_bare, &rom_req,
				 (vaddr_t)rom_stack + sizeof(rom_stack));
	thread_unmask_exceptions(exceptions);

	return rom_req.ret ? TEE_ERROR_GENERIC : TEE_SUCCESS;
}

static TEE_Result check_range(size_t offs, size_t len)
{
	size_t end = 0;

	if (ADD_OVERFLOW(offs, len, &end) ||
	    end > CFG_ESP32S31_FLASH_STORAGE_SIZE ||
	    !IS_ALIGNED(offs, sizeof(uint32_t)) ||
	    !IS_ALIGNED(len, sizeof(uint32_t)))
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}

TEE_Result esp32s31_flash_read(size_t offs, void *buf, size_t len)
{
	uint32_t addr = CFG_ESP32S31_FLASH_STORAGE_OFFSET + offs;
	TEE_Result res = check_range(offs, len);
	size_t n = 0;

	if (res)
		return res;

	mutex_lock(&flash_lock);
	for (; len; len -= n, addr += n, buf = (uint8_t *)buf + n) {
		n = MIN(len, sizeof(flash_buf));
		res = rom_call(ROM_READ, addr, n);
		if (res)
			break;
		memcpy(buf, flash_buf, n);
	}
	mutex_unlock(&flash_lock);

	return res;
}

TEE_Result esp32s31_flash_write(size_t offs, const void *buf, size_t len)
{
	uint32_t addr = CFG_ESP32S31_FLASH_STORAGE_OFFSET + offs;
	TEE_Result res = check_range(offs, len);
	size_t n = 0;

	if (res)
		return res;

	mutex_lock(&flash_lock);
	for (; len; len -= n, addr += n, buf = (const uint8_t *)buf + n) {
		n = MIN(len, sizeof(flash_buf));
		memcpy(flash_buf, buf, n);
		res = rom_call(ROM_WRITE, addr, n);
		if (res)
			break;
	}
	mutex_unlock(&flash_lock);

	return res;
}

TEE_Result esp32s31_flash_erase(size_t offs, size_t len)
{
	uint32_t addr = CFG_ESP32S31_FLASH_STORAGE_OFFSET + offs;
	TEE_Result res = check_range(offs, len);

	if (res)
		return res;
	if (!IS_ALIGNED(offs, ESP32S31_FLASH_SECTOR_SIZE) ||
	    !IS_ALIGNED(len, ESP32S31_FLASH_SECTOR_SIZE))
		return TEE_ERROR_BAD_PARAMETERS;

	/* One sector per call: interrupts are unmasked in between */
	mutex_lock(&flash_lock);
	for (; len; len -= ESP32S31_FLASH_SECTOR_SIZE,
	     addr += ESP32S31_FLASH_SECTOR_SIZE) {
		res = rom_call(ROM_ERASE, addr, ESP32S31_FLASH_SECTOR_SIZE);
		if (res)
			break;
	}
	mutex_unlock(&flash_lock);

	return res;
}

/* Runs at boot, before the REE can touch the ROM reserve */
static TEE_Result esp32s31_flash_init(void)
{
	TEE_Result res = rom_call(ROM_SNAPSHOT, 0, 0);
	size_t n = 0;

	if (res)
		return res;

	for (n = 0; n < ROM_PTR_COUNT; n++) {
		if (tee_ptr[n] < ROM_START || tee_ptr[n] >= ROM_END) {
			EMSG("ROM flash pointer %#"PRIxVA" = %#"PRIx32,
			     rom_ptr_addr[n], tee_ptr[n]);
			return TEE_ERROR_SECURITY;
		}
	}

	res = rom_call(ROM_READ_ID, 0, 0);
	if (res)
		return res;
	chip.chip_id = rom_req.id;
	IMSG("Storage flash ID %#"PRIx32, chip.chip_id);

	return TEE_SUCCESS;
}

driver_init(esp32s31_flash_init);
