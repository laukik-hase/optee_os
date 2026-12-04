/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2026 Espressif Systems (Shanghai) Co. Ltd.
 */

#include <asm.S>
#include <riscv.h>

/*
 * void esp32s31_flash_bare_call(void (*fn)(void *arg), void *arg,
 *				  vaddr_t stack_top)
 *
 * Calls fn(arg) with translation off and sp at stack_top. The caller
 * masks interrupts; fn, arg and the stack must be identity mapped.
 */
FUNC esp32s31_flash_bare_call , :
	addi	sp, sp, -(RISCV_XLEN_BYTES * 4)
	STR	ra, REGOFF(0)(sp)
	STR	s0, REGOFF(1)(sp)
	STR	s1, REGOFF(2)(sp)
	mv	s0, sp
	csrr	s1, satp
	mv	t0, a0
	mv	a0, a1
	csrw	satp, zero
	sfence.vma
	mv	sp, a2
	jalr	t0
	mv	sp, s0
	csrw	satp, s1
	sfence.vma
	LDR	s1, REGOFF(2)(sp)
	LDR	s0, REGOFF(1)(sp)
	LDR	ra, REGOFF(0)(sp)
	addi	sp, sp, (RISCV_XLEN_BYTES * 4)
	ret
END_FUNC esp32s31_flash_bare_call
