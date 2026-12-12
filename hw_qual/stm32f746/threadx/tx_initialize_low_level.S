@ SPDX-License-Identifier: MIT
@ Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
@
@ Low-level Eclipse ThreadX initialization for STM32F746ZGT6 (Cortex-M7 @ 216 MHz).
@ Wires SysTick_Handler -> _tx_timer_interrupt at 1 kHz and initializes
@ _tx_thread_system_stack_ptr from _estack. PendSV_Handler is provided by
@ ThreadX's ports/cortex_m7/gnu/src/tx_thread_schedule.S.

    .global     _tx_thread_system_stack_ptr
    .global     _tx_initialize_unused_memory
    .global     _tx_timer_interrupt
    .global     _estack
    .global     _ebss
    .global     g_systick_ms

SYSTEM_CLOCK      =   216000000
SYSTICK_CYCLES    =   ((SYSTEM_CLOCK / 1000) - 1)
FLASH_VTOR_BASE   =   0x08000000

    .text
    .align 4
    .syntax unified
    .thumb

    .global  _tx_initialize_low_level
    .thumb_func
_tx_initialize_low_level:
    CPSID   i

    LDR     r0, =_tx_initialize_unused_memory
    LDR     r1, =_ebss
    ADD     r1, r1, #4
    STR     r1, [r0]

    MOV     r0, #0xE000E000
    LDR     r1, =FLASH_VTOR_BASE
    STR     r1, [r0, #0xD08]

    LDR     r0, =_tx_thread_system_stack_ptr
    LDR     r1, =_estack
    STR     r1, [r0]

    @ Configure SysTick for 1 kHz (216 MHz / 1000 - 1 = 215999).
    MOV     r0, #0xE000E000
    LDR     r1, =SYSTICK_CYCLES
    STR     r1, [r0, #0x14]
    MOV     r1, #0
    STR     r1, [r0, #0x18]
    MOV     r1, #0x7
    STR     r1, [r0, #0x10]

    @ System handler priorities: Faults=0, SVCall=0xFF, SysTick=0x40, PendSV=0xFF.
    LDR     r1, =0x00000000
    STR     r1, [r0, #0xD18]
    LDR     r1, =0xFF000000
    STR     r1, [r0, #0xD1C]
    LDR     r1, =0x40FF0000
    STR     r1, [r0, #0xD20]

    BX      lr

    .global  __tx_SysTickHandler
    .global  SysTick_Handler
    .thumb_func
__tx_SysTickHandler:
    .thumb_func
SysTick_Handler:
    PUSH    {r0-r2, lr}
    @ Increment 64-bit g_systick_ms for board/driver timestamps.
    LDR     r0, =g_systick_ms
    LDR     r1, [r0]
    LDR     r2, [r0, #4]
    ADDS    r1, r1, #1
    ADC     r2, r2, #0
    STR     r1, [r0]
    STR     r2, [r0, #4]
    BL      _tx_timer_interrupt
    POP     {r0-r2, lr}
    BX      lr
