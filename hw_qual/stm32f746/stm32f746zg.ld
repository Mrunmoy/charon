/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com> */
/* Linker script for STM32F746ZGT6 (1024 KB Flash, 64 KB DTCM, 240 KB SRAM1, 16 KB SRAM2). */

ENTRY(Reset_Handler)

MEMORY
{
    FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 1024K
    DTCM  (rwx) : ORIGIN = 0x20000000, LENGTH = 64K
    SRAM1 (rwx) : ORIGIN = 0x20010000, LENGTH = 240K
    SRAM2 (rwx) : ORIGIN = 0x2004C000, LENGTH = 16K
}

_stack_size  = 16K;
_estack      = ORIGIN(DTCM) + LENGTH(DTCM);
_stack_start = _estack - _stack_size;

SECTIONS
{
    .isr_vector :
    {
        . = ALIGN(4);
        KEEP(*(.isr_vector))
        . = ALIGN(4);
    } > FLASH

    .text :
    {
        . = ALIGN(4);
        *(.text)
        *(.text*)
        *(.rodata)
        *(.rodata*)
        *(.glue_7)
        *(.glue_7t)
        KEEP(*(.init))
        KEEP(*(.fini))
        . = ALIGN(4);
        _etext = .;
    } > FLASH

    .ARM.extab :
    {
        *(.ARM.extab* .gnu.linkonce.armextab.*)
    } > FLASH

    .ARM :
    {
        __exidx_start = .;
        *(.ARM.exidx*)
        __exidx_end = .;
    } > FLASH

    .preinit_array :
    {
        PROVIDE_HIDDEN(__preinit_array_start = .);
        KEEP(*(.preinit_array*))
        PROVIDE_HIDDEN(__preinit_array_end = .);
    } > FLASH

    .init_array :
    {
        PROVIDE_HIDDEN(__init_array_start = .);
        KEEP(*(SORT(.init_array.*)))
        KEEP(*(.init_array*))
        PROVIDE_HIDDEN(__init_array_end = .);
    } > FLASH

    .fini_array :
    {
        PROVIDE_HIDDEN(__fini_array_start = .);
        KEEP(*(SORT(.fini_array.*)))
        KEEP(*(.fini_array*))
        PROVIDE_HIDDEN(__fini_array_end = .);
    } > FLASH

    _sidata = LOADADDR(.data);

    .data :
    {
        . = ALIGN(4);
        _sdata = .;
        *(.data)
        *(.data*)
        . = ALIGN(4);
        _edata = .;
    } > SRAM1 AT > FLASH

    .bss (NOLOAD) :
    {
        . = ALIGN(4);
        _sbss = .;
        __bss_start__ = _sbss;
        *(.bss)
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
        __bss_end__ = _ebss;
    } > SRAM1

    .dma_buf (NOLOAD) :
    {
        . = ALIGN(32);
        _sdma_buf = .;
        *(.dma_buf)
        *(.dma_buf*)
        . = ALIGN(32);
        _edma_buf = .;
    } > SRAM1

    .dtcm_bss (NOLOAD) :
    {
        . = ALIGN(8);
        _sdtcm_bss = .;
        *(.dtcm_bss)
        *(.dtcm_bss*)
        . = ALIGN(8);
        _edtcm_bss = .;
    } > DTCM

    ASSERT(_edtcm_bss <= _stack_start, "DTCM overflow: .dtcm_bss collides with 16 KB stack!")

    .dma_nc (NOLOAD) :
    {
        . = ALIGN(32);
        _sdma_nc = .;
        *(.dma_nc)
        *(.dma_nc*)
        . = ALIGN(32);
        _edma_nc = .;
    } > SRAM2

    /* Provide end symbol for newlib _sbrk (which traps all dynamic allocations). */
    _end = _edma_buf;
    PROVIDE(end = _end);
}
