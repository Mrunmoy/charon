# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/*
 * Linker script for Zynq-7000 bare-metal test suites (PYNQ-Z2 / QEMU / Renode)
 * DDR starts at 0x00100000 (first 1 MiB reserved by BootROM/OCM).
 */

ENTRY(_vector_table)

MEMORY
{
    DDR (rwx) : ORIGIN = 0x00100000, LENGTH = 511M
}

SECTIONS
{
    .vectors 0x00100000 :
    {
        KEEP(*(.vectors))
    } > DDR

    .text.boot :
    {
        *(.text.boot)
    } > DDR

    .text :
    {
        . = ALIGN(4);
        *(.text)
        *(.text*)
        *(.glue_7)
        *(.glue_7t)
        KEEP(*(.init))
        KEEP(*(.fini))
        . = ALIGN(4);
        _etext = .;
    } > DDR

    .rodata :
    {
        . = ALIGN(4);
        *(.rodata)
        *(.rodata*)
        . = ALIGN(4);
    } > DDR

    .ARM.extab :
    {
        *(.ARM.extab* .gnu.linkonce.armextab.*)
    } > DDR

    .ARM :
    {
        __exidx_start = .;
        *(.ARM.exidx*)
        __exidx_end = .;
    } > DDR

    .preinit_array :
    {
        PROVIDE_HIDDEN(__preinit_array_start = .);
        KEEP(*(.preinit_array*))
        PROVIDE_HIDDEN(__preinit_array_end = .);
    } > DDR

    .init_array :
    {
        PROVIDE_HIDDEN(__init_array_start = .);
        KEEP(*(SORT(.init_array.*)))
        KEEP(*(.init_array*))
        PROVIDE_HIDDEN(__init_array_end = .);
    } > DDR

    .fini_array :
    {
        PROVIDE_HIDDEN(__fini_array_start = .);
        KEEP(*(SORT(.fini_array.*)))
        KEEP(*(.fini_array*))
        PROVIDE_HIDDEN(__fini_array_end = .);
    } > DDR

    .data :
    {
        . = ALIGN(4);
        _sdata = .;
        *(.data)
        *(.data*)
        . = ALIGN(4);
        _edata = .;
    } > DDR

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
        PROVIDE(end = .);
    } > DDR

    .stacks (NOLOAD) :
    {
        . = ALIGN(8);
        __irq_stack_start = .;
        . += 2K;
        __irq_stack_end = .;

        . = ALIGN(8);
        __svc_stack_start = .;
        . += 2K;
        __svc_stack_end = .;

        . = ALIGN(8);
        __abt_stack_start = .;
        . += 1K;
        __abt_stack_end = .;

        . = ALIGN(8);
        __fiq_stack_start = .;
        . += 1K;
        __fiq_stack_end = .;

        . = ALIGN(8);
        __und_stack_start = .;
        . += 1K;
        __und_stack_end = .;

        . = ALIGN(8);
        __sys_stack_start = .;
        . += 128K;
        __sys_stack_end = .;
    } > DDR

    .mmu_table (NOLOAD) :
    {
        . = ALIGN(16K);
        _mmu_table = .;
        . += 16K;
    } > DDR

    /* Non-cacheable 1 MiB-aligned DMA arena for GEM buffer descriptors. */
    .dma_nc (NOLOAD) : ALIGN(0x100000)
    {
        __dma_nc_start = .;
        *(.dma_nc)
        *(.dma_nc.*)
        . = ALIGN(0x100000);
        __dma_nc_end = .;
    } > DDR
}
