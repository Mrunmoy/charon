// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace stm32f746
{

inline constexpr uint32_t k_sysclk_hz = 216'000'000U;
inline constexpr uint32_t k_apb1_hz = 54'000'000U;
inline constexpr uint32_t k_apb2_hz = 108'000'000U;
inline constexpr uint32_t k_dcache_line_bytes = 32U;

/// @brief Initialize clocks (216 MHz), FPU, MPU (SRAM2 non-cacheable), I/D-Cache, DWT, SysTick,
///        USART3 VCP (115200 8N1), Hardware RNG, and user LEDs.
void board_init() noexcept;

/// @brief Current monotonic uptime in milliseconds (1 kHz SysTick, strictly real-time).
[[nodiscard]] uint64_t systick_ms() noexcept;

/// @brief Current 32-bit DWT cycle counter (216 MHz).
[[nodiscard]] inline uint32_t dwt_cycles() noexcept
{
    return *reinterpret_cast<volatile uint32_t*>(0xE0001004U);
}

/// @brief Busy-wait for @p ms milliseconds using real-time SysTick.
void delay_ms(uint32_t ms) noexcept;

/// @brief Clean Cortex-M7 D-Cache lines covering [addr, addr + len) (32-byte aligned).
/// @return Elapsed DWT cycles spent in cache maintenance.
uint32_t dcache_clean_by_addr(const void* addr, size_t len) noexcept;

/// @brief Invalidate Cortex-M7 D-Cache lines covering [addr, addr + len) (32-byte aligned).
/// @return Elapsed DWT cycles spent in cache maintenance.
uint32_t dcache_invalidate_by_addr(void* addr, size_t len) noexcept;

/// @brief Write raw bytes to USART3 ST-LINK VCP.
void uart_write(const char* data, size_t len) noexcept;

/// @brief Write NUL-terminated string to USART3 ST-LINK VCP.
void uart_puts(const char* s) noexcept;

/// @brief Printf-style formatted output to USART3 ST-LINK VCP (zero heap, static stack buffer).
void uart_printf(const char* fmt, ...) noexcept __attribute__((format(printf, 1, 2)));

/// @brief Fill @p out with cryptographically random bytes from STM32F746 hardware RNG.
[[nodiscard]] bool rng_fill(std::span<uint8_t> out) noexcept;

/// @brief Control NUCLEO-F746ZG user LEDs (0=Green PB0, 1=Blue PB7, 2=Red PB14).
void led_set(uint8_t idx, bool on) noexcept;

/// @brief Measure peak stack usage in bytes by scanning untouched stack canaries.
[[nodiscard]] uint32_t stack_hwm_bytes() noexcept;

/// @brief Total configured stack size in bytes.
[[nodiscard]] uint32_t stack_total_bytes() noexcept;

/// @brief Count of trapped _sbrk dynamic heap allocation attempts (must remain 0).
[[nodiscard]] uint32_t heap_alloc_count() noexcept;

} // namespace stm32f746
