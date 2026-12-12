// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "stm32f7_eth_driver.hpp"

#include "board_stm32f746.hpp"

#include <cstring>

namespace stm32f746
{

namespace
{

constexpr uint32_t k_rx_desc_count = 8U;
constexpr uint32_t k_tx_desc_count = 4U;
constexpr uint32_t k_dma_buf_size = 1536U; // Multiple of 32 bytes for Cortex-M7 D-Cache lines.

// Standard 4-word STM32F7 ETH DMA descriptor padded to 32 bytes.
// Placed in .dma_nc (SRAM2, MPU Normal Non-Cacheable).
struct alignas(32) eth_dma_desc
{
    volatile uint32_t status;
    volatile uint32_t ctrl;
    uint32_t buf1_addr;
    uint32_t buf2_next_addr;
    uint32_t reserved[4];
};

static_assert(sizeof(eth_dma_desc) == 32U);

#ifdef __ZEPHYR__
#define CHARON_DMA_NC_ATTR __attribute__((section(".nocache"), aligned(32)))
#define CHARON_DMA_BUF_ATTR __attribute__((aligned(32)))
#else
#define CHARON_DMA_NC_ATTR __attribute__((section(".dma_nc"), aligned(32)))
#define CHARON_DMA_BUF_ATTR __attribute__((section(".dma_buf"), aligned(32)))
#endif

CHARON_DMA_NC_ATTR eth_dma_desc g_rx_descs[k_rx_desc_count];
CHARON_DMA_NC_ATTR eth_dma_desc g_tx_descs[k_tx_desc_count];

// Cacheable SRAM1 DMA packet buffers (32-byte aligned, explicit D-Cache clean/invalidate).
CHARON_DMA_BUF_ATTR uint8_t g_rx_bufs[k_rx_desc_count][k_dma_buf_size];
CHARON_DMA_BUF_ATTR uint8_t g_tx_bufs[k_tx_desc_count][k_dma_buf_size];

inline volatile uint32_t& reg32(const uint32_t addr) noexcept
{
    return *reinterpret_cast<volatile uint32_t*>(addr);
}

inline void dsb() noexcept
{
    asm volatile("dsb 0xF" ::: "memory");
}

// Peripheral bases
constexpr uint32_t k_rcc_base = 0x40023800U;
constexpr uint32_t k_syscfg_base = 0x40013800U;
constexpr uint32_t k_gpioa_base = 0x40020000U;
constexpr uint32_t k_gpiob_base = 0x40020400U;
constexpr uint32_t k_gpioc_base = 0x40020800U;
constexpr uint32_t k_gpiog_base = 0x40021800U;
constexpr uint32_t k_eth_base = 0x40028000U;

// RCC
constexpr uint32_t k_rcc_ahb1rstr = k_rcc_base + 0x10U;
constexpr uint32_t k_rcc_ahb1enr = k_rcc_base + 0x30U;
constexpr uint32_t k_rcc_apb2enr = k_rcc_base + 0x44U;

// SYSCFG
constexpr uint32_t k_syscfg_pmc = k_syscfg_base + 0x04U;

// ETH MAC registers
constexpr uint32_t k_eth_maccr = k_eth_base + 0x0000U;
constexpr uint32_t k_eth_macffr = k_eth_base + 0x0004U;
constexpr uint32_t k_eth_macmiiar = k_eth_base + 0x0010U;
constexpr uint32_t k_eth_macmiidr = k_eth_base + 0x0014U;
constexpr uint32_t k_eth_macfcr = k_eth_base + 0x0018U;
constexpr uint32_t k_eth_maca0hr = k_eth_base + 0x0040U;
constexpr uint32_t k_eth_maca0lr = k_eth_base + 0x0044U;

// ETH DMA registers
constexpr uint32_t k_eth_dmabmr = k_eth_base + 0x1000U;
constexpr uint32_t k_eth_dmatpdr = k_eth_base + 0x1004U;
constexpr uint32_t k_eth_dmarpdr = k_eth_base + 0x1008U;
constexpr uint32_t k_eth_dmardlar = k_eth_base + 0x100CU;
constexpr uint32_t k_eth_dmatdlar = k_eth_base + 0x1010U;
constexpr uint32_t k_eth_dmasr = k_eth_base + 0x1014U;
constexpr uint32_t k_eth_dmaomr = k_eth_base + 0x1018U;
constexpr uint32_t k_eth_dmaier = k_eth_base + 0x101CU;

// Descriptor bit definitions
constexpr uint32_t k_rdes0_own = 0x80000000U;
constexpr uint32_t k_rdes0_es = (1U << 15U);
constexpr uint32_t k_rdes0_fs = (1U << 9U);
constexpr uint32_t k_rdes0_ls = (1U << 8U);
constexpr uint32_t k_rdes1_rch = (1U << 14U);

constexpr uint32_t k_tdes0_own = 0x80000000U;
constexpr uint32_t k_tdes0_ls = (1U << 29U);
constexpr uint32_t k_tdes0_fs = (1U << 28U);
constexpr uint32_t k_tdes0_tch = (1U << 20U);

// LAN8742A PHY registers
constexpr uint8_t k_phy_bmcr = 0U;
constexpr uint8_t k_phy_bsr = 1U;
constexpr uint8_t k_phy_id1 = 2U;
constexpr uint8_t k_phy_id2 = 3U;
constexpr uint8_t k_phy_sr = 31U;

void configure_gpio_af11(const uint32_t gpio_base, const uint32_t pin) noexcept
{
    const uint32_t moder = gpio_base + 0x00U;
    const uint32_t otyper = gpio_base + 0x04U;
    const uint32_t ospeedr = gpio_base + 0x08U;
    const uint32_t pupdr = gpio_base + 0x0CU;
    const uint32_t afr = gpio_base + ((pin < 8U) ? 0x20U : 0x24U);
    const uint32_t afr_shift = (pin & 7U) * 4U;

    reg32(moder) = (reg32(moder) & ~(3U << (pin * 2U))) | (2U << (pin * 2U)); // AF
    reg32(otyper) &= ~(1U << pin);                                             // Push-pull
    reg32(ospeedr) |= (3U << (pin * 2U));                                      // Very High Speed
    reg32(pupdr) &= ~(3U << (pin * 2U));                                       // No pull
    reg32(afr) = (reg32(afr) & ~(0xFU << afr_shift)) | (11U << afr_shift);     // AF11 (ETH)
}

} // namespace

stm32f7_eth_driver::stm32f7_eth_driver(const std::array<uint8_t, 6U> mac) noexcept
    : m_mac(mac)
{
}

void stm32f7_eth_driver::init_rmii_gpio() noexcept
{
    // Enable GPIOA, GPIOB, GPIOC, GPIOG clocks.
    reg32(k_rcc_ahb1enr) |= (1U << 0U) | (1U << 1U) | (1U << 2U) | (1U << 6U);
    const uint32_t gpio_rb = reg32(k_rcc_ahb1enr);
    (void)gpio_rb;

    // NUCLEO-F746ZG RMII pinout (UM1974):
    // PA1: RMII_REF_CLK, PA2: RMII_MDIO, PA7: RMII_CRS_DV
    configure_gpio_af11(k_gpioa_base, 1U);
    configure_gpio_af11(k_gpioa_base, 2U);
    configure_gpio_af11(k_gpioa_base, 7U);

    // PB13: RMII_TXD1 (NUCLEO-F746ZG uses PB13, NOT PG14!)
    configure_gpio_af11(k_gpiob_base, 13U);

    // PC1: RMII_MDC, PC4: RMII_RXD0, PC5: RMII_RXD1
    configure_gpio_af11(k_gpioc_base, 1U);
    configure_gpio_af11(k_gpioc_base, 4U);
    configure_gpio_af11(k_gpioc_base, 5U);

    // PG11: RMII_TX_EN, PG13: RMII_TXD0
    configure_gpio_af11(k_gpiog_base, 11U);
    configure_gpio_af11(k_gpiog_base, 13U);
}

void stm32f7_eth_driver::init_descriptors() noexcept
{
    for (uint32_t i = 0U; i < k_rx_desc_count; ++i)
    {
        (void)dcache_invalidate_by_addr(g_rx_bufs[i], k_dma_buf_size);
        g_rx_descs[i].status = k_rdes0_own;
        g_rx_descs[i].ctrl = k_rdes1_rch | k_dma_buf_size;
        g_rx_descs[i].buf1_addr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(g_rx_bufs[i]));
        g_rx_descs[i].buf2_next_addr = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(&g_rx_descs[(i + 1U) % k_rx_desc_count]));
    }
    for (uint32_t i = 0U; i < k_tx_desc_count; ++i)
    {
        g_tx_descs[i].status = k_tdes0_tch;
        g_tx_descs[i].ctrl = 0U;
        g_tx_descs[i].buf1_addr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(g_tx_bufs[i]));
        g_tx_descs[i].buf2_next_addr = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(&g_tx_descs[(i + 1U) % k_tx_desc_count]));
    }
    m_rx_idx = 0U;
    m_tx_idx = 0U;
    dsb();
}

bool stm32f7_eth_driver::phy_read(const uint8_t reg, uint16_t& out) noexcept
{
    uint32_t tries = 0U;
    while ((reg32(k_eth_macmiiar) & 1U) != 0U)
    {
        if (++tries > 100000U)
        {
            return false;
        }
    }
    // CR = 0b100 (HCLK 150-216 MHz / 102 -> ~2.12 MHz MDC), MW = 0 (Read), MB = 1 (Busy).
    reg32(k_eth_macmiiar) = (static_cast<uint32_t>(m_phy_addr) << 11U) |
                            (static_cast<uint32_t>(reg) << 6U) | (4U << 2U) | 1U;
    tries = 0U;
    while ((reg32(k_eth_macmiiar) & 1U) != 0U)
    {
        if (++tries > 100000U)
        {
            return false;
        }
    }
    out = static_cast<uint16_t>(reg32(k_eth_macmiidr) & 0xFFFFU);
    return true;
}

bool stm32f7_eth_driver::phy_write(const uint8_t reg, const uint16_t val) noexcept
{
    uint32_t tries = 0U;
    while ((reg32(k_eth_macmiiar) & 1U) != 0U)
    {
        if (++tries > 100000U)
        {
            return false;
        }
    }
    reg32(k_eth_macmiidr) = val;
    // CR = 0b100 (HCLK/102), MW = 1 (Write), MB = 1 (Busy).
    reg32(k_eth_macmiiar) = (static_cast<uint32_t>(m_phy_addr) << 11U) |
                            (static_cast<uint32_t>(reg) << 6U) | (4U << 2U) | (1U << 1U) | 1U;
    tries = 0U;
    while ((reg32(k_eth_macmiiar) & 1U) != 0U)
    {
        if (++tries > 100000U)
        {
            return false;
        }
    }
    return true;
}

void stm32f7_eth_driver::apply_mac_speed_duplex(const bool speed_100m,
                                                const bool full_duplex) noexcept
{
    uint32_t cr = reg32(k_eth_maccr);
    if (speed_100m)
    {
        cr |= (1U << 14U); // FES = 100M
    }
    else
    {
        cr &= ~(1U << 14U); // FES = 10M
    }
    if (full_duplex)
    {
        cr |= (1U << 11U); // DM = Full Duplex
    }
    else
    {
        cr &= ~(1U << 11U); // DM = Half Duplex
    }
    reg32(k_eth_maccr) = cr;
    dsb();
}

bool stm32f7_eth_driver::init() noexcept
{
    init_rmii_gpio();

    // Select RMII mode in SYSCFG BEFORE resetting ETH MAC.
    reg32(k_rcc_apb2enr) |= (1U << 14U); // SYSCFGEN
    const uint32_t syscfg_rb = reg32(k_rcc_apb2enr);
    (void)syscfg_rb;
    reg32(k_syscfg_pmc) |= (1U << 23U); // MII_RMII_SEL = RMII

    // Enable ETH MAC, TX, RX clocks and pulse MAC reset so RMII is latched.
    reg32(k_rcc_ahb1enr) |= (1U << 25U) | (1U << 26U) | (1U << 27U);
    const uint32_t eth_rb = reg32(k_rcc_ahb1enr);
    (void)eth_rb;
    reg32(k_rcc_ahb1rstr) |= (1U << 25U);
    delay_ms(2U);
    reg32(k_rcc_ahb1rstr) &= ~(1U << 25U);
    delay_ms(2U);

    // Software reset ETH DMA (requires 50 MHz RMII_REF_CLK from LAN8742A).
    reg32(k_eth_dmabmr) |= 1U;
    const uint64_t reset_start = systick_ms();
    while ((reg32(k_eth_dmabmr) & 1U) != 0U)
    {
        if ((systick_ms() - reset_start) > 200U)
        {
            return false;
        }
    }

    // Verify LAN8742A PHY at MDIO address 0 (PHYID1=0x0007, PHYID2=0xC13x).
    uint16_t id1 = 0U;
    uint16_t id2 = 0U;
    if (!phy_read(k_phy_id1, id1) || !phy_read(k_phy_id2, id2))
    {
        return false;
    }
    m_stats.phy_id1 = id1;
    m_stats.phy_id2 = id2;
    if (id1 != 0x0007U || (id2 & 0xFFF0U) != 0xC130U)
    {
        return false;
    }

    // Program MAC address 0.
    reg32(k_eth_maca0lr) = static_cast<uint32_t>(m_mac[0]) |
                           (static_cast<uint32_t>(m_mac[1]) << 8U) |
                           (static_cast<uint32_t>(m_mac[2]) << 16U) |
                           (static_cast<uint32_t>(m_mac[3]) << 24U);
    reg32(k_eth_maca0hr) = (1U << 31U) | static_cast<uint32_t>(m_mac[4]) |
                           (static_cast<uint32_t>(m_mac[5]) << 8U);

    // MACCR: 100M Full Duplex default, Auto Pad/CRC Stripping, IPCO=0 (software checksums in Charon).
    reg32(k_eth_maccr) = (1U << 14U) | (1U << 11U) | (1U << 7U);

    // MACFFR: Pass All Multicast (PM=1, required for IPv6 NDP/SLAAC solicited-node multicast).
    reg32(k_eth_macffr) = (1U << 4U);
    reg32(k_eth_macfcr) = 0U;

    // Initialize chained DMA descriptors in non-cacheable SRAM2.
    init_descriptors();

    // DMABMR: AAB=1, USP=1, RDP=32, FB=1, PBL=32, standard 4-word descriptors (EDF=0).
    reg32(k_eth_dmabmr) = (1U << 25U) | (1U << 23U) | (32U << 17U) | (1U << 16U) | (32U << 8U);
    reg32(k_eth_dmardlar) = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(g_rx_descs));
    reg32(k_eth_dmatdlar) = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(g_tx_descs));
    reg32(k_eth_dmaier) = 0U; // Pure deterministic polling

    // DMAOMR: RSF=1 (RX store-and-forward), TSF=1 (TX store-and-forward), OSF=1.
    reg32(k_eth_dmaomr) = (1U << 25U) | (1U << 21U) | (1U << 2U);
    dsb();

    // Start DMA RX/TX and MAC RX/TX.
    reg32(k_eth_dmaomr) |= (1U << 13U) | (1U << 1U); // ST | SR
    reg32(k_eth_maccr) |= (1U << 3U) | (1U << 2U);   // TE | RE
    dsb();

    // Initial PHY poll.
    (void)poll_phy();
    return true;
}

bool stm32f7_eth_driver::poll_phy() noexcept
{
    uint16_t bsr = 0U;
    // BSR link bit (bit 2) is latched low; read twice for current live status.
    if (!phy_read(k_phy_bsr, bsr) || !phy_read(k_phy_bsr, bsr))
    {
        return false;
    }
    const bool now_up = ((bsr & (1U << 2U)) != 0U);
    if (now_up == m_link_up)
    {
        return false;
    }

    m_link_up = now_up;
    led_set(0U, m_link_up); // Green LED mirrors Ethernet link state.

    if (m_link_up)
    {
        uint16_t physr = 0U;
        bool speed_100 = true;
        bool full_dup = true;
        if (phy_read(k_phy_sr, physr))
        {
            const uint16_t hcd = static_cast<uint16_t>((physr >> 2U) & 0x7U);
            // LAN8742A PHYSR[4:2]: 001=10H, 101=10F, 010=100H, 110=100F
            speed_100 = (hcd == 2U || hcd == 6U);
            full_dup = (hcd == 5U || hcd == 6U);
        }
        m_stats.speed_mbps = speed_100 ? 100U : 10U;
        m_stats.full_duplex = full_dup;
        apply_mac_speed_duplex(speed_100, full_dup);

        if (m_had_link_once && m_link_down_since_ms != 0U)
        {
            m_stats.last_link_recovery_ms =
                static_cast<uint32_t>(systick_ms() - m_link_down_since_ms);
            m_link_down_since_ms = 0U;
        }
        m_had_link_once = true;
    }
    else
    {
        m_stats.speed_mbps = 0U;
        m_stats.full_duplex = false;
        if (m_had_link_once)
        {
            ++m_stats.link_drops;
            m_link_down_since_ms = systick_ms();
        }
    }
    return true;
}

void stm32f7_eth_driver::phy_link_bounce() noexcept
{
    // Power down LAN8742A via BMCR bit 11 for 500 ms, then re-enable auto-negotiation.
    (void)phy_write(k_phy_bmcr, 0x0800U);
    if (m_link_up)
    {
        m_link_up = false;
        led_set(0U, false);
        ++m_stats.link_drops;
        m_link_down_since_ms = systick_ms();
    }
    delay_ms(500U);
    (void)phy_write(k_phy_bmcr, 0x1200U); // Auto-Neg Enable + Restart Auto-Neg
}

charon::core::error stm32f7_eth_driver::send_frame(const std::span<const uint8_t> frame) noexcept
{
    if (!m_link_up)
    {
        return charon::core::error::link_down;
    }
    if (frame.empty() || frame.size() > 1518U)
    {
        return charon::core::error::invalid_length;
    }

    eth_dma_desc& desc = g_tx_descs[m_tx_idx];
    const uint32_t status = desc.status;
    if ((status & k_tdes0_own) != 0U)
    {
        ++m_stats.tx_busy;
        // Kick DMA TX poll in case it stalled.
        reg32(k_eth_dmatpdr) = 0U;
        return charon::core::error::would_block;
    }
    if ((status & k_tdes0_tch) == 0U)
    {
        ++m_stats.dma_ownership_errors;
    }

    uint8_t* const tx_buf = g_tx_bufs[m_tx_idx];
    std::memcpy(tx_buf, frame.data(), frame.size());
    size_t tx_len = frame.size();
    if (tx_len < 60U)
    {
        std::memset(tx_buf + tx_len, 0, 60U - tx_len);
        tx_len = 60U;
    }

    // Explicit D-Cache clean on cacheable SRAM1 TX buffer before handing to ETH DMA.
    const uint32_t clean_cyc = dcache_clean_by_addr(tx_buf, tx_len);
    m_stats.cache_maint_cycles_total += clean_cyc;
    ++m_stats.cache_maint_ops;

    desc.ctrl = static_cast<uint32_t>(tx_len & 0x1FFFU);
    dsb();
    desc.status = k_tdes0_own | k_tdes0_ls | k_tdes0_fs | k_tdes0_tch;
    dsb();

    // Clear TBUS if set and trigger DMA TX poll demand.
    if ((reg32(k_eth_dmasr) & (1U << 2U)) != 0U)
    {
        reg32(k_eth_dmasr) = (1U << 2U);
    }
    reg32(k_eth_dmatpdr) = 0U;

    m_tx_idx = (m_tx_idx + 1U) % k_tx_desc_count;
    ++m_stats.tx_frames;
    m_stats.tx_bytes += frame.size();
    return charon::core::error::ok;
}

charon::core::result<size_t> stm32f7_eth_driver::recv_frame(const std::span<uint8_t> dst) noexcept
{
    eth_dma_desc& desc = g_rx_descs[m_rx_idx];
    const uint32_t status = desc.status;
    if ((status & k_rdes0_own) != 0U)
    {
        // Resume RX DMA if receive buffer unavailable (RBUS) occurred.
        if ((reg32(k_eth_dmasr) & (1U << 7U)) != 0U)
        {
            reg32(k_eth_dmasr) = (1U << 7U);
            reg32(k_eth_dmarpdr) = 0U;
        }
        return charon::core::error::would_block;
    }

    const uint32_t rx_t0 = dwt_cycles();
    if ((desc.ctrl & k_rdes1_rch) == 0U)
    {
        ++m_stats.dma_ownership_errors;
    }

    uint8_t* const rx_buf = g_rx_bufs[m_rx_idx];
    const bool valid_single =
        ((status & k_rdes0_fs) != 0U) && ((status & k_rdes0_ls) != 0U) && ((status & k_rdes0_es) == 0U);
    uint32_t fl = (status >> 16U) & 0x3FFFU;
    // Strip 4-byte Ethernet FCS when present.
    if (fl >= 4U)
    {
        fl -= 4U;
    }

    charon::core::result<size_t> res = charon::core::error::would_block;
    if (valid_single && fl >= 14U && fl <= k_dma_buf_size && fl <= dst.size())
    {
        // Explicit D-Cache invalidate on cacheable SRAM1 RX buffer after DMA write, before CPU read.
        const uint32_t inv_cyc = dcache_invalidate_by_addr(rx_buf, fl);
        m_stats.cache_maint_cycles_total += inv_cyc;
        ++m_stats.cache_maint_ops;

        std::memcpy(dst.data(), rx_buf, fl);
        ++m_stats.rx_frames;
        m_stats.rx_bytes += fl;
        res = static_cast<size_t>(fl);
    }
    else
    {
        ++m_stats.rx_drops;
        res = charon::core::error::malformed_packet;
    }

    // Re-invalidate entire RX buffer before returning descriptor ownership to ETH DMA.
    const uint32_t pre_inv_cyc = dcache_invalidate_by_addr(rx_buf, k_dma_buf_size);
    m_stats.cache_maint_cycles_total += pre_inv_cyc;
    ++m_stats.cache_maint_ops;

    desc.ctrl = k_rdes1_rch | k_dma_buf_size;
    dsb();
    desc.status = k_rdes0_own;
    dsb();

    m_rx_idx = (m_rx_idx + 1U) % k_rx_desc_count;
    if ((reg32(k_eth_dmasr) & (1U << 7U)) != 0U)
    {
        reg32(k_eth_dmasr) = (1U << 7U);
        reg32(k_eth_dmarpdr) = 0U;
    }

    m_stats.dma_rx_cycles_total += (dwt_cycles() - rx_t0);
    ++m_stats.dma_rx_ops;
    return res;
}

} // namespace stm32f746
