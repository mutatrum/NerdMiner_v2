// One-shot ESP32-S3 SHA peripheral characterization (dev tool).
// Build with -D NERD_SHA_PROBE; minerWorkerHw then runs nerd_sha_probe() once at start
// and prints engine latency, MMIO costs, TEXT/H latching behaviour and loop timings.
// The pipelined HW loop in mining.cpp is derived from these measurements.
#include <Arduino.h>

#if defined(NERD_SHA_PROBE) && defined(CONFIG_IDF_TARGET_ESP32S3)

#include <soc/hwcrypto_reg.h>
#include <soc/gdma_reg.h>
#include <soc/gdma_struct.h>
#include <soc/lldesc.h>
#include <esp_private/gdma.h>
#include <hal/gdma_ll.h>
#include <esp_crypto_shared_gdma.h>
#include <sha/sha_dma.h>
#include <hal/sha_hal.h>

static inline void nerd_sha_mem_barrier()
{
  asm volatile("memw" ::: "memory");
}

static inline void nerd_sha_hal_wait_idle()
{
  while (REG_READ(SHA_BUSY_REG))
  {
  }
}
// One-shot SHA peripheral characterization: engine latency, MMIO costs, register
// latching behaviour, and a pipelined loop variant checked against the current loop.
static inline uint32_t nerd_ccount()
{
  uint32_t c;
  asm volatile("rsr.ccount %0" : "=a"(c));
  return c;
}

static const uint32_t kProbeMid[8] = {
  0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u,
  0x0F1E2D3Cu, 0x4B5A6978u, 0x8796A5B4u, 0xC3D2E1F0u };
static const uint32_t kProbeBlk[16] = {
  0xDEADBEEFu, 0xCAFEBABEu, 0x01234567u, 0x00000000u, 0x00000080u, 0, 0, 0,
  0, 0, 0, 0, 0, 0, 0, 0x80020000u };

static inline uint32_t probe_wait()
{
  uint32_t n = 0;
  while (REG_READ(SHA_BUSY_REG)) n++;
  return n;
}

static inline void probe_load()
{
  volatile uint32_t *T = (volatile uint32_t *)SHA_TEXT_BASE;
  volatile uint32_t *H = (volatile uint32_t *)SHA_H_BASE;
  for (int i = 0; i < 8; i++) H[i] = kProbeMid[i];
  for (int i = 0; i < 16; i++) T[i] = kProbeBlk[i];
}

// variant 0: current production loop. variant 1: prewrite constant/next-nonce TEXT
// words while the engine is busy (only valid if TEXT is latched at start).
template <int variant>
static IRAM_ATTR __attribute__((optimize("O3"), noinline))
uint32_t probe_loop(uint32_t count, uint32_t *cycles_out)
{
  uint32_t *T = (uint32_t *)(SHA_TEXT_BASE);
  uint32_t *H = (uint32_t *)(SHA_H_BASE);
  const uint32_t m0 = kProbeMid[0], m1 = kProbeMid[1], m2 = kProbeMid[2], m3 = kProbeMid[3];
  const uint32_t m4 = kProbeMid[4], m5 = kProbeMid[5], m6 = kProbeMid[6], m7 = kProbeMid[7];
  const uint32_t w0 = kProbeBlk[0], w1 = kProbeBlk[1], w2 = kProbeBlk[2];
  uint32_t chk = 0;
  for (int i = 9; i < 15; i++) T[i] = 0;
  if (variant == 1)
  {
    T[0] = w0; T[1] = w1; T[2] = w2; T[3] = 0; T[4] = 0x80u;
    T[5] = 0; T[6] = 0; T[7] = 0; T[8] = 0; T[15] = 0x80020000u;
  }
  nerd_sha_mem_barrier();
  uint32_t t0 = nerd_ccount();
  for (uint32_t n = 0; n < count; ++n)
  {
    H[0] = m0; H[1] = m1; H[2] = m2; H[3] = m3;
    H[4] = m4; H[5] = m5; H[6] = m6; H[7] = m7;
    if (variant == 0)
    {
      T[0] = w0; T[1] = w1; T[2] = w2; T[3] = n; T[4] = 0x80u;
      T[5] = 0; T[6] = 0; T[7] = 0; T[8] = 0; T[15] = 0x80020000u;
    }
    nerd_sha_mem_barrier();
    REG_WRITE(SHA_CONTINUE_REG, 1);
    asm volatile("" ::: "memory");
    if (variant == 1)
    {
      T[8] = 0x80u; T[15] = 0x00010000u;
    }
    nerd_sha_hal_wait_idle();
    asm volatile("" ::: "memory");
    uint32_t h0 = H[0], h1 = H[1], h2 = H[2], h3 = H[3];
    uint32_t h4 = H[4], h5 = H[5], h6 = H[6], h7 = H[7];
    T[0] = h0; T[1] = h1; T[2] = h2; T[3] = h3;
    T[4] = h4; T[5] = h5; T[6] = h6; T[7] = h7;
    if (variant == 0)
    {
      T[8] = 0x80u; T[15] = 0x00010000u;
    }
    nerd_sha_mem_barrier();
    REG_WRITE(SHA_START_REG, 1);
    asm volatile("" ::: "memory");
    if (variant == 1)
    {
      T[0] = w0; T[1] = w1; T[2] = w2; T[3] = n + 1; T[4] = 0x80u;
      T[5] = 0; T[6] = 0; T[7] = 0; T[8] = 0; T[15] = 0x80020000u;
    }
    nerd_sha_hal_wait_idle();
    asm volatile("" ::: "memory");
    uint32_t last = H[7];
    chk = ((chk << 5) | (chk >> 27)) ^ last;
  }
  *cycles_out = nerd_ccount() - t0;
  return chk;
}

template <bool kNeedBnum, bool kNeedFullText>
static __attribute__((optimize("O3"), noinline))
uint32_t probe_loop_dma(uint32_t count, uint32_t *dma_blk2, uint32_t out_link_reg,
                        uint32_t link_start_val, uint32_t *cycles_out)
{
  uint32_t *Tn = (uint32_t *)(SHA_TEXT_BASE);
  uint32_t *Hn = (uint32_t *)(SHA_H_BASE);
  const uint32_t m0 = kProbeMid[0], m1 = kProbeMid[1], m2 = kProbeMid[2], m3 = kProbeMid[3];
  const uint32_t m4 = kProbeMid[4], m5 = kProbeMid[5], m6 = kProbeMid[6], m7 = kProbeMid[7];
  const uint32_t w0 = kProbeBlk[0], w1 = kProbeBlk[1], w2 = kProbeBlk[2];
  uint32_t chk = 0;

  Tn[0] = w0; Tn[1] = w1; Tn[2] = w2; Tn[3] = 0; Tn[4] = 0x80u;
  for (int i = 5; i < 15; i++) Tn[i] = 0;
  Tn[15] = 0x80020000u;
  REG_WRITE(SHA_BLOCK_NUM_REG, 1);
  nerd_sha_mem_barrier();

  uint32_t t0 = nerd_ccount();
  for (uint32_t n = 0; n < count; ++n)
  {
    Hn[0] = m0; Hn[1] = m1; Hn[2] = m2; Hn[3] = m3;
    Hn[4] = m4; Hn[5] = m5; Hn[6] = m6; Hn[7] = m7;
    nerd_sha_mem_barrier();
    REG_WRITE(SHA_CONTINUE_REG, 1);
    asm volatile("" ::: "memory");
    if (kNeedBnum) REG_WRITE(SHA_BLOCK_NUM_REG, 1);
    nerd_sha_hal_wait_idle();
    asm volatile("" ::: "memory");

    uint32_t a0 = Hn[0], a1 = Hn[1], a2 = Hn[2], a3 = Hn[3];
    uint32_t a4 = Hn[4], a5 = Hn[5], a6 = Hn[6], a7 = Hn[7];
    dma_blk2[0] = a0; dma_blk2[1] = a1; dma_blk2[2] = a2; dma_blk2[3] = a3;
    dma_blk2[4] = a4; dma_blk2[5] = a5; dma_blk2[6] = a6; dma_blk2[7] = a7;
    nerd_sha_mem_barrier();
    REG_WRITE(out_link_reg, link_start_val);
    REG_WRITE(SHA_DMA_START_REG, 1);
    asm volatile("" ::: "memory");

    if (kNeedFullText)
    {
      Tn[0] = w0; Tn[1] = w1; Tn[2] = w2; Tn[3] = n + 1; Tn[4] = 0x80u;
      Tn[5] = 0; Tn[6] = 0; Tn[7] = 0; Tn[8] = 0; Tn[15] = 0x80020000u;
    }
    else
    {
      Tn[3] = n + 1;
    }
    nerd_sha_hal_wait_idle();
    asm volatile("" ::: "memory");

    uint32_t last = Hn[7];
    chk = ((chk << 5) | (chk >> 27)) ^ last;
  }
  *cycles_out = nerd_ccount() - t0;
  return chk;
}

void nerd_sha_probe()
{
  volatile uint32_t *T = (volatile uint32_t *)SHA_TEXT_BASE;
  volatile uint32_t *H = (volatile uint32_t *)SHA_H_BASE;
  const int R = 256;

  esp_sha_acquire_hardware();
  REG_WRITE(SHA_MODE_REG, SHA2_256);

  // Reference result
  probe_load();
  REG_WRITE(SHA_CONTINUE_REG, 1);
  probe_wait();
  uint32_t ref[8];
  for (int i = 0; i < 8; i++) ref[i] = H[i];
  int text_kept = 1;
  for (int i = 0; i < 16; i++) if (T[i] != kProbeBlk[i]) text_kept = 0;

  // Engine latency CONTINUE -> idle, and START -> idle
  uint32_t lat_c = 0, lat_s = 0, polls_c = 0, polls_s = 0;
  for (int r = 0; r < R; r++)
  {
    probe_load();
    uint32_t t0 = nerd_ccount();
    REG_WRITE(SHA_CONTINUE_REG, 1);
    polls_c += probe_wait();
    lat_c += nerd_ccount() - t0;
    t0 = nerd_ccount();
    REG_WRITE(SHA_START_REG, 1);
    polls_s += probe_wait();
    lat_s += nerd_ccount() - t0;
  }

  // MMIO costs
  uint32_t t0 = nerd_ccount();
  for (int r = 0; r < R; r++)
    for (int i = 0; i < 16; i++) T[i] = kProbeBlk[i];
  uint32_t c_wr16_vol = nerd_ccount() - t0;

  uint32_t *Tn = (uint32_t *)SHA_TEXT_BASE;
  t0 = nerd_ccount();
  for (int r = 0; r < R; r++)
  {
    Tn[0] = r; Tn[1] = r; Tn[2] = r; Tn[3] = r; Tn[4] = r; Tn[5] = r; Tn[6] = r; Tn[7] = r;
    Tn[8] = r; Tn[9] = r; Tn[10] = r; Tn[11] = r; Tn[12] = r; Tn[13] = r; Tn[14] = r; Tn[15] = r;
    nerd_sha_mem_barrier();
  }
  uint32_t c_wr16_nv = nerd_ccount() - t0;

  uint32_t sink = 0;
  t0 = nerd_ccount();
  for (int r = 0; r < R; r++)
    for (int i = 0; i < 8; i++) sink += H[i];
  uint32_t c_rd8 = nerd_ccount() - t0;

  t0 = nerd_ccount();
  for (int r = 0; r < R; r++) sink += REG_READ(SHA_BUSY_REG);
  uint32_t c_busy = nerd_ccount() - t0;

  // Is TEXT latched at start? Overwrite TEXT right after CONTINUE.
  probe_load();
  REG_WRITE(SHA_CONTINUE_REG, 1);
  for (int i = 0; i < 16; i++) T[i] = ~kProbeBlk[i];
  probe_wait();
  int m_latched = 1;
  for (int i = 0; i < 8; i++) if (H[i] != ref[i]) m_latched = 0;

  // Is H safe to overwrite during busy?
  probe_load();
  REG_WRITE(SHA_CONTINUE_REG, 1);
  for (int i = 0; i < 8; i++) H[i] = ~kProbeMid[i];
  probe_wait();
  int h_safe = 1;
  for (int i = 0; i < 8; i++) if (H[i] != ref[i]) h_safe = 0;

  // Earliest correct H[7] read without polling (fixed delay)
  int min_delay = -1;
  for (int d = 0; d <= 600; d += 4)
  {
    probe_load();
    nerd_sha_mem_barrier();
    uint32_t s = nerd_ccount();
    REG_WRITE(SHA_CONTINUE_REG, 1);
    while ((uint32_t)(nerd_ccount() - s) < (uint32_t)d) {}
    uint32_t v = H[7];
    probe_wait();
    if (v == ref[7]) { min_delay = d; break; }
  }

  // Full-loop timing and correctness: variant 0 (current) vs variant 1 (pipelined)
  const uint32_t N = 16384;
  uint32_t cyc0 = 0, cyc1 = 0, cyc0b = 0;
  uint32_t chk0 = probe_loop<0>(N, &cyc0);
  uint32_t chk1 = probe_loop<1>(N, &cyc1);
  uint32_t chk0b = probe_loop<0>(N, &cyc0b);

  esp_sha_release_hardware();

  Serial.printf("[PROBE] text_kept=%d m_latched=%d h_safe=%d min_delay=%d sink=%u\n",
                text_kept, m_latched, h_safe, min_delay, sink & 1);
  Serial.printf("[PROBE] lat CONTINUE=%u cyc (polls %u), START=%u cyc (polls %u)\n",
                lat_c / R, polls_c / R, lat_s / R, polls_s / R);
  Serial.printf("[PROBE] 16xTEXT wr volatile=%u cyc, nonvolatile=%u cyc; 8xH rd=%u cyc; BUSY rd=%u cyc\n",
                c_wr16_vol / R, c_wr16_nv / R, c_rd8 / R, c_busy / R);
  Serial.printf("[PROBE] loop v0=%u cyc/hash (%u again), v1=%u cyc/hash; chk0=%08x chk0b=%08x chk1=%08x %s\n",
                cyc0 / N, cyc0b / N, cyc1 / N, chk0, chk0b, chk1,
                (chk0 == chk1 && chk0 == chk0b) ? "MATCH" : "MISMATCH");

  // ===== DMA PROBE (Block 2 via shared crypto GDMA) =====
  static DRAM_ATTR __attribute__((aligned(16))) uint32_t s_dma_blk2[16];
  static DRAM_ATTR __attribute__((aligned(16))) lldesc_t s_dma_desc;

  memset(s_dma_blk2, 0, sizeof(s_dma_blk2));
  s_dma_blk2[8] = 0x00000080u;
  s_dma_blk2[15] = 0x00010000u;

  memset(&s_dma_desc, 0, sizeof(s_dma_desc));
  s_dma_desc.size = 64;
  s_dma_desc.length = 64;
  s_dma_desc.eof = 1;
  s_dma_desc.owner = 1;
  s_dma_desc.buf = (volatile uint8_t *)s_dma_blk2;
  s_dma_desc.empty = 0;

  esp_sha_acquire_hardware();
  REG_WRITE(SHA_MODE_REG, SHA2_256);

  // Reference block 2 via CPU mode for nonce=0
  probe_load();
  REG_WRITE(SHA_CONTINUE_REG, 1);
  probe_wait();
  uint32_t h1[8], ref2[8];
  for (int i = 0; i < 8; i++) h1[i] = H[i];
  for (int i = 0; i < 8; i++) T[i] = h1[i];
  T[8] = 0x80u;
  for (int i = 9; i < 15; i++) T[i] = 0;
  T[15] = 0x00010000u;
  REG_WRITE(SHA_START_REG, 1);
  probe_wait();
  for (int i = 0; i < 8; i++) ref2[i] = H[i];

  // Kick one transfer via IDF's shared crypto GDMA so the channel is allocated & connected to SHA0
  for (int i = 0; i < 8; i++) s_dma_blk2[i] = h1[i];
  nerd_sha_mem_barrier();
  REG_WRITE(SHA_BLOCK_NUM_REG, 1);
  esp_err_t err = esp_crypto_shared_gdma_start(&s_dma_desc, NULL, GDMA_TRIG_PERIPH_SHA);
  if (err != ESP_OK)
  {
    esp_sha_release_hardware();
    Serial.printf("[DMA-PROBE] esp_crypto_shared_gdma_start failed: %d\n", (int)err);
    return;
  }
  REG_WRITE(SHA_DMA_START_REG, 1);
  probe_wait();

  int ch_id = -1;
  for (int c = 0; c < SOC_GDMA_PAIRS_PER_GROUP; ++c)
  {
    if (GDMA.channel[c].out.peri_sel.sel == SOC_GDMA_TRIG_PERIPH_SHA0)
    {
      ch_id = c;
      break;
    }
  }
  if (ch_id < 0)
  {
    esp_sha_release_hardware();
    Serial.println("[DMA-PROBE] could not locate SHA0 GDMA channel");
    return;
  }

  const uint32_t out_link_reg = GDMA_OUT_LINK_CH0_REG + (uint32_t)ch_id * 0xC0u;
  const uint32_t link_start_val = ((uint32_t)&s_dma_desc & 0xFFFFFu) | GDMA_OUTLINK_START_CH0;

  // Save channel config, then disable owner_check/auto_write_back and enable SRAM burst
  uint32_t saved_conf0 = GDMA.channel[ch_id].out.conf0.val;
  gdma_ll_tx_enable_owner_check(&GDMA, ch_id, false);
  gdma_ll_tx_enable_auto_write_back(&GDMA, ch_id, false);
  gdma_ll_tx_enable_data_burst(&GDMA, ch_id, true);
  gdma_ll_tx_enable_descriptor_burst(&GDMA, ch_id, true);

  // Test 1: block 1 via CPU, block 2 via direct-register DMA
  probe_load();
  REG_WRITE(SHA_CONTINUE_REG, 1);
  probe_wait();
  for (int i = 0; i < 8; i++) s_dma_blk2[i] = H[i];
  nerd_sha_mem_barrier();
  REG_WRITE(SHA_BLOCK_NUM_REG, 1);
  REG_WRITE(out_link_reg, link_start_val);
  REG_WRITE(SHA_DMA_START_REG, 1);
  uint32_t dma_polls1 = probe_wait();
  int dma_ok1 = 1;
  for (int i = 0; i < 8; i++) if (H[i] != ref2[i]) dma_ok1 = 0;
  uint32_t bnum_after = REG_READ(SHA_BLOCK_NUM_REG);
  int dma_text_kept = 1;
  for (int i = 0; i < 16; i++) if (T[i] != kProbeBlk[i]) dma_text_kept = 0;

  // Test 2: back-to-back second DMA without gdma_reset (and check if SHA_BLOCK_NUM needed)
  REG_WRITE(out_link_reg, link_start_val);
  REG_WRITE(SHA_DMA_START_REG, 1);
  probe_wait();
  int dma_ok2_nobnum = 1;
  for (int i = 0; i < 8; i++) if (H[i] != ref2[i]) dma_ok2_nobnum = 0;

  REG_WRITE(SHA_BLOCK_NUM_REG, 1);
  REG_WRITE(out_link_reg, link_start_val);
  REG_WRITE(SHA_DMA_START_REG, 1);
  probe_wait();
  int dma_ok2_bnum = 1;
  for (int i = 0; i < 8; i++) if (H[i] != ref2[i]) dma_ok2_bnum = 0;

  // Test 3: DMA latency (R=256)
  uint32_t lat_dma = 0, polls_dma = 0;
  for (int r = 0; r < R; r++)
  {
    uint32_t ts = nerd_ccount();
    if (!dma_ok2_nobnum) REG_WRITE(SHA_BLOCK_NUM_REG, 1);
    REG_WRITE(out_link_reg, link_start_val);
    REG_WRITE(SHA_DMA_START_REG, 1);
    polls_dma += probe_wait();
    lat_dma += nerd_ccount() - ts;
  }

  // Test 4: Full 16,384-nonce hybrid loop (Block 1 CPU, Block 2 DMA)
  uint32_t cyc_dma = 0;
  uint32_t chk_dma = 0;
  if (dma_ok1 && (dma_ok2_nobnum || dma_ok2_bnum))
  {
    if (dma_ok2_nobnum && dma_text_kept)
      chk_dma = probe_loop_dma<false, false>(N, s_dma_blk2, out_link_reg, link_start_val, &cyc_dma);
    else if (dma_ok2_nobnum && !dma_text_kept)
      chk_dma = probe_loop_dma<false, true>(N, s_dma_blk2, out_link_reg, link_start_val, &cyc_dma);
    else if (!dma_ok2_nobnum && dma_text_kept)
      chk_dma = probe_loop_dma<true, false>(N, s_dma_blk2, out_link_reg, link_start_val, &cyc_dma);
    else
      chk_dma = probe_loop_dma<true, true>(N, s_dma_blk2, out_link_reg, link_start_val, &cyc_dma);
  }

  GDMA.channel[ch_id].out.conf0.val = saved_conf0;
  esp_sha_release_hardware();

  Serial.printf("[DMA-PROBE] ch=%d ok1=%d(polls=%u) bnum_after=%u text_kept=%d ok2_nobnum=%d ok2_bnum=%d\n",
                ch_id, dma_ok1, dma_polls1, bnum_after, dma_text_kept, dma_ok2_nobnum, dma_ok2_bnum);
  Serial.printf("[DMA-PROBE] lat DMA_START=%u cyc (polls %u)\n", lat_dma / R, polls_dma / R);
  Serial.printf("[DMA-PROBE] loop dma=%u cyc/hash (vs v1=%u); chk_dma=%08x %s\n",
                cyc_dma / N, cyc1 / N, chk_dma, (chk_dma == chk0) ? "MATCH" : "MISMATCH");
}

#endif // NERD_SHA_PROBE && CONFIG_IDF_TARGET_ESP32S3
