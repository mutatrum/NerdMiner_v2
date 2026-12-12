#if defined(__XTENSA__)

// Hand-tuned Xtensa LX7 (ESP32-S3 / ESP32) double-SHA256 with baked midstate.
// Signature:
//   extern "C" bool nerd_sha256d_baked_be_asm(const uint32_t* digest,
//                                             uint32_t nonce_be,
//                                             const uint32_t* bake,
//                                             uint8_t* doubleHash);
//
// Register allocation (zero spills of SHA-256 state A[0..7]):
//   a2..a9  : SHA-256 state A[0..7]
//   a10     : pointer to nerd_sha256_K[64] (DRAM_ATTR)
//   a11..a15: scratch
//   a1 + 0..60  : W[0..15] circular message schedule (64 bytes)
//   a1 + 64     : saved digest pointer
//   a1 + 68     : saved doubleHash pointer
//   a1 + 72..91 : saved m1, z1, t1, d57_a1, d58_a0 for rounds 57..60 early-exit

    .section .iram1.nerd_sha256_asm,"ax",@progbits
    .align 4
    .literal_position

    .literal .LC_K,          nerd_sha256_K
    .literal .LC_PAD80,      0x80000000
    .literal .LC_S0_80,      0x11002000
    .literal .LC_S0_640,     0x00A00055
    .literal .LC_S1_256,     0x00A00000
    .literal .LC_S0_256,     0x00400022
    .literal .LC_IV0,        0x6A09E667
    .literal .LC_IV1,        0xBB67AE85
    .literal .LC_IV2,        0x3C6EF372
    .literal .LC_IV3,        0xA54FF53A
    .literal .LC_IV4,        0x510E527F
    .literal .LC_IV5,        0x9B05688C
    .literal .LC_IV6,        0x1F83D9AB
    .literal .LC_IV7,        0x5BE0CD19

// Compute S1(reg) into a12, clobbers a13, a14 (input in a13)
.macro CALC_S1_A13
    ssai    17
    src     a12, a13, a13
    ssai    19
    src     a14, a13, a13
    srli    a13, a13, 10
    xor     a12, a12, a14
    xor     a12, a12, a13
.endm

// Compute S0(a13) into a14, clobbers a13, a15
.macro CALC_S0_A13
    ssai    7
    src     a14, a13, a13
    ssai    18
    src     a15, a13, a13
    srli    a13, a13, 3
    xor     a14, a14, a15
    xor     a14, a14, a13
.endm

// Full R16(t): W[t&15] = S1(W[(t-2)&15]) + W[(t-7)&15] + S0(W[(t-15)&15]) + W[t&15]
// Leaves result in a12 and stores to W[t&15]
.macro EXPAND_W t
    l32i    a13, a1, (((\t) - 2) & 15) * 4
    CALC_S1_A13
    l32i    a13, a1, (((\t) - 15) & 15) * 4
    CALC_S0_A13
    l32i    a13, a1, (((\t) - 7) & 15) * 4
    l32i    a15, a1, ((\t) & 15) * 4
    add.n   a12, a12, a14
    add.n   a12, a12, a13
    add.n   a12, a12, a15
    s32i    a12, a1, ((\t) & 15) * 4
.endm

// SHA-256 round with w already in a12
.macro ROUND_W a, b, c, d, e, f, g, h, r
    l32i    a11, a10, (\r) * 4
    add.n   a11, a11, \h
    add.n   a11, a11, a12
    xor     a12, \f, \g
    and     a12, a12, \e
    xor     a12, a12, \g
    add.n   a11, a11, a12
    ssai    6
    src     a12, \e, \e
    ssai    11
    src     a13, \e, \e
    ssai    25
    src     a14, \e, \e
    xor     a12, a12, a13
    xor     a12, a12, a14
    add.n   a11, a11, a12
    add.n   \d, \d, a11
    and     a12, \a, \b
    or      a13, \a, \b
    and     a13, a13, \c
    or      a12, a12, a13
    ssai    2
    src     a13, \a, \a
    ssai    13
    src     a14, \a, \a
    ssai    22
    src     a15, \a, \a
    xor     a13, a13, a14
    xor     a13, a13, a15
    add.n   a12, a12, a13
    add.n   \h, a11, a12
.endm

// SHA-256 round with w == 0
.macro ROUND_0 a, b, c, d, e, f, g, h, r
    l32i    a11, a10, (\r) * 4
    add.n   a11, a11, \h
    xor     a12, \f, \g
    and     a12, a12, \e
    xor     a12, a12, \g
    add.n   a11, a11, a12
    ssai    6
    src     a12, \e, \e
    ssai    11
    src     a13, \e, \e
    ssai    25
    src     a14, \e, \e
    xor     a12, a12, a13
    xor     a12, a12, a14
    add.n   a11, a11, a12
    add.n   \d, \d, a11
    and     a12, \a, \b
    or      a13, \a, \b
    and     a13, a13, \c
    or      a12, a12, a13
    ssai    2
    src     a13, \a, \a
    ssai    13
    src     a14, \a, \a
    ssai    22
    src     a15, \a, \a
    xor     a13, a13, a14
    xor     a13, a13, a15
    add.n   a12, a12, a13
    add.n   \h, a11, a12
.endm

// Full R16 + ROUND
.macro ROUND_R a, b, c, d, e, f, g, h, r
    EXPAND_W \r
    ROUND_W \a, \b, \c, \d, \e, \f, \g, \h, \r
.endm

// Half-round for Pass 2 rounds 57..60 (only computes temp1 into a11)
.macro HALF_T1 e, f, g, h, r
    EXPAND_W \r
    l32i    a11, a10, (\r) * 4
    add.n   a11, a11, \h
    add.n   a11, a11, a12
    xor     a12, \f, \g
    and     a12, a12, \e
    xor     a12, a12, \g
    add.n   a11, a11, a12
    ssai    6
    src     a12, \e, \e
    ssai    11
    src     a13, \e, \e
    ssai    25
    src     a14, \e, \e
    xor     a12, a12, a13
    xor     a12, a12, a14
    add.n   a11, a11, a12
.endm

// Store reg in big-endian byte order to [base + off..off+3]
.macro STORE_BE32 reg, base, off
    extui   a12, \reg, 24, 8
    s8i     a12, \base, (\off) + 0
    extui   a12, \reg, 16, 8
    s8i     a12, \base, (\off) + 1
    extui   a12, \reg, 8, 8
    s8i     a12, \base, (\off) + 2
    s8i     \reg, \base, (\off) + 3
.endm

    .global nerd_sha256d_baked_be_asm
    .type   nerd_sha256d_baked_be_asm, @function
nerd_sha256d_baked_be_asm:
    // 92 bytes locals (0..91) + 48 bytes max Xtensa windowed caller save area = 144 bytes
    entry   a1, 144

    // Save digest (a2) and doubleHash (a5)
    s32i    a2, a1, 64
    s32i    a5, a1, 68

    // Load K table pointer into a10
    l32r    a10, .LC_K

    // Initialize W[0..3] from bake (a4) and nonce_be (a3)
    l32i.n  a11, a4, 12         // bake[3] = W16
    l32i.n  a12, a4, 16         // bake[4] = W17
    l32i.n  a13, a4, 8          // bake[2] = W2
    s32i.n  a11, a1, 0          // W[0] = bake[3]
    s32i.n  a12, a1, 4          // W[1] = bake[4]
    s32i.n  a13, a1, 8          // W[2] = bake[2]
    s32i.n  a3,  a1, 12         // W[3] = nonce_be

    // Baked Round 3:
    //   temp1 = bake[13] + nonce_be
    //   A[0] = bake[5] + temp1
    //   A[4] = temp1 + bake[14]
    l32i.n  a11, a4, 52         // bake[13]
    l32i.n  a12, a4, 56         // bake[14]
    add.n   a11, a11, a3        // temp1 = bake[13] + W[3]

    l32i.n  a2, a4, 20          // bake[5] = A[0]
    l32i.n  a3, a4, 24          // bake[6] = A[1]
    l32i.n  a5, a4, 32          // bake[8] = A[3]
    l32i.n  a7, a4, 40          // bake[10] = A[5]
    l32i.n  a8, a4, 44          // bake[11] = A[6]
    l32i.n  a9, a4, 48          // bake[12] = A[7]
    l32i.n  a4, a4, 28          // bake[7] = A[2] (clobbers bake ptr last)
    add.n   a2, a2, a11         // A[0] += temp1
    add.n   a6, a11, a12        // A[4] = temp1 + bake[14]

    // ===== PASS 1: Rounds 4..15 =====
    l32r    a12, .LC_PAD80      // W4 = 0x80000000
    ROUND_W a6, a7, a8, a9, a2, a3, a4, a5, 4
    ROUND_0 a5, a6, a7, a8, a9, a2, a3, a4, 5
    ROUND_0 a4, a5, a6, a7, a8, a9, a2, a3, 6
    ROUND_0 a3, a4, a5, a6, a7, a8, a9, a2, 7
    ROUND_0 a2, a3, a4, a5, a6, a7, a8, a9, 8
    ROUND_0 a9, a2, a3, a4, a5, a6, a7, a8, 9
    ROUND_0 a8, a9, a2, a3, a4, a5, a6, a7, 10
    ROUND_0 a7, a8, a9, a2, a3, a4, a5, a6, 11
    ROUND_0 a6, a7, a8, a9, a2, a3, a4, a5, 12
    ROUND_0 a5, a6, a7, a8, a9, a2, a3, a4, 13
    ROUND_0 a4, a5, a6, a7, a8, a9, a2, a3, 14
    movi    a12, 640
    ROUND_W a3, a4, a5, a6, a7, a8, a9, a2, 15

    // Rounds 16..17 (pre-baked in W[0], W[1])
    l32i.n  a12, a1, 0
    ROUND_W a2, a3, a4, a5, a6, a7, a8, a9, 16
    l32i.n  a12, a1, 4
    ROUND_W a9, a2, a3, a4, a5, a6, a7, a8, 17

    // Rounds 18..31 (simplified zero/constant schedule)
    // W[2] = S1(W[0]) + S0(W[3]) + W[2]
    l32i.n  a13, a1, 0
    CALC_S1_A13
    l32i.n  a13, a1, 12
    CALC_S0_A13
    l32i.n  a15, a1, 8
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    s32i.n  a12, a1, 8
    ROUND_W a8, a9, a2, a3, a4, a5, a6, a7, 18

    // W[3] = S1(W[1]) + S0(0x80000000) + W[3]
    l32i.n  a13, a1, 4
    CALC_S1_A13
    l32r    a14, .LC_S0_80
    l32i.n  a15, a1, 12
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    s32i.n  a12, a1, 12
    ROUND_W a7, a8, a9, a2, a3, a4, a5, a6, 19

    // W[4] = S1(W[2]) + 0x80000000
    l32i.n  a13, a1, 8
    CALC_S1_A13
    l32r    a14, .LC_PAD80
    add.n   a12, a12, a14
    s32i.n  a12, a1, 16
    ROUND_W a6, a7, a8, a9, a2, a3, a4, a5, 20

    // W[5] = S1(W[3])
    l32i.n  a13, a1, 12
    CALC_S1_A13
    s32i.n  a12, a1, 20
    ROUND_W a5, a6, a7, a8, a9, a2, a3, a4, 21

    // W[6] = S1(W[4]) + 640
    l32i.n  a13, a1, 16
    CALC_S1_A13
    movi    a14, 640
    add.n   a12, a12, a14
    s32i.n  a12, a1, 24
    ROUND_W a4, a5, a6, a7, a8, a9, a2, a3, 22

    // W[7] = S1(W[5]) + W[0]
    l32i.n  a13, a1, 20
    CALC_S1_A13
    l32i.n  a14, a1, 0
    add.n   a12, a12, a14
    s32i.n  a12, a1, 28
    ROUND_W a3, a4, a5, a6, a7, a8, a9, a2, 23

    // W[8] = S1(W[6]) + W[1]
    l32i.n  a13, a1, 24
    CALC_S1_A13
    l32i.n  a14, a1, 4
    add.n   a12, a12, a14
    s32i.n  a12, a1, 32
    ROUND_W a2, a3, a4, a5, a6, a7, a8, a9, 24

    // W[9] = S1(W[7]) + W[2]
    l32i.n  a13, a1, 28
    CALC_S1_A13
    l32i.n  a14, a1, 8
    add.n   a12, a12, a14
    s32i.n  a12, a1, 36
    ROUND_W a9, a2, a3, a4, a5, a6, a7, a8, 25

    // W[10] = S1(W[8]) + W[3]
    l32i.n  a13, a1, 32
    CALC_S1_A13
    l32i.n  a14, a1, 12
    add.n   a12, a12, a14
    s32i.n  a12, a1, 40
    ROUND_W a8, a9, a2, a3, a4, a5, a6, a7, 26

    // W[11] = S1(W[9]) + W[4]
    l32i.n  a13, a1, 36
    CALC_S1_A13
    l32i.n  a14, a1, 16
    add.n   a12, a12, a14
    s32i.n  a12, a1, 44
    ROUND_W a7, a8, a9, a2, a3, a4, a5, a6, 27

    // W[12] = S1(W[10]) + W[5]
    l32i.n  a13, a1, 40
    CALC_S1_A13
    l32i.n  a14, a1, 20
    add.n   a12, a12, a14
    s32i.n  a12, a1, 48
    ROUND_W a6, a7, a8, a9, a2, a3, a4, a5, 28

    // W[13] = S1(W[11]) + W[6]
    l32i.n  a13, a1, 44
    CALC_S1_A13
    l32i.n  a14, a1, 24
    add.n   a12, a12, a14
    s32i.n  a12, a1, 52
    ROUND_W a5, a6, a7, a8, a9, a2, a3, a4, 29

    // W[14] = S1(W[12]) + W[7] + S0(640)
    l32i.n  a13, a1, 48
    CALC_S1_A13
    l32i.n  a14, a1, 28
    l32r    a15, .LC_S0_640
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    s32i.n  a12, a1, 56
    ROUND_W a4, a5, a6, a7, a8, a9, a2, a3, 30

    // W[15] = S1(W[13]) + W[8] + S0(W[0]) + 640
    l32i.n  a13, a1, 52
    CALC_S1_A13
    l32i.n  a13, a1, 0
    CALC_S0_A13
    l32i.n  a13, a1, 32
    movi    a15, 640
    add.n   a12, a12, a14
    add.n   a12, a12, a13
    add.n   a12, a12, a15
    s32i.n  a12, a1, 60
    ROUND_W a3, a4, a5, a6, a7, a8, a9, a2, 31

    // Rounds 32..63
    ROUND_R a2, a3, a4, a5, a6, a7, a8, a9, 32
    ROUND_R a9, a2, a3, a4, a5, a6, a7, a8, 33
    ROUND_R a8, a9, a2, a3, a4, a5, a6, a7, 34
    ROUND_R a7, a8, a9, a2, a3, a4, a5, a6, 35
    ROUND_R a6, a7, a8, a9, a2, a3, a4, a5, 36
    ROUND_R a5, a6, a7, a8, a9, a2, a3, a4, 37
    ROUND_R a4, a5, a6, a7, a8, a9, a2, a3, 38
    ROUND_R a3, a4, a5, a6, a7, a8, a9, a2, 39
    ROUND_R a2, a3, a4, a5, a6, a7, a8, a9, 40
    ROUND_R a9, a2, a3, a4, a5, a6, a7, a8, 41
    ROUND_R a8, a9, a2, a3, a4, a5, a6, a7, 42
    ROUND_R a7, a8, a9, a2, a3, a4, a5, a6, 43
    ROUND_R a6, a7, a8, a9, a2, a3, a4, a5, 44
    ROUND_R a5, a6, a7, a8, a9, a2, a3, a4, 45
    ROUND_R a4, a5, a6, a7, a8, a9, a2, a3, 46
    ROUND_R a3, a4, a5, a6, a7, a8, a9, a2, 47
    ROUND_R a2, a3, a4, a5, a6, a7, a8, a9, 48
    ROUND_R a9, a2, a3, a4, a5, a6, a7, a8, 49
    ROUND_R a8, a9, a2, a3, a4, a5, a6, a7, 50
    ROUND_R a7, a8, a9, a2, a3, a4, a5, a6, 51
    ROUND_R a6, a7, a8, a9, a2, a3, a4, a5, 52
    ROUND_R a5, a6, a7, a8, a9, a2, a3, a4, 53
    ROUND_R a4, a5, a6, a7, a8, a9, a2, a3, 54
    ROUND_R a3, a4, a5, a6, a7, a8, a9, a2, 55
    ROUND_R a2, a3, a4, a5, a6, a7, a8, a9, 56
    ROUND_R a9, a2, a3, a4, a5, a6, a7, a8, 57
    ROUND_R a8, a9, a2, a3, a4, a5, a6, a7, 58
    ROUND_R a7, a8, a9, a2, a3, a4, a5, a6, 59
    ROUND_R a6, a7, a8, a9, a2, a3, a4, a5, 60
    ROUND_R a5, a6, a7, a8, a9, a2, a3, a4, 61
    ROUND_R a4, a5, a6, a7, a8, a9, a2, a3, 62
    ROUND_R a3, a4, a5, a6, a7, a8, a9, a2, 63

    // ===== PASS 2: Double SHA-256 =====
    // W[0..7] = A[0..7] + digest[0..7]
    l32i    a11, a1, 64         // digest pointer
    l32i.n  a12, a11, 0
    add.n   a12, a12, a2
    s32i.n  a12, a1, 0
    l32i.n  a12, a11, 4
    add.n   a12, a12, a3
    s32i.n  a12, a1, 4
    l32i.n  a12, a11, 8
    add.n   a12, a12, a4
    s32i.n  a12, a1, 8
    l32i.n  a12, a11, 12
    add.n   a12, a12, a5
    s32i.n  a12, a1, 12
    l32i.n  a12, a11, 16
    add.n   a12, a12, a6
    s32i.n  a12, a1, 16
    l32i.n  a12, a11, 20
    add.n   a12, a12, a7
    s32i.n  a12, a1, 20
    l32i.n  a12, a11, 24
    add.n   a12, a12, a8
    s32i.n  a12, a1, 24
    l32i.n  a12, a11, 28
    add.n   a12, a12, a9
    s32i.n  a12, a1, 28

    // Load SHA-256 IV into a2..a9
    l32r    a2, .LC_IV0
    l32r    a3, .LC_IV1
    l32r    a4, .LC_IV2
    l32r    a5, .LC_IV3
    l32r    a6, .LC_IV4
    l32r    a7, .LC_IV5
    l32r    a8, .LC_IV6
    l32r    a9, .LC_IV7

    // Rounds 0..7
    l32i.n  a12, a1, 0
    ROUND_W a2, a3, a4, a5, a6, a7, a8, a9, 0
    l32i.n  a12, a1, 4
    ROUND_W a9, a2, a3, a4, a5, a6, a7, a8, 1
    l32i.n  a12, a1, 8
    ROUND_W a8, a9, a2, a3, a4, a5, a6, a7, 2
    l32i.n  a12, a1, 12
    ROUND_W a7, a8, a9, a2, a3, a4, a5, a6, 3
    l32i.n  a12, a1, 16
    ROUND_W a6, a7, a8, a9, a2, a3, a4, a5, 4
    l32i.n  a12, a1, 20
    ROUND_W a5, a6, a7, a8, a9, a2, a3, a4, 5
    l32i.n  a12, a1, 24
    ROUND_W a4, a5, a6, a7, a8, a9, a2, a3, 6
    l32i.n  a12, a1, 28
    ROUND_W a3, a4, a5, a6, a7, a8, a9, a2, 7

    // Rounds 8..15: W8=0x80000000, W9..14=0, W15=256
    l32r    a12, .LC_PAD80
    ROUND_W a2, a3, a4, a5, a6, a7, a8, a9, 8
    ROUND_0 a9, a2, a3, a4, a5, a6, a7, a8, 9
    ROUND_0 a8, a9, a2, a3, a4, a5, a6, a7, 10
    ROUND_0 a7, a8, a9, a2, a3, a4, a5, a6, 11
    ROUND_0 a6, a7, a8, a9, a2, a3, a4, a5, 12
    ROUND_0 a5, a6, a7, a8, a9, a2, a3, a4, 13
    ROUND_0 a4, a5, a6, a7, a8, a9, a2, a3, 14
    movi    a12, 256
    ROUND_W a3, a4, a5, a6, a7, a8, a9, a2, 15

    // Rounds 16..31 (simplified zero/constant schedule)
    // W[0] = S0(W[1]) + W[0]
    l32i.n  a13, a1, 4
    CALC_S0_A13
    l32i.n  a12, a1, 0
    add.n   a12, a12, a14
    s32i.n  a12, a1, 0
    ROUND_W a2, a3, a4, a5, a6, a7, a8, a9, 16

    // W[1] = S1(256) + S0(W[2]) + W[1]
    l32i.n  a13, a1, 8
    CALC_S0_A13
    l32r    a12, .LC_S1_256
    l32i.n  a15, a1, 4
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    s32i.n  a12, a1, 4
    ROUND_W a9, a2, a3, a4, a5, a6, a7, a8, 17

    // W[2] = S1(W[0]) + S0(W[3]) + W[2]
    l32i.n  a13, a1, 0
    CALC_S1_A13
    l32i.n  a13, a1, 12
    CALC_S0_A13
    l32i.n  a15, a1, 8
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    s32i.n  a12, a1, 8
    ROUND_W a8, a9, a2, a3, a4, a5, a6, a7, 18

    // W[3] = S1(W[1]) + S0(W[4]) + W[3]
    l32i.n  a13, a1, 4
    CALC_S1_A13
    l32i.n  a13, a1, 16
    CALC_S0_A13
    l32i.n  a15, a1, 12
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    s32i.n  a12, a1, 12
    ROUND_W a7, a8, a9, a2, a3, a4, a5, a6, 19

    // W[4] = S1(W[2]) + S0(W[5]) + W[4]
    l32i.n  a13, a1, 8
    CALC_S1_A13
    l32i.n  a13, a1, 20
    CALC_S0_A13
    l32i.n  a15, a1, 16
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    s32i.n  a12, a1, 16
    ROUND_W a6, a7, a8, a9, a2, a3, a4, a5, 20

    // W[5] = S1(W[3]) + S0(W[6]) + W[5]
    l32i.n  a13, a1, 12
    CALC_S1_A13
    l32i.n  a13, a1, 24
    CALC_S0_A13
    l32i.n  a15, a1, 20
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    s32i.n  a12, a1, 20
    ROUND_W a5, a6, a7, a8, a9, a2, a3, a4, 21

    // W[6] = S1(W[4]) + 256 + S0(W[7]) + W[6]
    l32i.n  a13, a1, 16
    CALC_S1_A13
    l32i.n  a13, a1, 28
    CALC_S0_A13
    l32i.n  a15, a1, 24
    movi    a13, 256
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    add.n   a12, a12, a13
    s32i.n  a12, a1, 24
    ROUND_W a4, a5, a6, a7, a8, a9, a2, a3, 22

    // W[7] = S1(W[5]) + W[0] + S0(0x80000000) + W[7]
    l32i.n  a13, a1, 20
    CALC_S1_A13
    l32i.n  a14, a1, 0
    l32r    a15, .LC_S0_80
    l32i.n  a13, a1, 28
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    add.n   a12, a12, a13
    s32i.n  a12, a1, 28
    ROUND_W a3, a4, a5, a6, a7, a8, a9, a2, 23

    // W[8] = S1(W[6]) + W[1] + 0x80000000
    l32i.n  a13, a1, 24
    CALC_S1_A13
    l32i.n  a14, a1, 4
    l32r    a15, .LC_PAD80
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    s32i.n  a12, a1, 32
    ROUND_W a2, a3, a4, a5, a6, a7, a8, a9, 24

    // W[9] = S1(W[7]) + W[2]
    l32i.n  a13, a1, 28
    CALC_S1_A13
    l32i.n  a14, a1, 8
    add.n   a12, a12, a14
    s32i.n  a12, a1, 36
    ROUND_W a9, a2, a3, a4, a5, a6, a7, a8, 25

    // W[10] = S1(W[8]) + W[3]
    l32i.n  a13, a1, 32
    CALC_S1_A13
    l32i.n  a14, a1, 12
    add.n   a12, a12, a14
    s32i.n  a12, a1, 40
    ROUND_W a8, a9, a2, a3, a4, a5, a6, a7, 26

    // W[11] = S1(W[9]) + W[4]
    l32i.n  a13, a1, 36
    CALC_S1_A13
    l32i.n  a14, a1, 16
    add.n   a12, a12, a14
    s32i.n  a12, a1, 44
    ROUND_W a7, a8, a9, a2, a3, a4, a5, a6, 27

    // W[12] = S1(W[10]) + W[5]
    l32i.n  a13, a1, 40
    CALC_S1_A13
    l32i.n  a14, a1, 20
    add.n   a12, a12, a14
    s32i.n  a12, a1, 48
    ROUND_W a6, a7, a8, a9, a2, a3, a4, a5, 28

    // W[13] = S1(W[11]) + W[6]
    l32i.n  a13, a1, 44
    CALC_S1_A13
    l32i.n  a14, a1, 24
    add.n   a12, a12, a14
    s32i.n  a12, a1, 52
    ROUND_W a5, a6, a7, a8, a9, a2, a3, a4, 29

    // W[14] = S1(W[12]) + W[7] + S0(256)
    l32i.n  a13, a1, 48
    CALC_S1_A13
    l32i.n  a14, a1, 28
    l32r    a15, .LC_S0_256
    add.n   a12, a12, a14
    add.n   a12, a12, a15
    s32i.n  a12, a1, 56
    ROUND_W a4, a5, a6, a7, a8, a9, a2, a3, 30

    // W[15] = S1(W[13]) + W[8] + S0(W[0]) + 256
    l32i.n  a13, a1, 52
    CALC_S1_A13
    l32i.n  a13, a1, 0
    CALC_S0_A13
    l32i.n  a13, a1, 32
    movi    a15, 256
    add.n   a12, a12, a14
    add.n   a12, a12, a13
    add.n   a12, a12, a15
    s32i.n  a12, a1, 60
    ROUND_W a3, a4, a5, a6, a7, a8, a9, a2, 31

    // Rounds 32..56
    ROUND_R a2, a3, a4, a5, a6, a7, a8, a9, 32
    ROUND_R a9, a2, a3, a4, a5, a6, a7, a8, 33
    ROUND_R a8, a9, a2, a3, a4, a5, a6, a7, 34
    ROUND_R a7, a8, a9, a2, a3, a4, a5, a6, 35
    ROUND_R a6, a7, a8, a9, a2, a3, a4, a5, 36
    ROUND_R a5, a6, a7, a8, a9, a2, a3, a4, 37
    ROUND_R a4, a5, a6, a7, a8, a9, a2, a3, 38
    ROUND_R a3, a4, a5, a6, a7, a8, a9, a2, 39
    ROUND_R a2, a3, a4, a5, a6, a7, a8, a9, 40
    ROUND_R a9, a2, a3, a4, a5, a6, a7, a8, 41
    ROUND_R a8, a9, a2, a3, a4, a5, a6, a7, 42
    ROUND_R a7, a8, a9, a2, a3, a4, a5, a6, 43
    ROUND_R a6, a7, a8, a9, a2, a3, a4, a5, 44
    ROUND_R a5, a6, a7, a8, a9, a2, a3, a4, 45
    ROUND_R a4, a5, a6, a7, a8, a9, a2, a3, 46
    ROUND_R a3, a4, a5, a6, a7, a8, a9, a2, 47
    ROUND_R a2, a3, a4, a5, a6, a7, a8, a9, 48
    ROUND_R a9, a2, a3, a4, a5, a6, a7, a8, 49
    ROUND_R a8, a9, a2, a3, a4, a5, a6, a7, 50
    ROUND_R a7, a8, a9, a2, a3, a4, a5, a6, 51
    ROUND_R a6, a7, a8, a9, a2, a3, a4, a5, 52
    ROUND_R a5, a6, a7, a8, a9, a2, a3, a4, 53
    ROUND_R a4, a5, a6, a7, a8, a9, a2, a3, 54
    ROUND_R a3, a4, a5, a6, a7, a8, a9, a2, 55
    ROUND_R a2, a3, a4, a5, a6, a7, a8, a9, 56

    // Early-exit rounds 57..60 (skip S2/F0 unless final 16-bit zero matches)
    // Round 57: e=a5, f=a6, g=a7, h=a8, d=a4
    HALF_T1 a5, a6, a7, a8, 57
    s32i    a11, a1, 72         // m1
    s32i    a3,  a1, 84         // d57_a1 = A[1]
    add.n   a4, a4, a11         // A[2] += m1

    // Round 58: e=a4, f=a5, g=a6, h=a7, d=a3
    HALF_T1 a4, a5, a6, a7, 58
    s32i    a11, a1, 76         // z1
    s32i    a2,  a1, 88         // d58_a0 = A[0]
    add.n   a3, a3, a11         // A[1] += z1

    // Round 59: e=a3, f=a4, g=a5, h=a6, d=a2
    HALF_T1 a3, a4, a5, a6, 59
    s32i    a11, a1, 80         // t1
    add.n   a2, a2, a11         // A[0] += t1

    // Round 60: e=a2, f=a3, g=a4, h=a5, d=a9
    HALF_T1 a2, a3, a4, a5, 60
    add.n   a13, a9, a11        // a7_new = A[7] + temp1
    extui   a14, a13, 0, 16
    movi    a15, 0x2E7
    addmi   a15, a15, 0x3000    // 0x32E7
    beq     a14, a15, .L_candidate

    movi.n  a2, 0
    retw.n

.L_candidate:
    // Save temp1 (a11) in a5 (A[3] is overwritten at Post 60); a13 holds a7_new
    mov.n   a5, a11             // save temp1 in a5 (A[3])

    // Post 57: A[6] (a8) = m1 + S2(A[7]) + F0(A[7], d58_a0, d57_a1)
    l32i    a11, a1, 88         // d58_a0
    l32i    a12, a1, 84         // d57_a1
    and     a14, a9, a11
    or      a15, a9, a11
    and     a15, a15, a12
    or      a14, a14, a15       // F0
    ssai    2
    src     a11, a9, a9
    ssai    13
    src     a12, a9, a9
    ssai    22
    src     a15, a9, a9
    xor     a11, a11, a12
    xor     a11, a11, a15       // S2
    l32i    a12, a1, 72         // m1
    add.n   a14, a14, a11
    add.n   a8, a12, a14        // A[6]

    // Post 58: A[5] (a7) = z1 + S2(A[6]) + F0(A[6], A[7], d58_a0)
    l32i    a12, a1, 88         // d58_a0
    and     a14, a8, a9
    or      a15, a8, a9
    and     a15, a15, a12
    or      a14, a14, a15       // F0
    ssai    2
    src     a11, a8, a8
    ssai    13
    src     a12, a8, a8
    ssai    22
    src     a15, a8, a8
    xor     a11, a11, a12
    xor     a11, a11, a15       // S2
    l32i    a12, a1, 76         // z1
    add.n   a14, a14, a11
    add.n   a7, a12, a14        // A[5]

    // Post 59: A[4] (a6) = t1 + S2(A[5]) + F0(A[5], A[6], A[7])
    and     a14, a7, a8
    or      a15, a7, a8
    and     a15, a15, a9
    or      a14, a14, a15       // F0
    ssai    2
    src     a11, a7, a7
    ssai    13
    src     a12, a7, a7
    ssai    22
    src     a15, a7, a7
    xor     a11, a11, a12
    xor     a11, a11, a15       // S2
    l32i    a12, a1, 80         // t1
    add.n   a14, a14, a11
    add.n   a6, a12, a14        // A[4]

    // Post 60: A[7] (a9) = a7_new (a13), A[3] (a5) = temp1 (a5) + S2(A[4]) + F0(A[4], A[5], A[6])
    mov.n   a9, a13             // A[7] = a7_new
    and     a14, a6, a7
    or      a15, a6, a7
    and     a15, a15, a8
    or      a14, a14, a15       // F0
    ssai    2
    src     a11, a6, a6
    ssai    13
    src     a12, a6, a6
    ssai    22
    src     a15, a6, a6
    xor     a11, a11, a12
    xor     a11, a11, a15       // S2
    add.n   a14, a14, a11
    add.n   a5, a5, a14         // A[3] = temp1 + temp2

    // Rounds 61..63
    ROUND_R a5, a6, a7, a8, a9, a2, a3, a4, 61
    ROUND_R a4, a5, a6, a7, a8, a9, a2, a3, 62
    ROUND_R a3, a4, a5, a6, a7, a8, a9, a2, 63

    // Add IV and write 32-byte big-endian hash to doubleHash (a1+68)
    l32i    a11, a1, 68         // doubleHash pointer
    l32r    a13, .LC_IV0
    add.n   a2, a2, a13
    STORE_BE32 a2, a11, 0
    l32r    a13, .LC_IV1
    add.n   a3, a3, a13
    STORE_BE32 a3, a11, 4
    l32r    a13, .LC_IV2
    add.n   a4, a4, a13
    STORE_BE32 a4, a11, 8
    l32r    a13, .LC_IV3
    add.n   a5, a5, a13
    STORE_BE32 a5, a11, 12
    l32r    a13, .LC_IV4
    add.n   a6, a6, a13
    STORE_BE32 a6, a11, 16
    l32r    a13, .LC_IV5
    add.n   a7, a7, a13
    STORE_BE32 a7, a11, 20
    l32r    a13, .LC_IV6
    add.n   a8, a8, a13
    STORE_BE32 a8, a11, 24
    l32r    a13, .LC_IV7
    add.n   a9, a9, a13
    STORE_BE32 a9, a11, 28

    movi.n  a2, 1
    retw.n

    .size   nerd_sha256d_baked_be_asm, . - nerd_sha256d_baked_be_asm

#endif // __XTENSA__
