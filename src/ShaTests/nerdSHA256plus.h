/************************************************************************************
*   written by: Bitmaker
*   based on: Blockstream Jade shaLib
*   thanks to @LarryBitcoin

*   Description:

*   NerdSha256plus is a custom C implementation of sha256d based on Blockstream Jade 
    code https://github.com/Blockstream/Jade

    The folowing file can be used on any ESP32 implementation using both cores

*************************************************************************************/
#ifndef nerdSHA256plus_H_
#define nerdSHA256plus_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>


struct nerdSHA256_context {
    uint8_t buffer[64];
    uint32_t digest[8];
};

/* Calculate midstate */
void nerd_mids(uint32_t* digest, const uint8_t* dataIn);

bool nerd_sha256d(nerdSHA256_context* midstate, const uint8_t* dataIn, uint8_t* doubleHash);

void nerd_sha256_bake(const uint32_t* digest, const uint8_t* dataIn, uint32_t* bake);  //15 words
IRAM_ATTR bool nerd_sha256d_baked(const uint32_t* digest, const uint8_t* dataIn, const uint32_t* bake, uint8_t* doubleHash);
// The C kernel only needs IRAM where it is the hot path; on Xtensa the assembly
// kernel is, and the C one is just the fallback and the self-test reference.
#if defined(__XTENSA__)
#define NERD_SHA_C_KERNEL_ATTR
#else
#define NERD_SHA_C_KERNEL_ATTR IRAM_ATTR
#endif
NERD_SHA_C_KERNEL_ATTR bool nerd_sha256d_baked_nonce(const uint32_t* digest, uint32_t nonce, const uint32_t* bake, uint8_t* doubleHash);
NERD_SHA_C_KERNEL_ATTR bool nerd_sha256d_baked_be(const uint32_t* digest, uint32_t nonce_be, const uint32_t* bake, uint8_t* doubleHash);
#if defined(__XTENSA__)
extern "C" IRAM_ATTR bool nerd_sha256d_baked_be_asm(const uint32_t* digest, uint32_t nonce_be, const uint32_t* bake, uint8_t* doubleHash);
#endif

void ByteReverseWords(uint32_t* out, const uint32_t* in, uint32_t byteCount);

#endif /* nerdSHA256plus_H_ */