//
// Created by sexey on 19.08.2025.
//

#ifndef TEA_CTR_H
#define TEA_CTR_H

#include <stddef.h>
#include <stdint.h>

#define TEA_DELTA 0x9E3779B9
#define TEA_ROUNDS 32

typedef struct {
    uint32_t key[4];
    uint64_t counter;
    uint8_t keystream[8];
    uint8_t pos;
} tea_ctr_ctx;

static inline void tea_ctr_init(tea_ctr_ctx* ctx, const uint32_t key[4], const uint64_t nonce) {
    ctx->key[0] = key[0];
    ctx->key[1] = key[1];
    ctx->key[2] = key[2];
    ctx->key[3] = key[3];
    ctx->counter = nonce;
    ctx->pos = 8;
}

static inline void tea_encrypt_block(uint32_t v[2], const uint32_t k[4]) {
    uint32_t v0 = v[0], v1 = v[1], sum = 0;
    uint64_t k01 = ((uint64_t)k[1] << 32) | k[0];
    uint64_t k23 = ((uint64_t)k[3] << 32) | k[2];

    for (int i = 0; i < TEA_ROUNDS / 2; i++) {
        sum += TEA_DELTA;
        v0 += ((v1 << 4) + (uint32_t)k01) ^ (v1 + sum) ^ ((v1 >> 5) + (uint32_t)(k01 >> 32));
        v1 += ((v0 << 4) + (uint32_t)k23) ^ (v0 + sum) ^ ((v0 >> 5) + (uint32_t)(k23 >> 32));
        sum += TEA_DELTA;
        v0 += ((v1 << 4) + (uint32_t)k01) ^ (v1 + sum) ^ ((v1 >> 5) + (uint32_t)(k01 >> 32));
        v1 += ((v0 << 4) + (uint32_t)k23) ^ (v0 + sum) ^ ((v0 >> 5) + (uint32_t)(k23 >> 32));
    }
    v[0] = v0;
    v[1] = v1;
}

static inline void tea_ctr_gen_keystream(tea_ctr_ctx* ctx)
{
    uint32_t block[2];
    *((uint64_t*)block) = ctx->counter;
    tea_encrypt_block(block, ctx->key);
    *((uint64_t*)ctx->keystream) = *((uint64_t*)block);
    ctx->counter++;
    ctx->pos = 0;
}

static void tea_ctr_crypt(tea_ctr_ctx* ctx, uint8_t* out, const uint8_t* in, size_t len)
{
    size_t i = 0;

    while (ctx->pos < 8 && i < len) {
        out[i] = in[i] ^ ctx->keystream[ctx->pos++];
        i++;
    }

    while (i + 8 <= len) {
        tea_ctr_gen_keystream(ctx);
        *((uint64_t*)(out + i)) = *((uint64_t*)(in + i)) ^ *((uint64_t*)ctx->keystream);
        i += 8;
        ctx->pos = 8;
    }

    if (i < len) {
        tea_ctr_gen_keystream(ctx);
        while (i < len) {
            out[i] = in[i] ^ ctx->keystream[ctx->pos++];
            i++;
        }
    }
}

#endif