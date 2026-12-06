# EX-NO14-HASH-ALGORITHM
NAME:SAKTHIVEL B

REG NO:212225230240

## AIM:
To implement HASH ALGORITHM

## ALGORITHM:

1. Hash Algorithm is used to convert input data (message) into a fixed-size string, typically a hash value, which uniquely represents the original data.

2. Initialization:
   - Choose a hash function \( H \) (e.g., SHA-256, MD5, etc.).
   - The message \( M \) to be hashed is input.

3. Message Preprocessing:
   - Break the message \( M \) into fixed-size blocks. If necessary, pad the message to make it compatible with the block size required by the hash function.
   - For example, in SHA-256, the message is padded to ensure that its length is a multiple of 512 bits.

4. Hash Calculation:
   - Process the message block by block, applying the hash function \( H \) iteratively to produce an intermediate hash value.
   - For SHA-256, each block is processed through a series of logical operations, bitwise manipulations, and modular additions.

5. Output:
   - After all blocks are processed, the final hash value (digest) is produced, which is a fixed-size output (e.g., 256-bit for SHA-256).
   - The resulting hash is unique to the input message, meaning even a small change in the message will result in a completely different hash.

6. Security: The strength of the hash algorithm lies in its collision resistance, ensuring that it is computationally infeasible to find two different messages that produce the same hash value.


## Program:
```
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define ROTRIGHT(a, b) (((a) >> (b)) | ((a) << (32
(b))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) &
(z)))
#define EP0(x) (ROTRIGHT(x, 2) ^ ROTRIGHT(x, 13)
^ ROTRIGHT(x, 22))
#define EP1(x) (ROTRIGHT(x, 6) ^ ROTRIGHT(x, 11)
^ ROTRIGHT(x, 25))
#define SIG0(x) (ROTRIGHT(x, 7) ^ ROTRIGHT(x, 18)
^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x, 17) ^ ROTRIGHT(x,
19) ^ ((x) >> 10))
typedef struct {
uint8_t data[64];
uint32_t datalen;
uint64_t bitlen;
uint32_t state[8];
} SHA256_CTX;
static const uint32_t k[64] = {
0x428a2f98, 0x71374491, 0xb5c0fbcf,
0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
0xab1c5ed5,
0xd807aa98, 0x12835b01, 0x243185be,
0x550c7dc3, 0x72be5d74, 0x80deb1fe,
0x9bdc06a7, 0xc19bf174,
0xe49b69c1, 0xefbe4786, 0x0fc19dc6,
0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc,
0x76f988da,
0x983e5152, 0xa831c66d, 0xb00327c8,
0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351,
0x14292967,
0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
0x53380d13, 0x650a7354, 0x766a0abb,
0x81c2c92e, 0x92722c85,
0xa2bfe8a1, 0xa81a664b, 0xc24b8b70,
0xc76c51a3, 0xd192e819, 0xd6990624,
0xf40e3585, 0x106aa070,
0x19a4c116, 0x1e376c08, 0x2748774c,
0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
0x5b9cca4f, 0x682e6ff3,
0x748f82ee, 0x78a5636f, 0x84c87814,
0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
0xc67178f2
};
void sha256_transform(SHA256_CTX *ctx, const
uint8_t data[]) {
uint32_t a, b, c, d, e, f, g, h, i, j, t1, t2, m[64];
for (i = 0, j = 0; i < 16; ++i, j += 4)
m[i] = ((uint32_t)data[j] << 24) |
((uint32_t)data[j + 1] << 16) |
((uint32_t)data[j + 2] << 8) |
((uint32_t)data[j + 3]);
for (; i < 64; ++i)
m[i] = SIG1(m[i- 2]) + m[i- 7] + SIG0(m[i- 15])
+ m[i- 16];
a =ctx->state[0];
b =ctx->state[1];
c =ctx->state[2];
d =ctx->state[3];
e =ctx->state[4];
f = ctx->state[5];
g =ctx->state[6];
h =ctx->state[7];
for (i = 0; i < 64; ++i) {
t1 = h+EP1(e) + CH(e, f, g) + k[i] + m[i];
t2 = EP0(a) + MAJ(a, b, c);
h =g;
g =f;
f = e;
e =d+t1;
d =c;
c =b;
b =a;
a =t1+t2;
}
ctx->state[0] += a;
ctx->state[1] += b;
ctx->state[2] += c;
ctx->state[3] += d;
ctx->state[4] += e;
ctx->state[5] += f;
ctx->state[6] += g;
ctx->state[7] += h;
}
void sha256_init(SHA256_CTX *ctx) {
ctx->datalen = 0;
ctx->bitlen = 0;
ctx->state[0] = 0x6a09e667;
ctx->state[1] = 0xbb67ae85;
ctx->state[2] = 0x3c6ef372;
ctx->state[3] = 0xa54ff53a;
ctx->state[4] = 0x510e527f;
ctx->state[5] = 0x9b05688c;
ctx->state[6] = 0x1f83d9ab;
ctx->state[7] = 0x5be0cd19;
}
void sha256_update(SHA256_CTX *ctx, const
uint8_t data[], size_t len) {
for (size_t i = 0; i < len; ++i) {
ctx->data[ctx->datalen] = data[i];
ctx->datalen++;
if (ctx->datalen == 64) {
sha256_transform(ctx, ctx->data);
ctx->bitlen += 512;
ctx->datalen = 0;
}
}
}
void sha256_final(SHA256_CTX *ctx, uint8_t
hash[]) {
uint32_t i = ctx->datalen;
if (ctx->datalen < 56) {
ctx->data[i++] = 0x80;
while (i < 56)
ctx->data[i++] = 0x00;
} else {
ctx->data[i++] = 0x80;
while (i < 64)
ctx->data[i++] = 0x00;
sha256_transform(ctx, ctx->data);
memset(ctx->data, 0, 56);
}
ctx->bitlen += ctx->datalen * 8;
ctx->data[63] = ctx->bitlen;
ctx->data[62] = ctx->bitlen >> 8;
ctx->data[61] = ctx->bitlen >> 16;
ctx->data[60] = ctx->bitlen >> 24;
ctx->data[59] = ctx->bitlen >> 32;
ctx->data[58] = ctx->bitlen >> 40;
ctx->data[57] = ctx->bitlen >> 48;
ctx->data[56] = ctx->bitlen >> 56;
sha256_transform(ctx, ctx->data);
for (i = 0; i < 4; ++i) {
hash[i]
= (ctx->state[0] >> (24- i * 8)) &
0x000000ff;
hash[i + 4] = (ctx->state[1] >> (24- i * 8)) &
0x000000ff;
hash[i + 8] = (ctx->state[2] >> (24- i * 8)) &
0x000000ff;
hash[i + 12] = (ctx->state[3] >> (24- i * 8)) &
0x000000ff;
hash[i + 16] = (ctx->state[4] >> (24- i * 8)) &
0x000000ff;
hash[i + 20] = (ctx->state[5] >> (24- i * 8)) &
0x000000ff;
hash[i + 24] = (ctx->state[6] >> (24- i * 8)) &
0x000000ff;
hash[i + 28] = (ctx->state[7] >> (24- i * 8)) &
0x000000ff;
}
}
void compute_sha256(const char *message, char
*digest_hex) {
SHA256_CTX ctx;
uint8_t hash[32];
sha256_init(&ctx);
sha256_update(&ctx, (const uint8_t *)message,
strlen(message));
sha256_final(&ctx, hash);
for (int i = 0; i < 32; i++) {
sprintf(digest_hex + (i * 2), "%02x", hash[i]);
}
digest_hex[64] = '\0';
}
int main() {
char message[1024];
char digest[65];
printf("DEVELOPER: ADITHYA NM\n");
printf("Enter Message (M) to hash: ");
fgets(message, sizeof(message), stdin);
message[strcspn(message, "\n")] = 0;
compute_sha256(message, digest);
printf("\n--- Hash Output---\n");
printf("Input Message
: %s\n", message);
printf("SHA-256 Hash Digest: %s\n", digest);
return 0;
}
```


## Output:
<img width="1917" height="645" alt="Screenshot 2026-12-04 101852" src="https://github.com/user-attachments/assets/39f04fd7-9427-412d-b3cf-730a3e05d207" />


## Result:
The program is executed successfully.
