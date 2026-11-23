#pragma once
#include <stddef.h>
#include <stdint.h>
void lexis_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
int lexis_sha256_file(const char *path, uint8_t out[32]);
int lexis_sha256_file_nofollow(const char *path, uint8_t out[32]);
void lexis_sha256_hex(const uint8_t in[32], char out[65]);
