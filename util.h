#ifndef UTIL_H
#define UTIL_H

#include <stddef.h>
#include <stdio.h>
#include "nackle.h"

typedef struct {
	size_t size;
	unsigned char *bytes;
	int error;
} content_s;

/* Reads are bounded by length; writes use length as capacity and position as bytes written. */
typedef struct {
	unsigned char *buffer;
	size_t length;
	size_t position;
} memory_buffer_s;

int init(void);
void randombytes(unsigned char *, unsigned long long);
int msg(int ret, const char *fmt, ...);
void die(char *fmt, ...);
int file_exists(const char *filename);
int bytes_to_hex(const unsigned char *in, size_t in_size, char *out, size_t out_size);
FILE *create_file(const char *filename);
int nackle_file_get(void *in);
int nackle_file_put(void *out, int ch);
int nackle_memory_get(void *in);
int nackle_memory_put(void *out, int ch);
int key_read(const char *filename, unsigned char *key, size_t key_size);
int key_output(const char *filename, unsigned char *key, size_t key_size);
int phrase_hash(const char *phrase, unsigned char hash[crypto_hash_BYTES]);
content_s slurp(const char *filename);
void purge(unsigned char *bytes, size_t length);
const char *get_project_info(void);

#endif
