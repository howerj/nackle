#include "util.h"
#include "nackle.h"
#include <string.h>

typedef struct {
	const unsigned char *bytes;
	size_t length;
	size_t position;
} hash_input_t;

typedef struct {
	unsigned char bytes[crypto_hash_BYTES];
	size_t position;
} hash_output_t;

static int hash_get(void *context)
{
	hash_input_t *input = (hash_input_t *)context;
	if (input->position >= input->length)
		return EOF;
	return input->bytes[input->position++];
}

static int hash_put(void *context,int ch)
{
	hash_output_t *output = (hash_output_t *)context;
	if (output->position >= crypto_hash_BYTES)
		return EOF;
	output->bytes[output->position++] = (unsigned char)ch;
	return ch;
}

int main(int argc, char **argv) {
	init();
	/* TODO: This should be on a file, not an argument! */
	if (argc != 2)
		return msg(1, "Usage: %s message", argv[0]);
	unsigned char hash[crypto_hash_BYTES] = { 0, };
	hash_input_t input = { (const unsigned char *)argv[1], strlen(argv[1]), 0 };
	hash_output_t output = { { 0, }, 0 };
	nackle_t io = { hash_get, hash_put, &input, &output, 0 };
	if (crypto_hash(&io) < 0)
		return msg(1, "Hash failed");
	memcpy(hash, output.bytes, crypto_hash_BYTES);

	char hex_hash[(crypto_hash_BYTES * 2) + 1] = { 0, };
	if (bytes_to_hex(hash, sizeof (hash), hex_hash, sizeof (hex_hash)) < 0)
		return msg(1, "Hex conversion failed");
	if (printf("%s\n", hex_hash) != ((crypto_hash_BYTES * 2) + 1))
		return msg(1, "Printing hash failed");
	return 0;
}
