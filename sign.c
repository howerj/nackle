#include "util.h"
#include "nackle.h"
#include <string.h>

typedef struct {
	unsigned char signature[crypto_sign_BYTES];
	size_t output_count;
	size_t tail_position;
	size_t tail_size;
} signature_output_s;

static int signature_put(void *out, int ch) {
	signature_output_s *signature = (signature_output_s *)out;
	if (signature->output_count < crypto_sign_BYTES / 2)
		signature->signature[signature->output_count] = (unsigned char)ch;
	signature->signature[crypto_sign_BYTES / 2 + signature->tail_position] =
		(unsigned char)ch;
	signature->tail_position = (signature->tail_position + 1) %
		(crypto_sign_BYTES / 2);
	if (signature->tail_size < crypto_sign_BYTES / 2)
		signature->tail_size++;
	signature->output_count++;
	return ch;
}

int main(int argc, char **argv) {
	init();
	if (argc != 4)
		return msg(1, "Usage: %s sign.pri message.txt message.signed", argv[0]);
	const int signature_only = strcmp(argv[3], "-") == 0;
	if (!signature_only && file_exists(argv[3]))
		return msg(1, "File <%s> exists", argv[3]);

	unsigned char secret_key[crypto_sign_SECRETKEYBYTES] = { 0, };
	if (key_read(argv[1], secret_key, sizeof(secret_key)) < 0)
		return 1;

	FILE *in = fopen(argv[2], "rb");
	if (!in) {
		purge(secret_key, sizeof(secret_key));
		return msg(1, "Input file <%s> opening failed", argv[2]);
	}

	FILE *out = NULL;
	signature_output_s signature = { { 0, }, 0, 0, 0 };
	if (!signature_only) {
		out = create_file(argv[3]);
		if (!out) {
			fclose(in);
			purge(secret_key, sizeof(secret_key));
			return msg(1, "File creation failed");
		}
	}

	nackle_t io = {
		nackle_file_get,
		signature_only ? signature_put : nackle_file_put,
		in,
		signature_only ? (void *)&signature : (void *)out,
		0
	};
	int result = crypto_sign(&io, secret_key);
	int close_error = fclose(in) < 0;
	if (out && fclose(out) < 0)
		close_error = 1;
	purge(secret_key, sizeof(secret_key));

	if (result < 0)
		return msg(1, "Signing failed");
	if (close_error)
		return msg(1, "Closing failed");

	if (signature_only) {
		unsigned char bytes[crypto_sign_BYTES];
		size_t tail_start = signature.tail_position;
		if (signature.output_count < crypto_sign_BYTES ||
			signature.tail_size != crypto_sign_BYTES / 2)
			return msg(1, "Signing failed");
		for (size_t i = 0; i < crypto_sign_BYTES / 2; ++i)
			bytes[crypto_sign_BYTES / 2 + i] =
				signature.signature[crypto_sign_BYTES / 2 +
					((tail_start + i) % (crypto_sign_BYTES / 2))];
		memcpy(bytes, signature.signature, crypto_sign_BYTES / 2);
		char hex[(crypto_sign_BYTES * 2) + 1];
		if (bytes_to_hex(bytes, sizeof(bytes), hex, sizeof(hex)) < 0)
			return msg(1, "Hex conversion failed");
		if (fputs(hex, stdout) == EOF || fputc('\n', stdout) == EOF ||
			fflush(stdout) == EOF)
			return msg(1, "Signature output failed");
	}
	return 0;
}
