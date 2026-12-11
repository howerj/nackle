#include "util.h"
#include "nackle.h"
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
	init();
	if (argc != 5)
		return msg(1, "Usage: %s send-key.pri recv-key.pub text.txt text.enc", argv[0]);
	if (file_exists(argv[4]))
		return msg(1, "File <%s> exists", argv[4]);

	/* Alice is sending to Bob, not surprisingly */
	unsigned char a_secret_key[crypto_box_SECRETKEYBYTES] = { 0, };
	unsigned char b_public_key[crypto_box_PUBLICKEYBYTES] = { 0, };

	if (key_read(argv[1], a_secret_key, crypto_box_SECRETKEYBYTES) < 0)
		return 1;
	if (key_read(argv[2], b_public_key, crypto_box_PUBLICKEYBYTES) < 0)
		return 1;

	unsigned char nonce[crypto_box_NONCEBYTES] = { 0, };
	randombytes(nonce, sizeof(nonce));

	FILE *in = fopen(argv[3],"rb");
	if (!in)
		return msg(1,"Input file opening failed");
	FILE *out = create_file(argv[4]);
	if (!out) {
		fclose(in);
		return msg(1,"File creation failed");
	}
	nackle_t io = { nackle_file_get, nackle_file_put, in, out, 0 };

	if (nackle_encrypt(&io,nonce,b_public_key,a_secret_key) < 0) {
		fclose(in);
		fclose(out);
		return msg(1, "Encryption failed");
	}
	int close_error = fclose(in) < 0;
	if (fclose(out) < 0)
		close_error = 1;
	if (close_error)
		return msg(1, "Closing failed");
	return 0;
}
