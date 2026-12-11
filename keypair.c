#include "util.h"
#include "nackle.h"
#include <string.h>

#define MIN(X, Y) ((X) < (Y) ? (X) : (Y))

typedef struct {
	const unsigned char *bytes;
	size_t length;
	size_t position;
} passphrase_input_t;

typedef struct {
	unsigned char bytes[crypto_hash_BYTES];
	size_t position;
} passphrase_output_t;

static int passphrase_get(void *context)
{
	passphrase_input_t *input = (passphrase_input_t *)context;
	if (input->position >= input->length)
		return EOF;
	return input->bytes[input->position++];
}

static int passphrase_put(void *context,int ch)
{
	passphrase_output_t *output = (passphrase_output_t *)context;
	if (output->position >= crypto_hash_BYTES)
		return EOF;
	output->bytes[output->position++] = (unsigned char)ch;
	return ch;
}

int main(int argc, char **argv) {
	init();
	/* TODO: Change the argument order for this utility so
	 * the secret key is first, if the public key argument
	 * is not present then instead of generating a new keypair
	 * we can derive a public key from the private key pair,
	 * as with: 
	 * <https://github.com/sbp/tweetnacl-tools/pull/1/files>
	 *
	 * The "brain.c" file could be included in this one, if
	 * three arguments are present we instead derive a keypair
	 * from a phrase. That would be pretty neat and keep things
	 * small. 
	 *
	 * The same could be done for the signing keys.
	 *
	 */
	if (argc != 3 && argc != 4)
		return msg(1, "Usage: %s key.pub key.sec phrase?", argv[0]);
	if (file_exists(argv[1])) 
		return msg(1, "File <%s> exists", argv[1]);
	if (file_exists(argv[2])) 
		return msg(1, "File <%s> exists", argv[2]);

	unsigned char public_key[crypto_box_PUBLICKEYBYTES] = { 0, };
	unsigned char secret_key[crypto_box_SECRETKEYBYTES] = { 0, };
	
	/* if argc == 2 ... */
	if (argc == 3) {
		if (crypto_box_keypair(public_key, secret_key) < 0)
			return msg(1, "Keypair generation failed");
	} else if (argc == 4) {
		/* Hash phrase -> generate keys, optionally generate signing keys
		 *
		 * Notes:
		 * - https://en.bitcoin.it/wiki/Brainwallet
		 * - https://en.wikipedia.org/wiki/Key_stretching
		 * - https://filippo.io/brainwallets-from-the-password-to-the-address/ 
		 *
		 * The first algorithm will just be to use sha256 on the password, to
		 * get the machinery working, then the algorithm will be hardened. I
		 * am aware of the pitfalls, but brainwallets are cool. */

		unsigned char hash[crypto_hash_BYTES] = { 0, };
		passphrase_input_t input = { (const unsigned char *)argv[3], strlen(argv[3]), 0 };
		passphrase_output_t output = { { 0, }, 0 };
		nackle_t io = { passphrase_get, passphrase_put, &input, &output, 0 };
		if (crypto_hash(&io) < 0)
			return msg(1, "Hash failed");
		memcpy(hash, output.bytes, crypto_hash_BYTES);

		char hex_hash[(crypto_hash_BYTES * 2) + 1] = { 0, };
		if (bytes_to_hex(hash, sizeof (hash), hex_hash, sizeof (hex_hash)) < 0)
			return msg(1, "Hex conversion failed");

		unsigned char public_key[crypto_box_PUBLICKEYBYTES] = { 0, };
		unsigned char secret_key[crypto_box_SECRETKEYBYTES] = { 0, };

		memcpy(secret_key, hash, MIN(crypto_hash_BYTES, crypto_box_SECRETKEYBYTES));

		if (crypto_scalarmult_base(public_key, secret_key) < 0)
			return msg(1, "Key generation failed");
	} else {
		return msg(1, "Invalid options");
	}


	if (key_output(argv[1], public_key, crypto_box_PUBLICKEYBYTES) < 0)
		return msg(1, "Public key output <%s> failed", argv[1]);
	if (key_output(argv[2], secret_key, crypto_box_SECRETKEYBYTES) < 0)
		return msg(1, "Secret key output <%s> failed", argv[2]);

	return 0;
}


