#include "util.h"
#include "nackle.h"
#include <string.h>

int main(int argc, char **argv) {
	init();
	if (argc < 2)
		return msg(1, "Usage: %s secret.key [public.key [phrase]]", argv[0]);

	unsigned char public_key[crypto_box_PUBLICKEYBYTES] = { 0, };
	unsigned char secret_key[crypto_box_SECRETKEYBYTES] = { 0, };

	if (argc == 2) {
		if (key_read(argv[1], secret_key, sizeof(secret_key)) < 0) {
			purge(secret_key, sizeof(secret_key));
			return 1;
		}
		if (crypto_scalarmult_base(public_key, secret_key) < 0) {
			purge(secret_key, sizeof(secret_key));
			return msg(1, "Public key derivation failed");
		}
		if (fwrite(public_key, 1, sizeof(public_key), stdout) != sizeof(public_key) ||
			fflush(stdout) == EOF) {
			purge(secret_key, sizeof(secret_key));
			return msg(1, "Public key output failed");
		}
		purge(secret_key, sizeof(secret_key));
		return 0;
	}

	if (argc == 3) {
		if (strcmp(argv[1], argv[2]) == 0)
			return msg(1, "Secret and public key paths must be different");
		if (file_exists(argv[1]))
			return msg(1, "File <%s> exists", argv[1]);
		if (file_exists(argv[2]))
			return msg(1, "File <%s> exists", argv[2]);
		if (crypto_box_keypair(public_key, secret_key) < 0) {
			purge(secret_key, sizeof(secret_key));
			return msg(1, "Keypair generation failed");
		}
	} else {
		if (argc != 4)
			return msg(1, "Usage: %s secret.key public.key phrase (pass the phrase as one argument)", argv[0]);
		if (strcmp(argv[1], argv[2]) == 0)
			return msg(1, "Secret and public key paths must be different");
		if (file_exists(argv[1]))
			return msg(1, "File <%s> exists", argv[1]);
		if (file_exists(argv[2]))
			return msg(1, "File <%s> exists", argv[2]);
		unsigned char seed[crypto_hash_BYTES] = { 0, };
		if (argv[3][0] == '\0')
			return msg(1, "Phrase must not be empty");
		msg(0, "WARNING: Brain-wallet keys use one SHA-512 pass and are vulnerable to offline guessing; use a high-entropy phrase.");
		if (phrase_hash(argv[3], seed) < 0) {
			purge(secret_key, sizeof(secret_key));
			purge(seed, sizeof(seed));
			return msg(1, "Phrase hashing failed");
		}
		memcpy(secret_key, seed, sizeof(secret_key));
		purge(seed, sizeof(seed));
		if (crypto_scalarmult_base(public_key, secret_key) < 0) {
			purge(secret_key, sizeof(secret_key));
			return msg(1, "Key generation failed");
		}
	}

	int result = key_output(argv[1], secret_key, sizeof(secret_key));
	if (result == 0)
		result = key_output(argv[2], public_key, sizeof(public_key));
	purge(secret_key, sizeof(secret_key));
	if (result < 0)
		return msg(1, "Key output failed");
	return 0;
}


