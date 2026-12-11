#ifndef NACKLE_H
#define NACKLE_H

typedef struct {
	int (*get)(void *in);
	int (*put)(void *out, int ch);
	void *in;
	void *out;
	int error;
} nackle_t;

/* A get callback returns 0..UCHAR_MAX, EOF at end, or NACKLE_IO_ERROR on failure. */
#define NACKLE_IO_ERROR (-2)

#define crypto_box_PUBLICKEYBYTES (32)
#define crypto_box_SECRETKEYBYTES (32)
#define crypto_box_BEFORENMBYTES (32)
#define crypto_box_NONCEBYTES (24)
#define crypto_box_ZEROBYTES (32)
#define crypto_box_BOXZEROBYTES (16)
#define NACKLE_STREAM_CHUNKBYTES (4096)
#define crypto_stream_xsalsa20_tweet_KEYBYTES (32)
#define crypto_stream_xsalsa20_tweet_NONCEBYTES (24)
#define crypto_stream_salsa20_tweet_KEYBYTES (32)
#define crypto_stream_salsa20_tweet_NONCEBYTES (8)

int nackle_get(nackle_t *io);
int nackle_put(nackle_t *io, int ch);

int nackle_encrypt(nackle_t *io,
	const unsigned char *nonce, const unsigned char *public_key,
	const unsigned char *secret_key);
int nackle_decrypt(nackle_t *io,
	const unsigned char *public_key, const unsigned char *secret_key);

extern int crypto_box_curve25519xsalsa20poly1305_tweet(
	nackle_t *io,
	const unsigned char *nonce, const unsigned char *receiver_public_key,
	const unsigned char *sender_secret_key);
extern int crypto_box_curve25519xsalsa20poly1305_tweet_open(
	nackle_t *io,
	const unsigned char *nonce, const unsigned char *sender_public_key,
	const unsigned char *receiver_secret_key);
extern int crypto_box_curve25519xsalsa20poly1305_tweet_keypair(
	unsigned char *public_key, unsigned char *secret_key);
extern int crypto_box_curve25519xsalsa20poly1305_tweet_beforenm(
	unsigned char *shared_key, const unsigned char *public_key, const unsigned char *secret_key);
extern int crypto_box_curve25519xsalsa20poly1305_tweet_afternm(
	nackle_t *io,
	const unsigned char *nonce, const unsigned char *shared_key);
extern int crypto_box_curve25519xsalsa20poly1305_tweet_open_afternm(
	nackle_t *io,
	const unsigned char *nonce, const unsigned char *shared_key);

#define crypto_box crypto_box_curve25519xsalsa20poly1305_tweet
#define crypto_box_open crypto_box_curve25519xsalsa20poly1305_tweet_open
#define crypto_box_keypair crypto_box_curve25519xsalsa20poly1305_tweet_keypair
#define crypto_box_beforenm crypto_box_curve25519xsalsa20poly1305_tweet_beforenm
#define crypto_box_afternm crypto_box_curve25519xsalsa20poly1305_tweet_afternm
#define crypto_box_open_afternm crypto_box_curve25519xsalsa20poly1305_tweet_open_afternm

extern int crypto_core_salsa20_tweet(
	unsigned char *output, const unsigned char *input,
	const unsigned char *key, const unsigned char *constant);
extern int crypto_core_hsalsa20_tweet(
	unsigned char *output, const unsigned char *input,
	const unsigned char *key, const unsigned char *constant);

#define crypto_core_salsa20 crypto_core_salsa20_tweet
#define crypto_core_hsalsa20 crypto_core_hsalsa20_tweet

extern int crypto_hashblocks_sha512_tweet(
	unsigned char *state, nackle_t *input);

#define crypto_hashblocks crypto_hashblocks_sha512_tweet

#define crypto_hash_BYTES (64)

extern int crypto_hash_sha512_tweet(
	nackle_t *io);

#define crypto_hash crypto_hash_sha512_tweet

extern int crypto_onetimeauth_poly1305_tweet(
	nackle_t *io, const unsigned char *key);
extern int crypto_onetimeauth_poly1305_tweet_verify(
	const unsigned char *authenticator, nackle_t *input, const unsigned char *key);

#define crypto_onetimeauth crypto_onetimeauth_poly1305_tweet
#define crypto_onetimeauth_verify crypto_onetimeauth_poly1305_tweet_verify

extern int crypto_scalarmult_curve25519_tweet(
	unsigned char *result, const unsigned char *scalar, const unsigned char *point);
extern int crypto_scalarmult_curve25519_tweet_base(
	unsigned char *result, const unsigned char *scalar);

#define crypto_scalarmult crypto_scalarmult_curve25519_tweet
#define crypto_scalarmult_base crypto_scalarmult_curve25519_tweet_base

/* Secretbox streams ciphertext followed by a 16-byte authenticator. */
extern int crypto_secretbox_xsalsa20poly1305_tweet(
	nackle_t *io,
	const unsigned char *nonce, const unsigned char *key);
extern int crypto_secretbox_xsalsa20poly1305_tweet_open(
	nackle_t *io,
	const unsigned char *nonce, const unsigned char *key);

#define crypto_secretbox crypto_secretbox_xsalsa20poly1305_tweet
#define crypto_secretbox_open crypto_secretbox_xsalsa20poly1305_tweet_open

#define crypto_sign_PUBLICKEYBYTES (32)
#define crypto_sign_SECRETKEYBYTES (64)
#define crypto_sign_BYTES (64)

/* Streaming signatures are encoded as R || message || S. */
extern int crypto_sign_ed25519_tweet(
	nackle_t *io,
	const unsigned char *secret_key);
extern int crypto_sign_ed25519_tweet_open(
	nackle_t *io,
	const unsigned char *public_key);
extern int crypto_sign_ed25519_tweet_keypair(
	unsigned char *public_key, unsigned char *secret_key);
extern int crypto_sign_ed25519_tweet_seed_keypair(
	unsigned char *public_key, unsigned char *secret_key,
	const unsigned char *seed);

#define crypto_sign crypto_sign_ed25519_tweet
#define crypto_sign_open crypto_sign_ed25519_tweet_open
#define crypto_sign_keypair crypto_sign_ed25519_tweet_keypair
#define crypto_sign_seed_keypair crypto_sign_ed25519_tweet_seed_keypair

/* Keystream-only calls consume input to determine output length; XOR calls transform input. */
extern int crypto_stream_xsalsa20_tweet(
	nackle_t *io,
	const unsigned char *nonce, const unsigned char *key);
extern int crypto_stream_xsalsa20_tweet_xor(
	nackle_t *io,
	const unsigned char *nonce, const unsigned char *key);
extern int crypto_stream_salsa20_tweet(
	nackle_t *io,
	const unsigned char *nonce, const unsigned char *key);
extern int crypto_stream_salsa20_tweet_xor(
	nackle_t *io,
	const unsigned char *nonce, const unsigned char *key);

#define crypto_stream crypto_stream_xsalsa20_tweet
#define crypto_stream_xor crypto_stream_xsalsa20_tweet_xor
#define crypto_stream_salsa20 crypto_stream_salsa20_tweet
#define crypto_stream_salsa20_xor crypto_stream_salsa20_tweet_xor

extern int crypto_verify_16_tweet(const unsigned char *first, const unsigned char *second);
extern int crypto_verify_32_tweet(const unsigned char *first, const unsigned char *second);

#define crypto_verify_16 crypto_verify_16_tweet
#define crypto_verify_32 crypto_verify_32_tweet

#endif
