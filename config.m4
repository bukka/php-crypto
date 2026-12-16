dnl config.m4 for extension crypto

PHP_ARG_WITH([crypto],
  [for crypto support],
  [AS_HELP_STRING([--with-crypto],
    [Include crypto support])])

if test "$PHP_CRYPTO" != "no"; then
  PKG_CHECK_MODULES([CRYPTO], [libcrypto >= 3.0.0])

  PHP_EVAL_INCLINE([$CRYPTO_CFLAGS])
  PHP_EVAL_LIBLINE([$CRYPTO_LIBS], [CRYPTO_SHARED_LIBADD])
  PHP_SUBST([CRYPTO_SHARED_LIBADD])

  AC_DEFINE([HAVE_CRYPTOLIB], [1], [Enable objective OpenSSL Crypto wrapper])

  PHP_NEW_EXTENSION([crypto], m4_normalize([
      crypto.c
      crypto_object.c
      crypto_cipher.c
      crypto_hash.c
      crypto_mac.c
      crypto_kdf.c
      crypto_params.c
      crypto_pkey.c
      crypto_base64.c
      crypto_stream.c
      crypto_rand.c
    ]),
    [$ext_shared],,
    [-DZEND_ENABLE_STATIC_TSRMLS_CACHE=1])
fi
