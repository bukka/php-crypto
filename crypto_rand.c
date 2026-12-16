/*
  +----------------------------------------------------------------------+
  | Copyright (c) 2013-2016 Jakub Zelenka                                |
  +----------------------------------------------------------------------+
  | This source file is subject to version 3.01 of the PHP license,      |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.php.net/license/3_01.txt                                  |
  | If you did not receive a copy of the PHP license and are unable to   |
  | obtain it through the world-wide-web, please send a note to          |
  | license@php.net so we can mail you a copy immediately.               |
  +----------------------------------------------------------------------+
  | Author: Jakub Zelenka <bukka@php.net>                                |
  +----------------------------------------------------------------------+
*/

#include "php.h"
#include "php_crypto.h"
#include "php_crypto_rand.h"
#include "zend_exceptions.h"

#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/randerr.h>

#if PHP_VERSION_ID < 80000
#include "crypto_rand_legacy_arginfo.h"
#else
#include "crypto_rand_arginfo.h"
#endif

PHP_CRYPTO_EXCEPTION_DEFINE(Rand)
PHP_CRYPTO_ERROR_INFO_BEGIN(Rand)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	GENERATE_PREDICTABLE,
	"The PRNG state is not yet unpredictable"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FILE_WRITE_PREDICTABLE,
	"The bytes written were generated without appropriate seed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	REQUESTED_BYTES_NUMBER_TOO_HIGH,
	"The requested number of bytes is too high"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	SEED_LENGTH_TOO_HIGH,
	"The supplied seed length is too high"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FILE_LOAD_FAILED,
	"Loading of the random data from the file failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FILE_WRITE_FAILED,
	"Writing of the random data to the file failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FILE_NOT_ALLOWED,
	"The file is not within the paths allowed by open_basedir"
)
PHP_CRYPTO_ERROR_INFO_END()

/* class entry */
PHP_CRYPTO_API zend_class_entry *php_crypto_rand_ce;

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_rand)
{
	/* Rand class */
	php_crypto_rand_ce = register_class_Crypto_Rand();
	PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(php_crypto_rand_ce);

	/* RandException class */
	PHP_CRYPTO_EXCEPTION_CE(Rand) = register_class_Crypto_RandException(PHP_CRYPTO_EXCEPTION_CE(Crypto));
	PHP_CRYPTO_ERROR_INFO_REGISTER(Rand);

	return SUCCESS;
}
/* }}} */

/* {{{ proto static string Crypto\Rand::generate(
			int $num, bool $must_be_strong = true,
			&bool $returned_strong_result = true)
	Generates pseudo random bytes */
PHP_METHOD(Crypto_Rand, generate)
{
	zend_long num_long;
	int num;
	zend_string *buf;
	zval *zstrong_result = NULL;
	bool must_be_strong = 1;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "l|bz/",
				&num_long, &must_be_strong, &zstrong_result) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	if (php_crypto_long_to_int(num_long, &num) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Rand, REQUESTED_BYTES_NUMBER_TOO_HIGH));
		RETURN_FALSE;
	}


	buf = zend_string_alloc(num, 0);

	if (RAND_bytes((unsigned char *) ZSTR_VAL(buf), num) != 1) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Rand, GENERATE_PREDICTABLE));
		zend_string_release(buf);
		RETURN_FALSE;
	}
	if (zstrong_result) {
		ZVAL_BOOL(zstrong_result, 1);
	}
	ZSTR_VAL(buf)[num] = '\0';
	RETURN_STR(buf);
}
/* }}} */

/* {{{ proto static void Crypto\Rand::seed(
			string $buf, float $entropy = (float) strlen($buf))
	Mixes bytes in $buf into PRNG state */
PHP_METHOD(Crypto_Rand, seed)
{
	char *buf;
	size_t buf_str_size;
	int buf_len;
	double entropy;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|d",
				&buf, &buf_str_size, &entropy) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	if (php_crypto_str_size_to_int(buf_str_size, &buf_len) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Rand, SEED_LENGTH_TOO_HIGH));
		RETURN_NULL();
	}

	if (ZEND_NUM_ARGS() == 1) {
		entropy = (double) buf_len;
	}

	RAND_add(buf, buf_len, entropy);
}
/* }}} */

/* {{{ proto static void Crypto\Rand::cleanup()
   Cleans up PRNG state */
PHP_METHOD(Crypto_Rand, cleanup)
{
	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}
	/* OpenSSL manages the PRNG state itself so there is nothing to clean up */
	RETURN_NULL();
}
/* }}} */

/* {{{ proto static int Crypto\Rand::loadFile(string $filename, int $max_bytes = -1)
	Reads a number of bytes from file $filename and adds them
	to the PRNG. If max_bytes is non-negative, up to to max_bytes
	are read; if $max_bytes is negative, the complete file is read */
PHP_METHOD(Crypto_Rand, loadFile)
{
	char *path, *realpath;
	size_t path_len;
	zend_long max_bytes_len = -1;
	int max_bytes, bytes_read;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "p|l",
			&path, &path_len, &max_bytes_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	if (php_crypto_long_to_int(max_bytes_len, &max_bytes) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Rand, REQUESTED_BYTES_NUMBER_TOO_HIGH));
		RETURN_FALSE;
	}

	if (max_bytes < -1) {
		max_bytes = -1;
	}

	if (php_check_open_basedir_ex(path, 0)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Rand, FILE_NOT_ALLOWED));
		RETURN_FALSE;
	}

	realpath = expand_filepath(path, NULL);
	bytes_read = realpath ? RAND_load_file(realpath, max_bytes) : -1;
	if (realpath) {
		efree(realpath);
	}
	if (bytes_read < 0) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Rand, FILE_LOAD_FAILED));
		RETURN_FALSE;
	}
	RETURN_LONG(bytes_read);
}
/* }}} */


/* {{{ proto static int Crypto\Rand::writeFile(string $filename)
	Writes a number of random bytes (currently 1024) to file $filename
	which can be used to initializethe PRNG by calling
	Crypto\Rand::loadFile() in a later session */
PHP_METHOD(Crypto_Rand, writeFile)
{
	char *path, *realpath;
	size_t path_len;
	int bytes_written;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "p",
			&path, &path_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	if (php_check_open_basedir_ex(path, 0)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Rand, FILE_NOT_ALLOWED));
		RETURN_FALSE;
	}

	realpath = expand_filepath(path, NULL);
	bytes_written = realpath ? RAND_write_file(realpath) : 0;
	if (realpath) {
		efree(realpath);
	}
	if (bytes_written <= 0) {
		unsigned long code = ERR_peek_last_error();

		/* the result is the same if the file cannot be written and if the generating failed */
		if (bytes_written == 0 || (ERR_GET_LIB(code) == ERR_LIB_RAND &&
				(ERR_GET_REASON(code) == RAND_R_CANNOT_OPEN_FILE ||
				 ERR_GET_REASON(code) == RAND_R_NOT_A_REGULAR_FILE))) {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Rand, FILE_WRITE_FAILED));
		} else {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Rand, FILE_WRITE_PREDICTABLE));
		}
		RETURN_FALSE;
	} else {
		RETURN_LONG((zend_long) bytes_written);
	}
}
/* }}} */
