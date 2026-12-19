/*
   +----------------------------------------------------------------------+
   | Copyright © Jakub Zelenka and Contributors.                          |
   +----------------------------------------------------------------------+
   | This source file is subject to the Modified BSD License that is      |
   | bundled with this package in the file LICENSE, and is available      |
   | through the World Wide Web at <https://www.php.net/license/>.        |
   |                                                                      |
   | SPDX-License-Identifier: BSD-3-Clause                                |
   +----------------------------------------------------------------------+
   | Author: Jakub Zelenka <bukka@php.net>                                |
   +----------------------------------------------------------------------+
*/

#ifndef PHP_CRYPTO_BASE64_H
#define PHP_CRYPTO_BASE64_H

#include "php.h"
#include "php_crypto.h"

#include <openssl/evp.h>

typedef enum {
	PHP_CRYPTO_BASE64_STATUS_CLEAR,
	PHP_CRYPTO_BASE64_STATUS_ENCODE,
	PHP_CRYPTO_BASE64_STATUS_DECODE
} php_crypto_base64_status;

typedef struct {
	php_crypto_base64_status status;
	EVP_ENCODE_CTX *ctx;
	zend_object std;
} php_crypto_base64_object;

static inline php_crypto_base64_object *php_crypto_base64_from_obj(zend_object *obj)
{
	return (php_crypto_base64_object *) ((char *) obj - offsetof(php_crypto_base64_object, std));
}

#define Z_CRYPTO_BASE64_P(zv) php_crypto_base64_from_obj(Z_OBJ_P(zv))

/* Base64 macros for endoding and decoding context size */
#define PHP_CRYPTO_BASE64_DECODING_SIZE_MIN 50
#define PHP_CRYPTO_BASE64_ENCODING_SIZE_MIN 66

/* Exceptions */
PHP_CRYPTO_EXCEPTION_EXPORT(Base64)
/* Error info */
PHP_CRYPTO_ERROR_INFO_EXPORT(Base64)

/* Class entries */
extern PHP_CRYPTO_API zend_class_entry *php_crypto_base64_ce;

/* Module init for Crypto Base64 */
PHP_MINIT_FUNCTION(crypto_base64);

#endif /* PHP_CRYPTO_BASE64_H */
