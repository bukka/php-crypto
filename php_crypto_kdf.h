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

#ifndef PHP_CRYPTO_KDF_H
#define PHP_CRYPTO_KDF_H

#include "php.h"
#include "php_crypto.h"

#include <openssl/kdf.h>

typedef struct {
	EVP_KDF *kdf;
	/* parameters passed to the constructor */
	HashTable *params;
	zend_object std;
} php_crypto_kdf_object;

static inline php_crypto_kdf_object *php_crypto_kdf_from_obj(zend_object *obj)
{
	return (php_crypto_kdf_object *) ((char *) obj - offsetof(php_crypto_kdf_object, std));
}

#define Z_CRYPTO_KDF_P(zv) php_crypto_kdf_from_obj(Z_OBJ_P(zv))

/* Exceptions */
PHP_CRYPTO_EXCEPTION_EXPORT(KDF)

/* CLASSES */

/* Class entries */
extern PHP_CRYPTO_API zend_class_entry *php_crypto_kdf_ce;

/* USER METHODS */

/* Module init for Crypto KDF */
PHP_MINIT_FUNCTION(crypto_kdf);

#endif /* PHP_CRYPTO_KDF_H */
