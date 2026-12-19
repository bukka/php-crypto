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

#ifndef PHP_CRYPTO_PARAMS_H
#define PHP_CRYPTO_PARAMS_H

#include "php.h"
#include "php_crypto.h"

#include <openssl/params.h>

/* Class entries */
extern PHP_CRYPTO_API zend_class_entry *php_crypto_param_ce;

/* Module init for Crypto Param */
PHP_MINIT_FUNCTION(crypto_params);

/* Creates OpenSSL parameters from the PHP array using the list of parameters settable by the
 * algorithm. The excluded parameters are handled as not supported. Integers without a size limit
 * (e.g. RSA modulus) can be passed as big endian strings. The result points to the strings in
 * the array and has to be freed by efree. If it fails, then the error is emitted and NULL is
 * returned. The error info has to contain PARAM_NOT_SUPPORTED, PARAM_TYPE_INVALID and
 * PARAM_VALUE_INVALID that accept the parameter name. The second optional argument of
 * PARAM_NOT_SUPPORTED is a list of supported parameters. */
PHP_CRYPTO_API OSSL_PARAM *php_crypto_params_create(const OSSL_PARAM *settable,
		const char *const *excluded, HashTable *values, const php_crypto_error_info *info,
		zend_class_entry *exc_ce);

/* Emits PARAM_NOT_SUPPORTED error with the name and the list of supported parameters */
PHP_CRYPTO_API void php_crypto_params_error_not_supported(const OSSL_PARAM *settable,
		const char *const *excluded, const char *name, const php_crypto_error_info *info,
		zend_class_entry *exc_ce);

/* Converts the OpenSSL parameter to the type that php_crypto_params_create accepts for
 * the supplied parameter definition */
PHP_CRYPTO_API int php_crypto_param_get_value(
		const OSSL_PARAM *def, const OSSL_PARAM *param, zval *value);

/* Names of the algorithms */
typedef struct {
	bool aliases;
	char *prefix;
	size_t prefix_len;
	HashTable table;
} php_crypto_names;

/* Callback calling php_crypto_names_add for all provided algorithms */
typedef void (*php_crypto_do_all_provided_t)(php_crypto_names *names);

/* Adds name - it can be used as a callback for EVP_*_names_do_all */
PHP_CRYPTO_API void php_crypto_names_add(const char *name, void *arg);

/* Implementation of getAlgorithms for algorithms that are available only in providers */
PHP_CRYPTO_API void php_crypto_fn_get_provided_names(
		INTERNAL_FUNCTION_PARAMETERS, php_crypto_do_all_provided_t do_all_provided);

#endif /* PHP_CRYPTO_PARAMS_H */
