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

#ifndef PHP_CRYPTO_RAND_H
#define PHP_CRYPTO_RAND_H

#include "php.h"
#include "php_crypto.h"

#include <openssl/rand.h>

/* Exceptions */
PHP_CRYPTO_EXCEPTION_EXPORT(Rand)
/* Error info */
PHP_CRYPTO_ERROR_INFO_EXPORT(Rand)

/* Class entries */
extern PHP_CRYPTO_API zend_class_entry *php_crypto_rand_ce;

/* Module init for Crypto Rand */
PHP_MINIT_FUNCTION(crypto_rand);

#endif /* PHP_CRYPTO_RAND_H */
