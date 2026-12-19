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

#ifndef PHP_CRYPTO_OBJ_H
#define PHP_CRYPTO_OBJ_H

#include "php.h"
#include "php_crypto.h"

PHP_CRYPTO_API void php_crypto_object_fn_get_names(INTERNAL_FUNCTION_PARAMETERS, int type);

#endif /* PHP_CRYPTO_OBJ_H */
