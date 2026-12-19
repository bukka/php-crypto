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

#include "php.h"
#include "php_crypto.h"
#include "php_crypto_object.h"

#include <openssl/objects.h>

/* do all parameter structure */
typedef struct {
	bool aliases;
	char *prefix;
	size_t prefix_len;
	zval *return_value;
} php_crypto_object_do_all_param;

static void php_crypto_object_do_all(const OBJ_NAME *name, void *arg)
{
	php_crypto_object_do_all_param *pp = (php_crypto_object_do_all_param *) arg;
	if ((pp->aliases || name->alias == 0)
			&& (!pp->prefix || !strncasecmp(name->name, pp->prefix, pp->prefix_len))) {
		add_next_index_string(pp->return_value, name->name);
	}
}

PHP_CRYPTO_API void php_crypto_object_fn_get_names(INTERNAL_FUNCTION_PARAMETERS, int type)
{
	php_crypto_object_do_all_param param = { 0, NULL, 0, return_value };

	if (zend_parse_parameters(
				ZEND_NUM_ARGS(), "|bs", &param.aliases, &param.prefix, &param.prefix_len)
			== FAILURE) {
		return;
	}
	array_init(return_value);
	OBJ_NAME_do_all_sorted(type, php_crypto_object_do_all, &param);
}
