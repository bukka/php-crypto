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

#ifndef PHP_CRYPTO_MAC_H
#define PHP_CRYPTO_MAC_H

#include "php.h"
#include "php_crypto.h"

#include <openssl/evp.h>

typedef struct {
	/* the context is set only between init and digest */
	EVP_MAC_CTX *ctx;
	size_t size;
	size_t block_size;
	zend_object std;
} php_crypto_mac_object;

static inline php_crypto_mac_object *php_crypto_mac_from_obj(zend_object *obj)
{
	return (php_crypto_mac_object *) ((char *) obj - offsetof(php_crypto_mac_object, std));
}

#define Z_CRYPTO_MAC_P(zv) php_crypto_mac_from_obj(Z_OBJ_P(zv))

/* Exceptions */
PHP_CRYPTO_EXCEPTION_EXPORT(MAC)
/* Error infos */
PHP_CRYPTO_ERROR_INFO_EXPORT(MAC)

/* CLASSES */

/* Class entries */
extern PHP_CRYPTO_API zend_class_entry *php_crypto_mac_ce;

/* USER METHODS */

/* Module init for Crypto MAC */
PHP_MINIT_FUNCTION(crypto_mac);

#endif	/* PHP_CRYPTO_MAC_H */

/*
 * Local variables:
 * tab-width: 4
 * c-basic-offset: 4
 * End:
 * vim600: noet sw=4 ts=4 fdm=marker
 * vim<600: noet sw=4 ts=4
 */
