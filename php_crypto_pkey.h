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


#ifndef PHP_CRYPTO_PKEY_H
#define PHP_CRYPTO_PKEY_H

#include "php.h"
#include "php_crypto.h"

#include <openssl/evp.h>

/* Object of all key classes and domain parameters. The key is never changed. */
typedef struct {
	EVP_PKEY *pkey;
	zend_object std;
} php_crypto_pkey_object;

static inline php_crypto_pkey_object *php_crypto_pkey_from_obj(zend_object *obj)
{
	return (php_crypto_pkey_object *) ((char *) obj - offsetof(php_crypto_pkey_object, std));
}

#define Z_CRYPTO_PKEY_P(zv) php_crypto_pkey_from_obj(Z_OBJ_P(zv))

/* Exceptions */
PHP_CRYPTO_EXCEPTION_EXPORT(PKey)

/* CLASSES */

/* Class entries */
extern PHP_CRYPTO_API zend_class_entry *php_crypto_pkey_ce;
extern PHP_CRYPTO_API zend_class_entry *php_crypto_private_key_ce;
extern PHP_CRYPTO_API zend_class_entry *php_crypto_public_key_ce;
extern PHP_CRYPTO_API zend_class_entry *php_crypto_encapsulation_ce;
extern PHP_CRYPTO_API zend_class_entry *php_crypto_domain_parameters_ce;

/* USER METHODS */

/* Module init and shutdown for Crypto PKey */
PHP_MINIT_FUNCTION(crypto_pkey);
PHP_MSHUTDOWN_FUNCTION(crypto_pkey);

#endif	/* PHP_CRYPTO_PKEY_H */

/*
 * Local variables:
 * tab-width: 4
 * c-basic-offset: 4
 * End:
 * vim600: noet sw=4 ts=4 fdm=marker
 * vim<600: noet sw=4 ts=4
 */
