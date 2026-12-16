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

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "php_ini.h"
#include "zend_exceptions.h"
#include "ext/standard/info.h"
#include "php_crypto.h"
#include "php_crypto_hash.h"
#include "php_crypto_mac.h"
#include "php_crypto_cipher.h"
#include "php_crypto_base64.h"
#include "php_crypto_stream.h"
#include "php_crypto_rand.h"
#include "php_crypto_kdf.h"
#include "php_crypto_params.h"
#include "php_crypto_pkey.h"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#if PHP_VERSION_ID < 80000
#include "crypto_legacy_arginfo.h"
#else
#include "crypto_arginfo.h"
#endif

ZEND_DECLARE_MODULE_GLOBALS(crypto)

/* {{{ crypto_module_entry
 */
zend_module_entry crypto_module_entry = {
	STANDARD_MODULE_HEADER,
	"crypto",
	NULL, /* functions */
	PHP_MINIT(crypto),
	PHP_MSHUTDOWN(crypto),
	PHP_RINIT(crypto),
	NULL,
	PHP_MINFO(crypto),
	PHP_CRYPTO_VERSION,
	PHP_MODULE_GLOBALS(crypto),
	PHP_GINIT(crypto),
	NULL,
	NULL,
	STANDARD_MODULE_PROPERTIES_EX
};
/* }}} */

#ifdef COMPILE_DL_CRYPTO
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
#endif
ZEND_GET_MODULE(crypto)
#endif

/* Base exception */
PHP_CRYPTO_EXCEPTION_DEFINE(Crypto)

/* OpenSSL error */
PHP_CRYPTO_API zend_class_entry *php_crypto_openssl_error_ce;

/* {{{ PHP_MINIT_FUNCTION
 */
PHP_MINIT_FUNCTION(crypto)
{
	/* Register OpenSSL error */
	php_crypto_openssl_error_ce = register_class_Crypto_OpenSSLError();

	/* Register base exception */
	PHP_CRYPTO_EXCEPTION_CE(Crypto) = register_class_Crypto_CryptoException(zend_ce_exception);

	/* Init OpenSSL algorithms so their names can be listed by getAlgorithms methods */
	OPENSSL_init_crypto(OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS, NULL);

	PHP_MINIT(crypto_params)(INIT_FUNC_ARGS_PASSTHRU);
	PHP_MINIT(crypto_cipher)(INIT_FUNC_ARGS_PASSTHRU);
	PHP_MINIT(crypto_hash)(INIT_FUNC_ARGS_PASSTHRU);
	PHP_MINIT(crypto_mac)(INIT_FUNC_ARGS_PASSTHRU);
	PHP_MINIT(crypto_base64)(INIT_FUNC_ARGS_PASSTHRU);
	PHP_MINIT(crypto_stream)(INIT_FUNC_ARGS_PASSTHRU);
	PHP_MINIT(crypto_rand)(INIT_FUNC_ARGS_PASSTHRU);
	PHP_MINIT(crypto_kdf)(INIT_FUNC_ARGS_PASSTHRU);

	return PHP_MINIT(crypto_pkey)(INIT_FUNC_ARGS_PASSTHRU);
}
/* }}} */

/* {{{ PHP_GINIT_FUNCTION
*/
PHP_GINIT_FUNCTION(crypto)
{
#if defined(ZTS) && defined(COMPILE_DL_CRYPTO)
	ZEND_TSRMLS_CACHE_UPDATE();
#endif
	crypto_globals->error_action = PHP_CRYPTO_ERROR_ACTION_EXCEPTION;
	crypto_globals->stream_context = NULL;
}
/* }}} */

/* {{{ PHP_RINIT_FUNCTION
 */
PHP_RINIT_FUNCTION(crypto)
{
#if defined(ZTS) && defined(COMPILE_DL_CRYPTO)
	ZEND_TSRMLS_CACHE_UPDATE();
#endif
	/* the previous request might have bailed out before the action was restored */
	PHP_CRYPTO_G(error_action) = PHP_CRYPTO_ERROR_ACTION_EXCEPTION;
	PHP_CRYPTO_G(stream_context) = NULL;

	return SUCCESS;
}
/* }}} */

/* {{{ PHP_MSHUTDOWN_FUNCTION
 */
PHP_MSHUTDOWN_FUNCTION(crypto)
{
	PHP_MSHUTDOWN(crypto_pkey)(SHUTDOWN_FUNC_ARGS_PASSTHRU);
	PHP_MSHUTDOWN(crypto_stream)(SHUTDOWN_FUNC_ARGS_PASSTHRU);

	return SUCCESS;
}
/* }}} */

/* {{{ PHP_MINFO_FUNCTION
 */
PHP_MINFO_FUNCTION(crypto)
{
	php_info_print_table_start();
	php_info_print_table_row(2, "Crypto Support", "enabled");
	php_info_print_table_row(2, "Crypto Version", PHP_CRYPTO_VERSION);
	php_info_print_table_row(2, "OpenSSL Library Version", OpenSSL_version(OPENSSL_VERSION));
	php_info_print_table_row(2, "OpenSSL Header Version", OPENSSL_VERSION_TEXT);
	php_info_print_table_end();
}
/* }}} */

/* {{{ php_crypto_str_size_to_int */
PHP_CRYPTO_API int php_crypto_str_size_to_int(
		size_t size_len, int *int_len)
{
	if (size_len > INT_MAX) {
		return FAILURE;
	}
	*int_len = (int) size_len;
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_long_to_int */
PHP_CRYPTO_API int php_crypto_long_to_int(
		zend_long plv, int *lv)
{
	if (plv > INT_MAX || plv < INT_MIN) {
		return FAILURE;
	}
	*lv = (int) plv;
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_clear_openssl_errors */
PHP_CRYPTO_API void php_crypto_clear_openssl_errors(void)
{
	ERR_clear_error();
}
/* }}} */

/* {{{ php_crypto_openssl_error_reason */
PHP_CRYPTO_API const char *php_crypto_openssl_error_reason(unsigned long code)
{
	const char *reason;

	/* OpenSSL does not return the reason for system errors */
	if (ERR_SYSTEM_ERROR(code)) {
		return strerror(ERR_GET_REASON(code));
	}
	reason = ERR_reason_error_string(code);

	return reason ? reason : "unknown error";
}
/* }}} */

/* {{{ php_crypto_openssl_error_message */
PHP_CRYPTO_API zend_string *php_crypto_openssl_error_message(const char *message)
{
	unsigned long code = ERR_peek_error();
	zend_string *result = code ?
			strpprintf(0, "%s (%s)", message, php_crypto_openssl_error_reason(code)) :
			zend_string_init(message, strlen(message), 0);

	php_crypto_clear_openssl_errors();

	return result;
}
/* }}} */

/* {{{ php_crypto_fetch_openssl_errors */
PHP_CRYPTO_API void php_crypto_fetch_openssl_errors(zval *errors)
{
	unsigned long code;
	const char *file, *function, *data, *library;
	int line, flags;

	array_init(errors);
	while ((code = ERR_get_error_all(&file, &line, &function, &data, &flags)) != 0) {
		zval error;
		char message[256];

		ERR_error_string_n(code, message, sizeof(message));
		library = ERR_lib_error_string(code);

		object_init_ex(&error, php_crypto_openssl_error_ce);
#define PHP_CRYPTO_OPENSSL_ERROR_SET_STRING(name, value) \
		zend_update_property_string(php_crypto_openssl_error_ce, \
				PHP_CRYPTO_OBJ_FOR_PROP(&error), name, sizeof(name) - 1, value)
#define PHP_CRYPTO_OPENSSL_ERROR_SET_LONG(name, value) \
		zend_update_property_long(php_crypto_openssl_error_ce, \
				PHP_CRYPTO_OBJ_FOR_PROP(&error), name, sizeof(name) - 1, value)

		PHP_CRYPTO_OPENSSL_ERROR_SET_LONG("code", (zend_long) code);
		PHP_CRYPTO_OPENSSL_ERROR_SET_STRING("message", message);
		PHP_CRYPTO_OPENSSL_ERROR_SET_STRING("library", library ? library : "");
		PHP_CRYPTO_OPENSSL_ERROR_SET_STRING("reason", php_crypto_openssl_error_reason(code));
		PHP_CRYPTO_OPENSSL_ERROR_SET_STRING("data", data && (flags & ERR_TXT_STRING) ? data : "");
		PHP_CRYPTO_OPENSSL_ERROR_SET_STRING("function", function ? function : "");
		PHP_CRYPTO_OPENSSL_ERROR_SET_STRING("file", file ? file : "");
		PHP_CRYPTO_OPENSSL_ERROR_SET_LONG("line", line);

#undef PHP_CRYPTO_OPENSSL_ERROR_SET_STRING
#undef PHP_CRYPTO_OPENSSL_ERROR_SET_LONG

		add_next_index_zval(errors, &error);
	}
}
/* }}} */

/* {{{ proto array Crypto\CryptoException::getOpenSSLErrors()
	Returns OpenSSL errors that were emitted when the exception was thrown */
PHP_METHOD(Crypto_CryptoException, getOpenSSLErrors)
{
	zval *errors;
	zval rv;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	errors = zend_read_property(PHP_CRYPTO_EXCEPTION_CE(Crypto), PHP_CRYPTO_OBJ_FOR_PROP(ZEND_THIS),
			"openSSLErrors", sizeof("openSSLErrors")-1, 0, &rv);
	if (Z_TYPE_P(errors) != IS_ARRAY) {
		RETURN_EMPTY_ARRAY();
	}
	RETURN_ZVAL(errors, 1, 0);
}
/* }}} */

/* {{{ php_crypto_throw */
static void php_crypto_throw(zend_class_entry *exc_ce, const char *message, long code)
{
	zval errors, exception;

	php_crypto_fetch_openssl_errors(&errors);
	ZVAL_OBJ(&exception, zend_throw_exception(exc_ce, message, code));
	if (zend_hash_num_elements(Z_ARRVAL(errors)) > 0) {
		zend_update_property(PHP_CRYPTO_EXCEPTION_CE(Crypto), PHP_CRYPTO_OBJ_FOR_PROP(&exception),
				"openSSLErrors", sizeof("openSSLErrors")-1, &errors);
	}
	zval_ptr_dtor(&errors);
}
/* }}} */

/* {{{ php_crypto_verror */
PHP_CRYPTO_API void php_crypto_verror(const php_crypto_error_info *info, zend_class_entry *exc_ce,
		php_crypto_error_action action, int ignore_args, const char *name, va_list args)
{
	const php_crypto_error_info *ei = NULL;
	char *message = NULL;
	zend_string *full_message;
	long code = 1;

	if (action == PHP_CRYPTO_ERROR_ACTION_GLOBAL) {
		action = PHP_CRYPTO_G(error_action);
	} else if (action == PHP_CRYPTO_ERROR_ACTION_SILENT) {
		php_crypto_clear_openssl_errors();
		return;
	}

	while (info->name != NULL) {
		if (*info->name == *name && !strncmp(info->name, name, strlen(info->name))) {
			ei = info;
			break;
		}
		info++;
		code++;
	}

	if (!ei) {
		php_error_docref(NULL, E_WARNING, "Invalid error message");
		return;
	}
	if (!ignore_args) {
		vspprintf(&message, 0, ei->msg, args);
	}
	switch (action) {
		case PHP_CRYPTO_ERROR_ACTION_ERROR:
			full_message = php_crypto_openssl_error_message(message ? message : ei->msg);
			php_crypto_stream_emit_error(ei, ZSTR_VAL(full_message));
			zend_string_release(full_message);
			break;
		case PHP_CRYPTO_ERROR_ACTION_EXCEPTION:
			php_crypto_throw(exc_ce, message ? message : ei->msg, code);
			break;
		default:
			break;
	}
	if (message) {
		efree(message);
	}
}
/* }}} */

/* {{{ php_crypto_error_ex */
PHP_CRYPTO_API void php_crypto_error_ex(const php_crypto_error_info *info, zend_class_entry *exc_ce,
		php_crypto_error_action action, int ignore_args, const char *name, ...)
{
	va_list args;
	va_start(args, name);
	php_crypto_verror(info, exc_ce, action, ignore_args, name, args);
	va_end(args);
}
/* }}} */

/* {{{ php_crypto_error */
PHP_CRYPTO_API void php_crypto_error(const php_crypto_error_info *info, zend_class_entry *exc_ce,
		php_crypto_error_action action, int ignore_args, const char *name)
{
	php_crypto_error_ex(info, exc_ce, action, 1, name);
}
/* }}} */

/*
 * Local variables:
 * tab-width: 4
 * c-basic-offset: 4
 * End:
 * vim600: noet sw=4 ts=4 fdm=marker
 * vim<600: noet sw=4 ts=4
 */
