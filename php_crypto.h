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

#ifndef PHP_CRYPTO_H
#define PHP_CRYPTO_H

extern zend_module_entry crypto_module_entry;
#define phpext_crypto_ptr &crypto_module_entry

#ifdef PHP_WIN32
#	define PHP_CRYPTO_API __declspec(dllexport)
#elif defined(__GNUC__) && __GNUC__ >= 4
#	define PHP_CRYPTO_API __attribute__ ((visibility("default")))
#else
#	define PHP_CRYPTO_API
#endif

/* always inline even in debug mode */
#if defined(__GNUC__) && __GNUC__ >= 3
#define php_crypto_always_inline inline __attribute__((always_inline))
#else
#define php_crypto_always_inline inline
#endif

#include <stdbool.h>
#include <stddef.h>
#include "php.h"

#if PHP_VERSION_ID < 70400
#error "The crypto extension requires PHP 7.4 or newer"
#endif

#include <openssl/opensslv.h>
#include <openssl/evp.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "The crypto extension requires OpenSSL 3.0 or newer"
#endif

/* Crypto version */
#define PHP_CRYPTO_VERSION "0.3.2"


/* PHP VERSIONS COMPATIBILITY */

/* The flag from stub is used since PHP 8.1. The handlers are inherited so it needs
 * to be used before registering of the child classes. */
#if PHP_VERSION_ID < 80100
#include "zend_interfaces.h"
#define PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(_ce) do { \
		(_ce)->serialize = zend_class_serialize_deny; \
		(_ce)->unserialize = zend_class_unserialize_deny; \
	} while (0)
#else
#define PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(_ce)
#endif

#if PHP_VERSION_ID < 80200
#include "ext/standard/php_string.h"
#define php_crypto_str_toupper php_strtoupper
#else
#define php_crypto_str_toupper zend_str_toupper
#endif

/* Object handlers and property functions accept zend_object instead of zval since PHP 8.0 */
#if PHP_VERSION_ID < 80000
typedef zval php_crypto_handler_object;
#define PHP_CRYPTO_HANDLER_OBJ(handler_object) Z_OBJ_P(handler_object)
#define PHP_CRYPTO_OBJ_FOR_PROP(zv) (zv)
#else
typedef zend_object php_crypto_handler_object;
#define PHP_CRYPTO_HANDLER_OBJ(handler_object) (handler_object)
#define PHP_CRYPTO_OBJ_FOR_PROP(zv) Z_OBJ_P(zv)
#endif


/* NUMERIC CONVERSIONS */
PHP_CRYPTO_API int php_crypto_str_size_to_int(
		size_t size_len, int *int_len);
PHP_CRYPTO_API int php_crypto_long_to_int(
		zend_long plv, int *lv);


/* ERROR TYPES */

/* Errors info structure */
typedef struct {
	const char *name;
	const char *msg;
	int level;
} php_crypto_error_info;

/* Error processing action */
typedef enum {
	PHP_CRYPTO_ERROR_ACTION_GLOBAL = 0,
	PHP_CRYPTO_ERROR_ACTION_SILENT,
	PHP_CRYPTO_ERROR_ACTION_EXCEPTION,
	PHP_CRYPTO_ERROR_ACTION_ERROR
} php_crypto_error_action;

/* Processes error msg and either throw exception,
 * emits error or do nothing (it depends on action) */
PHP_CRYPTO_API void php_crypto_verror(
		const php_crypto_error_info *info, zend_class_entry *exc_ce,
		php_crypto_error_action action, int ignore_args,
		const char *name, va_list args);
/* Main error function with arguments */
PHP_CRYPTO_API void php_crypto_error_ex(
		const php_crypto_error_info *info, zend_class_entry *exc_ce,
		php_crypto_error_action action, int ignore_args,
		const char *name, ...);
/* Main error function without arguments */
PHP_CRYPTO_API void php_crypto_error(
		const php_crypto_error_info *info, zend_class_entry *exc_ce,
		php_crypto_error_action action, int ignore_args,
		const char *name);

/* OpenSSL errors
 * The OpenSSL error queue is shared with other extensions so it has to be cleared before calling
 * any function that can emit error. It makes sure that the errors come from the current call. */
PHP_CRYPTO_API void php_crypto_clear_openssl_errors(void);
/* Returns reason of the OpenSSL error */
PHP_CRYPTO_API const char *php_crypto_openssl_error_reason(unsigned long code);
/* Returns message with the reason of the oldest OpenSSL error (if any) and clears the queue */
PHP_CRYPTO_API zend_string *php_crypto_openssl_error_message(const char *message);
/* Moves errors from the OpenSSL error queue to the array of Crypto\OpenSSLError objects */
PHP_CRYPTO_API void php_crypto_fetch_openssl_errors(zval *errors);

/* Macros for crypto exceptions info */

#define PHP_CRYPTO_EXCEPTION_CE(ename) \
	php_crypto_##ename##Exception_ce

#define PHP_CRYPTO_EXCEPTION_EXPORT(ename) \
	extern PHP_CRYPTO_API zend_class_entry *PHP_CRYPTO_EXCEPTION_CE(ename);

#define PHP_CRYPTO_EXCEPTION_DEFINE(ename) \
	PHP_CRYPTO_API zend_class_entry *PHP_CRYPTO_EXCEPTION_CE(ename);

/* Macros for error info */

#define PHP_CRYPTO_ERROR_INFO_NAME(ename) \
	php_crypto_error_info_##ename

#define PHP_CRYPTO_ERROR_INFO_BEGIN(ename) \
	php_crypto_error_info PHP_CRYPTO_ERROR_INFO_NAME(ename)[] = {

#define PHP_CRYPTO_ERROR_INFO_ENTRY_EX(einame, eimsg, eilevel) \
	{ #einame, eimsg, eilevel },

#define PHP_CRYPTO_ERROR_INFO_ENTRY(einame, eimsg) \
	PHP_CRYPTO_ERROR_INFO_ENTRY_EX(einame, eimsg, E_WARNING)

#define PHP_CRYPTO_ERROR_INFO_END() \
	{ NULL, NULL, 0} };
#define PHP_CRYPTO_ERROR_INFO_EXPORT(ename) \
		extern php_crypto_error_info PHP_CRYPTO_ERROR_INFO_NAME(ename)[];

#define PHP_CRYPTO_ERROR_INFO_REGISTER(ename) do { \
	long code = 1; \
	php_crypto_error_info *einfo = PHP_CRYPTO_ERROR_INFO_NAME(ename); \
	while (einfo->name != NULL) { \
		zend_declare_class_constant_long(PHP_CRYPTO_EXCEPTION_CE(ename), \
			einfo->name, strlen(einfo->name), code++); \
		einfo++; \
	} } while(0)

/* Macros for wrapping error arguments passed to php_crypto_error* */

#define PHP_CRYPTO_ERROR_ARGS_EX(ename, eexc, eact, einame) \
	PHP_CRYPTO_ERROR_INFO_NAME(ename), eexc, eact, 0, #einame

#define PHP_CRYPTO_ERROR_ARGS(ename, einame) \
	PHP_CRYPTO_ERROR_ARGS_EX(ename, PHP_CRYPTO_EXCEPTION_CE(ename), \
		PHP_CRYPTO_ERROR_ACTION_GLOBAL, einame)

/* Base exception class */
PHP_CRYPTO_EXCEPTION_EXPORT(Crypto)

/* OpenSSL error class */
extern PHP_CRYPTO_API zend_class_entry *php_crypto_openssl_error_ce;


/* GLOBALS */

ZEND_BEGIN_MODULE_GLOBALS(crypto)
	php_crypto_error_action error_action;
	/* context of the currently processed stream (used only for errors) */
	php_stream_context *stream_context;
ZEND_END_MODULE_GLOBALS(crypto)

ZEND_EXTERN_MODULE_GLOBALS(crypto)

#define PHP_CRYPTO_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(crypto, v)

#if defined(ZTS) && defined(COMPILE_DL_CRYPTO)
ZEND_TSRMLS_CACHE_EXTERN()
#endif


/* MODULE FUNCTIONS */

PHP_MINIT_FUNCTION(crypto);
PHP_GINIT_FUNCTION(crypto);
PHP_RINIT_FUNCTION(crypto);
PHP_MSHUTDOWN_FUNCTION(crypto);
PHP_MINFO_FUNCTION(crypto);


#endif	/* PHP_CRYPTO_H */

/*
 * Local variables:
 * tab-width: 4
 * c-basic-offset: 4
 * End:
 * vim600: noet sw=4 ts=4 fdm=marker
 * vim<600: noet sw=4 ts=4
 */
