/* This is a generated file, edit crypto_base64.stub.php instead.
 * Stub hash: f165ad8e15313cb8a6311be7838c8ecd5b63fc74 */

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_Base64_encode, 0, 0, 1)
	ZEND_ARG_TYPE_INFO(0, data, IS_STRING, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_Base64_decode arginfo_class_Crypto_Base64_encode

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_Base64___construct, 0, 0, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_Base64_encodeUpdate arginfo_class_Crypto_Base64_encode

#define arginfo_class_Crypto_Base64_encodeFinish arginfo_class_Crypto_Base64___construct

#define arginfo_class_Crypto_Base64_decodeUpdate arginfo_class_Crypto_Base64_encode

#define arginfo_class_Crypto_Base64_decodeFinish arginfo_class_Crypto_Base64___construct

ZEND_METHOD(Crypto_Base64, encode);
ZEND_METHOD(Crypto_Base64, decode);
ZEND_METHOD(Crypto_Base64, __construct);
ZEND_METHOD(Crypto_Base64, encodeUpdate);
ZEND_METHOD(Crypto_Base64, encodeFinish);
ZEND_METHOD(Crypto_Base64, decodeUpdate);
ZEND_METHOD(Crypto_Base64, decodeFinish);

static const zend_function_entry class_Crypto_Base64_methods[] = {
	ZEND_ME(Crypto_Base64, encode, arginfo_class_Crypto_Base64_encode, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Base64, decode, arginfo_class_Crypto_Base64_decode, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Base64, __construct, arginfo_class_Crypto_Base64___construct, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Base64, encodeUpdate, arginfo_class_Crypto_Base64_encodeUpdate, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Base64, encodeFinish, arginfo_class_Crypto_Base64_encodeFinish, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Base64, decodeUpdate, arginfo_class_Crypto_Base64_decodeUpdate, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Base64, decodeFinish, arginfo_class_Crypto_Base64_decodeFinish, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static zend_class_entry *register_class_Crypto_Base64Exception(zend_class_entry *class_entry_Crypto_CryptoException)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "Base64Exception", NULL);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Crypto_CryptoException, 0);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Crypto_CryptoException);
#endif

	return class_entry;
}

static zend_class_entry *register_class_Crypto_Base64(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "Base64", class_Crypto_Base64_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
#if (PHP_VERSION_ID >= 80100)
	class_entry->ce_flags |= ZEND_ACC_NOT_SERIALIZABLE;
#elif (PHP_VERSION_ID >= 80000)
	class_entry->ce_flags |= 0;
#endif
#endif

	return class_entry;
}
