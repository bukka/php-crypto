/* This is a generated file, edit crypto_hash.stub.php instead.
 * Stub hash: 95d68d07192c9087e03473bbcd9da86a22274f01 */

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Hash_getAlgorithms, 0, 0, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, aliases, _IS_BOOL, 0, "false")
	ZEND_ARG_TYPE_INFO(0, prefix, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Hash_hasAlgorithm, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, algorithm, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_Hash___callStatic, 0, 2, Crypto\\Hash, 0)
	ZEND_ARG_TYPE_INFO(0, name, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, arguments, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_Hash___construct, 0, 0, 1)
	ZEND_ARG_TYPE_INFO(0, algorithm, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Hash_getAlgorithmName, 0, 0, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_Hash_update, 0, 1, Crypto\\Hash, 0)
	ZEND_ARG_TYPE_INFO(0, data, IS_STRING, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_Hash_digest arginfo_class_Crypto_Hash_getAlgorithmName

#define arginfo_class_Crypto_Hash_hexdigest arginfo_class_Crypto_Hash_getAlgorithmName

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Hash_getBlockSize, 0, 0, IS_LONG, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_Hash_getSize arginfo_class_Crypto_Hash_getBlockSize

ZEND_METHOD(Crypto_Hash, getAlgorithms);
ZEND_METHOD(Crypto_Hash, hasAlgorithm);
ZEND_METHOD(Crypto_Hash, __callStatic);
ZEND_METHOD(Crypto_Hash, __construct);
ZEND_METHOD(Crypto_Hash, getAlgorithmName);
ZEND_METHOD(Crypto_Hash, update);
ZEND_METHOD(Crypto_Hash, digest);
ZEND_METHOD(Crypto_Hash, hexdigest);
ZEND_METHOD(Crypto_Hash, getBlockSize);
ZEND_METHOD(Crypto_Hash, getSize);

static const zend_function_entry class_Crypto_Hash_methods[] = {
	ZEND_ME(Crypto_Hash, getAlgorithms, arginfo_class_Crypto_Hash_getAlgorithms, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Hash, hasAlgorithm, arginfo_class_Crypto_Hash_hasAlgorithm, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Hash, __callStatic, arginfo_class_Crypto_Hash___callStatic, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Hash, __construct, arginfo_class_Crypto_Hash___construct, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Hash, getAlgorithmName, arginfo_class_Crypto_Hash_getAlgorithmName, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Hash, update, arginfo_class_Crypto_Hash_update, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Hash, digest, arginfo_class_Crypto_Hash_digest, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Hash, hexdigest, arginfo_class_Crypto_Hash_hexdigest, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Hash, getBlockSize, arginfo_class_Crypto_Hash_getBlockSize, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Hash, getSize, arginfo_class_Crypto_Hash_getSize, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static zend_class_entry *register_class_Crypto_HashException(zend_class_entry *class_entry_Crypto_CryptoException)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "HashException", NULL);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Crypto_CryptoException, 0);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Crypto_CryptoException);
#endif

	return class_entry;
}

static zend_class_entry *register_class_Crypto_Hash(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "Hash", class_Crypto_Hash_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
#if (PHP_VERSION_ID >= 80100)
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE;
#elif (PHP_VERSION_ID >= 80000)
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif
#endif

	zval property_algorithm_default_value;
	ZVAL_NULL(&property_algorithm_default_value);
	zend_string *property_algorithm_name = zend_string_init("algorithm", sizeof("algorithm") - 1, true);
	zend_declare_typed_property(class_entry, property_algorithm_name, &property_algorithm_default_value, ZEND_ACC_PROTECTED, NULL, (zend_type) ZEND_TYPE_INIT_NONE(0));
	zend_string_release_ex(property_algorithm_name, true);

	return class_entry;
}
