/* This is a generated file, edit crypto_rand.stub.php instead.
 * Stub hash: 9cbcbffa0f3e0d1a7a17589fe16ab3afdd878cf5 */

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_MASK_EX(arginfo_class_Crypto_Rand_generate, 0, 1, MAY_BE_STRING|MAY_BE_FALSE)
	ZEND_ARG_TYPE_INFO(0, num, IS_LONG, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, must_be_strong, _IS_BOOL, 0, "true")
	ZEND_ARG_INFO_WITH_DEFAULT_VALUE(1, returned_strong_result, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Rand_seed, 0, 1, IS_VOID, 0)
	ZEND_ARG_TYPE_INFO(0, buf, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, entropy, IS_DOUBLE, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Rand_cleanup, 0, 0, IS_VOID, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_MASK_EX(arginfo_class_Crypto_Rand_loadFile, 0, 1, MAY_BE_LONG|MAY_BE_FALSE)
	ZEND_ARG_TYPE_INFO(0, filename, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, max_bytes, IS_LONG, 0, "-1")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_MASK_EX(arginfo_class_Crypto_Rand_writeFile, 0, 1, MAY_BE_LONG|MAY_BE_FALSE)
	ZEND_ARG_TYPE_INFO(0, filename, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_METHOD(Crypto_Rand, generate);
ZEND_METHOD(Crypto_Rand, seed);
ZEND_METHOD(Crypto_Rand, cleanup);
ZEND_METHOD(Crypto_Rand, loadFile);
ZEND_METHOD(Crypto_Rand, writeFile);

static const zend_function_entry class_Crypto_Rand_methods[] = {
	ZEND_ME(Crypto_Rand, generate, arginfo_class_Crypto_Rand_generate, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Rand, seed, arginfo_class_Crypto_Rand_seed, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Rand, cleanup, arginfo_class_Crypto_Rand_cleanup, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Rand, loadFile, arginfo_class_Crypto_Rand_loadFile, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Rand, writeFile, arginfo_class_Crypto_Rand_writeFile, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_FE_END
};

static zend_class_entry *register_class_Crypto_RandException(zend_class_entry *class_entry_Crypto_CryptoException)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "RandException", NULL);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Crypto_CryptoException, 0);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Crypto_CryptoException);
#endif

	return class_entry;
}

static zend_class_entry *register_class_Crypto_Rand(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "Rand", class_Crypto_Rand_methods);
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

	return class_entry;
}
