/* This is a generated file, edit crypto.stub.php instead.
 * Stub hash: e501d0bea947996bedb04d0f7bec21dcb19ffb7e */

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_CryptoException_getOpenSSLErrors, 0, 0, 0)
ZEND_END_ARG_INFO()

ZEND_METHOD(Crypto_CryptoException, getOpenSSLErrors);

static const zend_function_entry class_Crypto_CryptoException_methods[] = {
	ZEND_ME(Crypto_CryptoException, getOpenSSLErrors, arginfo_class_Crypto_CryptoException_getOpenSSLErrors, ZEND_ACC_PUBLIC|ZEND_ACC_FINAL)
	ZEND_FE_END
};

static zend_class_entry *register_class_Crypto_OpenSSLError(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "OpenSSLError", NULL);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif

	zval property_code_default_value;
	ZVAL_NULL(&property_code_default_value);
	zend_string *property_code_name = zend_string_init("code", sizeof("code") - 1, true);
	zend_declare_property_ex(class_entry, property_code_name, &property_code_default_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(property_code_name, true);

	zval property_message_default_value;
	ZVAL_NULL(&property_message_default_value);
	zend_string *property_message_name = zend_string_init("message", sizeof("message") - 1, true);
	zend_declare_property_ex(class_entry, property_message_name, &property_message_default_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(property_message_name, true);

	zval property_library_default_value;
	ZVAL_NULL(&property_library_default_value);
	zend_string *property_library_name = zend_string_init("library", sizeof("library") - 1, true);
	zend_declare_property_ex(class_entry, property_library_name, &property_library_default_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(property_library_name, true);

	zval property_reason_default_value;
	ZVAL_NULL(&property_reason_default_value);
	zend_string *property_reason_name = zend_string_init("reason", sizeof("reason") - 1, true);
	zend_declare_property_ex(class_entry, property_reason_name, &property_reason_default_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(property_reason_name, true);

	zval property_data_default_value;
	ZVAL_NULL(&property_data_default_value);
	zend_string *property_data_name = zend_string_init("data", sizeof("data") - 1, true);
	zend_declare_property_ex(class_entry, property_data_name, &property_data_default_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(property_data_name, true);

	zval property_function_default_value;
	ZVAL_NULL(&property_function_default_value);
	zend_string *property_function_name = zend_string_init("function", sizeof("function") - 1, true);
	zend_declare_property_ex(class_entry, property_function_name, &property_function_default_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(property_function_name, true);

	zval property_file_default_value;
	ZVAL_NULL(&property_file_default_value);
	zend_string *property_file_name = zend_string_init("file", sizeof("file") - 1, true);
	zend_declare_property_ex(class_entry, property_file_name, &property_file_default_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(property_file_name, true);

	zval property_line_default_value;
	ZVAL_NULL(&property_line_default_value);
	zend_string *property_line_name = zend_string_init("line", sizeof("line") - 1, true);
	zend_declare_property_ex(class_entry, property_line_name, &property_line_default_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(property_line_name, true);

	return class_entry;
}

static zend_class_entry *register_class_Crypto_CryptoException(zend_class_entry *class_entry_Exception)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "CryptoException", class_Crypto_CryptoException_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Exception, 0);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Exception);
#endif

	zval property_openSSLErrors_default_value;
	ZVAL_NULL(&property_openSSLErrors_default_value);
	zend_string *property_openSSLErrors_name = zend_string_init("openSSLErrors", sizeof("openSSLErrors") - 1, true);
	zend_declare_property_ex(class_entry, property_openSSLErrors_name, &property_openSSLErrors_default_value, ZEND_ACC_PRIVATE, NULL);
	zend_string_release_ex(property_openSSLErrors_name, true);

	return class_entry;
}
