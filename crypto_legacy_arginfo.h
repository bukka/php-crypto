/* This is a generated file, edit crypto.stub.php instead.
 * Stub hash: 302c2e3cc84f9c8ba958907814cfb7e1e2e2c4fc */

static zend_class_entry *register_class_Crypto_CryptoException(zend_class_entry *class_entry_Exception)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "CryptoException", NULL);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Exception, 0);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Exception);
#endif

	return class_entry;
}
