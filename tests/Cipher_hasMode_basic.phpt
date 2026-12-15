--TEST--
Crypto\Cipher::hasMode basic usage.
--FILE--
<?php
// this value is defined for flag EVP_CIPH_VARIABLE_LENGTH which is not mode 
echo Crypto\Cipher::hasMode(8) ? "" : "NOT DEFINED\n";
// stream ciphers do not have any mode
echo Crypto\Cipher::hasMode(0) ? "" : "NOT DEFINED\n";
// the wrap mode (EVP_CIPH_WRAP_MODE) is not supported
echo Crypto\Cipher::hasMode(0x10002) ? "" : "NOT SUPPORTED\n";
// the CBC mode exists on any supported OpenSSL version
echo Crypto\Cipher::hasMode(Crypto\Cipher::MODE_CBC) ? "CBC\n" : "";
echo Crypto\Cipher::hasMode(Crypto\Cipher::MODE_OCB) ? "OCB\n" : "";
// the GCM-SIV mode depends on the OpenSSL version
var_dump(Crypto\Cipher::hasMode(Crypto\Cipher::MODE_GCM_SIV) ===
	Crypto\Cipher::hasAlgorithm('aes-128-gcm-siv'));
?>
--EXPECT--
NOT DEFINED
NOT DEFINED
NOT SUPPORTED
CBC
OCB
bool(true)
