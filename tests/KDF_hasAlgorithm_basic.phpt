--TEST--
Crypto\KDF::hasAlgorithm basic usage.
--FILE--
<?php
var_dump(Crypto\KDF::hasAlgorithm('PBKDF2'));
var_dump(Crypto\KDF::hasAlgorithm('hkdf'));
var_dump(Crypto\KDF::hasAlgorithm('HMAC'));
var_dump(Crypto\KDF::hasAlgorithm(''));
?>
--EXPECT--
bool(true)
bool(true)
bool(false)
bool(false)
