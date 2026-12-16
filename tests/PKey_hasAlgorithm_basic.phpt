--TEST--
Crypto\PKey::hasAlgorithm basic usage.
--FILE--
<?php
var_dump(Crypto\PKey::hasAlgorithm('RSA'), Crypto\PKey::hasAlgorithm('rsa'));
var_dump(Crypto\PrivateKey::hasAlgorithm('id-ecPublicKey'), Crypto\PublicKey::hasAlgorithm('nnn'));
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(false)
