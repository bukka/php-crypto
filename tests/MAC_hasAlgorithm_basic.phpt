--TEST--
Crypto\MAC::hasAlgorithm basic usage.
--FILE--
<?php
var_dump(Crypto\MAC::hasAlgorithm('HMAC'));
var_dump(Crypto\MAC::hasAlgorithm('cmac'));
// this is a hash algorithm
var_dump(Crypto\MAC::hasAlgorithm('sha256'));
var_dump(Crypto\MAC::hasAlgorithm(''));
?>
--EXPECT--
bool(true)
bool(true)
bool(false)
bool(false)
