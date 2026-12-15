--TEST--
Crypto\MAC::getBlockSize basic usage.
--FILE--
<?php
$mac = new Crypto\MAC('HMAC', 'key', array('digest' => 'sha512'));
var_dump($mac->getBlockSize());
$mac = new Crypto\MAC('CMAC', str_repeat('k', 32), array('cipher' => 'aes-256-cbc'));
var_dump($mac->getBlockSize());
// it is not defined for GMAC
$mac = new Crypto\MAC('GMAC', str_repeat('k', 16), array('cipher' => 'aes-128-gcm', 'iv' => str_repeat('i', 12)));
var_dump($mac->getBlockSize());
?>
--EXPECT--
int(128)
int(16)
int(0)
