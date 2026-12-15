--TEST--
Crypto\MAC::getSize basic usage.
--FILE--
<?php
$mac = new Crypto\MAC('HMAC', 'key', array('digest' => 'sha512'));
var_dump($mac->getSize());
$mac = new Crypto\MAC('CMAC', str_repeat('k', 32), array('cipher' => 'aes-256-cbc'));
var_dump($mac->getSize());
?>
--EXPECT--
int(64)
int(16)
