--TEST--
Crypto\MAC size getters on a cloned object.
--FILE--
<?php
$hmac = new Crypto\HMAC('key', 'sha256');
$hmac->update('data');
$clone = clone $hmac;
var_dump($clone->getSize(), $clone->getBlockSize());

$cmac = new Crypto\CMAC(str_repeat('k', 16), 'aes-128-cbc');
$cmac->update('data');
$clone = clone $cmac;
var_dump($clone->getSize(), $clone->getBlockSize());
?>
--EXPECT--
int(32)
int(64)
int(16)
int(16)
