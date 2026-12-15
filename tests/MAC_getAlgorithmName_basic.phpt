--TEST--
Crypto\MAC::getAlgorithmName basic usage.
--FILE--
<?php
$mac = new Crypto\MAC('hmac', 'key', array('digest' => 'sha256'));
echo $mac->getAlgorithmName() . "\n";
?>
--EXPECT--
HMAC
