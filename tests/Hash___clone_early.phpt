--TEST--
Crypto\Hash::__clone before the first update and after digest.
--FILE--
<?php
$hash = new Crypto\Hash('sha256');
$clone = clone $hash;
echo $clone->getAlgorithmName() . "\n";
$hash->update('data');
$clone->update('data');
$expected = $hash->hexdigest();
var_dump($clone->hexdigest() === $expected);

// clone after digest
$clone = clone $hash;
$clone->update('data');
var_dump($clone->hexdigest() === $expected);
?>
--EXPECT--
SHA256
bool(true)
bool(true)
