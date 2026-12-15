--TEST--
Crypto\KDF::getAlgorithmName basic usage.
--FILE--
<?php
$kdf = new Crypto\KDF('pbkdf2');
echo $kdf->getAlgorithmName() . "\n";
?>
--EXPECT--
PBKDF2
