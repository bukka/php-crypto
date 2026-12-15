--TEST--
Crypto\KDF::__clone basic usage.
--FILE--
<?php
$kdf = new Crypto\KDF('PBKDF2', array('digest' => 'sha256', 'salt' => 'salt', 'iter' => 2));
$clone = clone $kdf;
echo $clone->getAlgorithmName() . "\n";
$key = $kdf->derive(32, array('pass' => 'pass'));
$kdf->__construct('HKDF', array('digest' => 'sha256', 'key' => 'key'));
echo $kdf->getAlgorithmName() . "\n";
unset($kdf);
var_dump($clone->derive(32, array('pass' => 'pass')) === $key);
?>
--EXPECT--
PBKDF2
HKDF
bool(true)
