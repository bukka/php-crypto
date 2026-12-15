--TEST--
Crypto\KDF::derive with too high length.
--SKIPIF--
<?php if (PHP_INT_SIZE < 8) die('Skip: 64bit only'); ?>
--FILE--
<?php
$kdf = new Crypto\KDF('PBKDF2', array('pass' => 'pass', 'salt' => 'salt'));
try {
	$kdf->derive(PHP_INT_MAX);
}
catch (Crypto\KDFException $e) {
	var_dump($e->getCode() === Crypto\KDFException::KEY_LENGTH_HIGH);
}
?>
--EXPECT--
bool(true)
