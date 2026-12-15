--TEST--
Crypto\KDF::derive with scrypt.
--SKIPIF--
<?php
if (!Crypto\KDF::hasAlgorithm('SCRYPT'))
	die('Skip: SCRYPT is not supported');
?>
--FILE--
<?php
function test($name, $params, $expected) {
	$kdf = new Crypto\KDF($name, $params);
	$key = bin2hex($kdf->derive(strlen($expected) / 2));
	echo $name . ' ' . ($key === $expected ? 'OK' : "FAILED: $key") . "\n";
}

// RFC 7914
test('SCRYPT', array('pass' => '', 'salt' => '', 'n' => 16, 'r' => 1, 'p' => 1),
	'77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442' .
	'fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906');
test('SCRYPT', array('pass' => 'password', 'salt' => 'NaCl', 'n' => 1024, 'r' => 8, 'p' => 16),
	'fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162' .
	'2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640');
?>
--EXPECT--
SCRYPT OK
SCRYPT OK
