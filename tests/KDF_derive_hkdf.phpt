--TEST--
Crypto\KDF::derive with HKDF.
--SKIPIF--
<?php
if (!Crypto\KDF::hasAlgorithm('HKDF'))
	die('Skip: HKDF is not supported');
?>
--FILE--
<?php
function test($name, $params, $expected) {
	$kdf = new Crypto\KDF($name, $params);
	$key = bin2hex($kdf->derive(strlen($expected) / 2));
	echo $name . ' ' . ($key === $expected ? 'OK' : "FAILED: $key") . "\n";
}

// RFC 5869 - test case 1
$params = array(
	'digest' => 'SHA256',
	'key' => str_repeat("\x0b", 22),
	'salt' => pack('H*', '000102030405060708090a0b0c'),
	'info' => pack('H*', 'f0f1f2f3f4f5f6f7f8f9'),
);
test('HKDF', $params, '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
$prk = '077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5';
// mode can be string or integer
test('HKDF', array('mode' => 'EXTRACT_ONLY') + $params, $prk);
test('HKDF', array('mode' => 1) + $params, $prk);
?>
--EXPECT--
HKDF OK
HKDF OK
HKDF OK
