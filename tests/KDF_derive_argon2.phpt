--TEST--
Crypto\KDF::derive with Argon2.
--SKIPIF--
<?php
if (!Crypto\KDF::hasAlgorithm('ARGON2ID'))
	die('Skip: ARGON2ID is not supported');
?>
--FILE--
<?php
function test($name, $params, $expected) {
	$kdf = new Crypto\KDF($name, $params);
	$key = bin2hex($kdf->derive(strlen($expected) / 2));
	echo $name . ' ' . ($key === $expected ? 'OK' : "FAILED: $key") . "\n";
}

// RFC 9106
$params = array(
	'pass' => str_repeat("\x01", 32),
	'salt' => str_repeat("\x02", 16),
	'secret' => str_repeat("\x03", 8),
	'ad' => str_repeat("\x04", 12),
	'iter' => 3,
	'lanes' => 4,
	'memcost' => 32,
);
test('ARGON2ID', $params, '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');

// the length is always passed to derive
try {
	new Crypto\KDF('ARGON2ID', array('size' => 32));
}
catch (Crypto\KDFException $e) {
	echo $e->getMessage() . "\n";
}
?>
--EXPECT--
ARGON2ID OK
KDF parameter 'size' is not supported by the algorithm
