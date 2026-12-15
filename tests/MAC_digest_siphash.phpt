--TEST--
Crypto\MAC::digest with SipHash.
--SKIPIF--
<?php
if (!Crypto\MAC::hasAlgorithm('SIPHASH'))
	die('Skip: SIPHASH is not supported');
?>
--FILE--
<?php
function test($name, $key, $params, $data, $expected) {
	$mac = new Crypto\MAC($name, pack('H*', $key), $params);
	$digest = bin2hex($mac->update(pack('H*', $data))->digest());
	echo $name . ' ' . ($digest === $expected ? 'OK' : "FAILED: $digest") . "\n";
}

// SipHash-2-4 reference vector
test('SIPHASH', '000102030405060708090a0b0c0d0e0f', array('size' => 8),
	'000102030405060708090a0b0c0d0e', 'e545be4961ca29a1');
?>
--EXPECT--
SIPHASH OK
