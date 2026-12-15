--TEST--
Crypto\MAC::digest with GMAC.
--SKIPIF--
<?php
if (!Crypto\MAC::hasAlgorithm('GMAC'))
	die('Skip: GMAC is not supported');
?>
--FILE--
<?php
function test($name, $key, $params, $data, $expected) {
	$mac = new Crypto\MAC($name, pack('H*', $key), $params);
	$digest = bin2hex($mac->update(pack('H*', $data))->digest());
	echo $name . ' ' . ($digest === $expected ? 'OK' : "FAILED: $digest") . "\n";
}

// NIST CAVP gcmEncryptExtIV128
test('GMAC', '77be63708971c4e240d1cb79e8d77feb',
	array('cipher' => 'AES-128-GCM', 'iv' => pack('H*', 'e0e00f19fed7ba0136a797f3')),
	'7a43ec1d9c0a5a78a0b16533a6213cab', '209fcc8d3675ed938e9c7166709dd946');
?>
--EXPECT--
GMAC OK
