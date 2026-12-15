--TEST--
Crypto\MAC::digest with Poly1305.
--SKIPIF--
<?php
if (!Crypto\MAC::hasAlgorithm('POLY1305'))
	die('Skip: POLY1305 is not supported');
?>
--FILE--
<?php
function test($name, $key, $params, $data, $expected) {
	$mac = new Crypto\MAC($name, pack('H*', $key), $params);
	$digest = bin2hex($mac->update(pack('H*', $data))->digest());
	echo $name . ' ' . ($digest === $expected ? 'OK' : "FAILED: $digest") . "\n";
}

// RFC 8439
test('POLY1305', '85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b', array(),
	bin2hex('Cryptographic Forum Research Group'), 'a8061dc1305136c6c22b8baf0c0127a9');
?>
--EXPECT--
POLY1305 OK
