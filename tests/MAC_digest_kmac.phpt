--TEST--
Crypto\MAC::digest with KMAC.
--SKIPIF--
<?php
if (!Crypto\MAC::hasAlgorithm('KMAC128'))
	die('Skip: KMAC128 is not supported');
?>
--FILE--
<?php
function test($name, $key, $params, $data, $expected) {
	$mac = new Crypto\MAC($name, pack('H*', $key), $params);
	$digest = bin2hex($mac->update(pack('H*', $data))->digest());
	echo $name . ' ' . ($digest === $expected ? 'OK' : "FAILED: $digest") . "\n";
}

// NIST KMAC samples
$key = '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f';
test('KMAC128', $key, array(), '00010203',
	'e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e');
test('KMAC128', $key, array('custom' => 'My Tagged Application'), '00010203',
	'3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5');
// XOF sample
test('KMAC128', $key, array('xof' => true, 'size' => 32), '00010203',
	'cd83740bbd92ccc8cf032b1481a0f4460e7ca9dd12b08a0c4031178bacd6ec35');
?>
--EXPECT--
KMAC128 OK
KMAC128 OK
KMAC128 OK
