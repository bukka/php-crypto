--TEST--
Crypto\MAC::hexdigest basic usage.
--FILE--
<?php
function test($digest) {
	$mac = new Crypto\MAC('HMAC', 'key', array('digest' => $digest));
	$mac->update('The quick brown fox jumps over the lazy dog');
	echo $mac->hexdigest() . "\n";
}
test('md5');
test('sha1');
test('sha256');
?>
--EXPECT--
80070713463e7749b90c2dc24911e275
de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9
f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8
