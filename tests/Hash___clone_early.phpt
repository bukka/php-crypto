--TEST--
Crypto\Hash::__clone before the first update and after digest.
--FILE--
<?php
$objects = array(
	new Crypto\Hash('sha256'),
	new Crypto\HMAC('key', 'sha256'),
	new Crypto\CMAC(str_repeat('k', 16), 'aes-128-cbc'),
);
foreach ($objects as $object) {
	$clone = clone $object;
	echo get_class($clone) . ' ' . $clone->getAlgorithmName() . "\n";
	$object->update('data');
	$clone->update('data');
	$expected = $object->hexdigest();
	var_dump($clone->hexdigest() === $expected);

	// clone after digest
	$clone = clone $object;
	$clone->update('data');
	var_dump($clone->hexdigest() === $expected);
}
?>
--EXPECT--
Crypto\Hash SHA256
bool(true)
bool(true)
Crypto\HMAC SHA256
bool(true)
bool(true)
Crypto\CMAC AES-128-CBC
bool(true)
bool(true)
