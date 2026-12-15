--TEST--
Serialization is not allowed
--FILE--
<?php
class SubKDF extends Crypto\KDF {
	function derive($password) {}
}

$objects = array(
	new Crypto\Cipher('aes-128-cbc'),
	new Crypto\Hash('sha256'),
	new Crypto\HMAC('key', 'sha256'),
	new Crypto\CMAC(str_repeat('k', 16), 'aes-128-cbc'),
	new Crypto\PBKDF2('sha256', 16),
	new SubKDF(16),
	new Crypto\Base64(),
	new Crypto\Rand(),
);
foreach ($objects as $object) {
	$class = get_class($object);
	try {
		serialize($object);
		echo "$class serialized\n";
	} catch (Exception $e) {
		echo $e->getMessage() . "\n";
	}
	// the message and the way of failing depend on the PHP version
	try {
		$result = @unserialize(sprintf('O:%d:"%s":0:{}', strlen($class), $class));
	} catch (Exception $e) {
		$result = false;
	}
	var_dump($result);
}

$e = unserialize(serialize(new Crypto\CipherException('message', 1)));
echo get_class($e) . ': ' . $e->getMessage() . "\n";
?>
--EXPECT--
Serialization of 'Crypto\Cipher' is not allowed
bool(false)
Serialization of 'Crypto\Hash' is not allowed
bool(false)
Serialization of 'Crypto\HMAC' is not allowed
bool(false)
Serialization of 'Crypto\CMAC' is not allowed
bool(false)
Serialization of 'Crypto\PBKDF2' is not allowed
bool(false)
Serialization of 'SubKDF' is not allowed
bool(false)
Serialization of 'Crypto\Base64' is not allowed
bool(false)
Serialization of 'Crypto\Rand' is not allowed
bool(false)
Crypto\CipherException: message
