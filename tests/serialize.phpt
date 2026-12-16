--TEST--
Serialization is not allowed
--FILE--
<?php
$key = Crypto\PrivateKey::generate('EC', array('group' => 'P-256'));
$objects = array(
	new Crypto\Cipher('aes-128-cbc'),
	new Crypto\Hash('sha256'),
	new Crypto\MAC('HMAC', 'key', array('digest' => 'sha256')),
	new Crypto\KDF('PBKDF2', array('digest' => 'sha256')),
	new Crypto\Base64(),
	new Crypto\Rand(),
	$key,
	$key->getPublicKey(),
	$key->getDomainParameters(),
	Crypto\PrivateKey::generate('RSA')->getPublicKey()->encapsulate(),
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
Serialization of 'Crypto\MAC' is not allowed
bool(false)
Serialization of 'Crypto\KDF' is not allowed
bool(false)
Serialization of 'Crypto\Base64' is not allowed
bool(false)
Serialization of 'Crypto\Rand' is not allowed
bool(false)
Serialization of 'Crypto\PrivateKey' is not allowed
bool(false)
Serialization of 'Crypto\PublicKey' is not allowed
bool(false)
Serialization of 'Crypto\DomainParameters' is not allowed
bool(false)
Serialization of 'Crypto\Encapsulation' is not allowed
bool(false)
Crypto\CipherException: message
