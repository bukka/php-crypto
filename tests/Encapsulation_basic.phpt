--TEST--
Crypto\Encapsulation is a readonly object
--SKIPIF--
<?php if (PHP_VERSION_ID < 80100) die('Skip: readonly properties are supported since PHP 8.1'); ?>
--FILE--
<?php
$encapsulation = Crypto\PrivateKey::generate('RSA')->getPublicKey()->encapsulate();
foreach ((new ReflectionClass($encapsulation))->getProperties() as $property) {
	echo "{$property->getType()} \${$property->getName()}\n";
	try {
		$encapsulation->{$property->getName()} = 'value';
	} catch (Error $e) {
		echo "  {$e->getMessage()}\n";
	}
}
$clone = clone $encapsulation;
var_dump($clone == $encapsulation, $clone->sharedSecret === $encapsulation->sharedSecret);
try {
	new Crypto\Encapsulation();
} catch (Error $e) {
	echo get_class($e) . "\n";
}
?>
--EXPECT--
string $ciphertext
  Cannot modify readonly property Crypto\Encapsulation::$ciphertext
string $sharedSecret
  Cannot modify readonly property Crypto\Encapsulation::$sharedSecret
bool(true)
bool(true)
Error
