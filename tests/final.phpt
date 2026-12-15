--TEST--
Final classes
--FILE--
<?php
// KDF is a parent of other classes
$classes = array('Cipher', 'Hash', 'MAC', 'KDF', 'PBKDF2', 'Rand', 'Base64', 'CryptoException');
foreach ($classes as $class) {
	$rc = new ReflectionClass("Crypto\\$class");
	echo implode(' ', Reflection::getModifierNames($rc->getModifiers())) . " $class\n";
}
?>
--EXPECT--
final Cipher
final Hash
final MAC
abstract KDF
final PBKDF2
final Rand
final Base64
 CryptoException
