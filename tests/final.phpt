--TEST--
Final classes
--FILE--
<?php
// Hash, MAC and KDF are parents of other classes
$classes = array('Cipher', 'Hash', 'MAC', 'HMAC', 'CMAC', 'KDF', 'PBKDF2', 'Rand', 'Base64', 'CryptoException');
foreach ($classes as $class) {
	$rc = new ReflectionClass("Crypto\\$class");
	echo implode(' ', Reflection::getModifierNames($rc->getModifiers())) . " $class\n";
}
?>
--EXPECT--
final Cipher
 Hash
abstract MAC
final HMAC
final CMAC
abstract KDF
final PBKDF2
final Rand
final Base64
 CryptoException
