--TEST--
Final classes
--FILE--
<?php
$classes = array('Cipher', 'Hash', 'MAC', 'KDF', 'Rand', 'Base64', 'Param', 'OpenSSLError', 'CryptoException');
foreach ($classes as $class) {
	$rc = new ReflectionClass("Crypto\\$class");
	echo implode(' ', Reflection::getModifierNames($rc->getModifiers())) . " $class\n";
}
?>
--EXPECT--
final Cipher
final Hash
final MAC
final KDF
final Rand
final Base64
final Param
final OpenSSLError
 CryptoException
