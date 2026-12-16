--TEST--
Final classes
--FILE--
<?php
$classes = array('Cipher', 'Hash', 'MAC', 'KDF', 'Rand', 'Base64', 'PKey', 'PrivateKey', 'PublicKey',
	'Encapsulation', 'DomainParameters', 'Param', 'OpenSSLError', 'CryptoException');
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
abstract PKey
final PrivateKey
final PublicKey
final Encapsulation
final DomainParameters
final Param
final OpenSSLError
 CryptoException
