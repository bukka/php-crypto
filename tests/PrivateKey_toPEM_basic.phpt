--TEST--
Crypto\PrivateKey::toPEM and Crypto\PrivateKey::toDER basic usage.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

$key = Crypto\PrivateKey::fromString(PKEY_EC_PRIVATE);

var_dump($key->toPEM() === PKEY_EC_PRIVATE);
var_dump($key->toDER() === base64_decode(preg_replace('/-----.*-----/', '', PKEY_EC_PRIVATE)));

$tests = array(
	'structure' => array(null, array('structure' => 'type-specific')),
	'passphrase' => array('secret'),
	'empty passphrase' => array(''),
	'cipher' => array('secret', array('cipher' => 'AES-128-CBC')),
	'default structure' => array('secret', array('structure' => 'PrivateKeyInfo')),
	'structure and passphrase' => array('secret', array('structure' => 'type-specific')),
	'cipher without passphrase' => array(null, array('cipher' => 'AES-128-CBC')),
	'encrypted structure without passphrase' => array(null, array('structure' => 'EncryptedPrivateKeyInfo')),
	'unknown structure' => array(null, array('structure' => 'nnn')),
	'unknown cipher' => array('secret', array('cipher' => 'nnn')),
	'unknown option' => array('secret', array('cypher' => 'AES-128-CBC')),
	'option type' => array('secret', array('cipher' => 128)),
);
foreach ($tests as $name => $args) {
	foreach (array('toPEM', 'toDER') as $method) {
		pkey_test("$name $method", function() use ($key, $method, $args) {
			$data = call_user_func_array(array($key, $method), $args);
			$copy = Crypto\PrivateKey::fromString($data, $args[0]);
			return ($method === 'toPEM' ? strtok($data, "\n") . ' ' : '') . var_export($copy->equals($key), true);
		});
	}
}
?>
--EXPECT--
bool(true)
bool(true)
structure toPEM: -----BEGIN EC PRIVATE KEY----- true
structure toDER: true
passphrase toPEM: -----BEGIN ENCRYPTED PRIVATE KEY----- true
passphrase toDER: true
empty passphrase toPEM: -----BEGIN ENCRYPTED PRIVATE KEY----- true
empty passphrase toDER: true
cipher toPEM: -----BEGIN ENCRYPTED PRIVATE KEY----- true
cipher toDER: true
default structure toPEM: -----BEGIN ENCRYPTED PRIVATE KEY----- true
default structure toDER: true
structure and passphrase toPEM: -----BEGIN EC PRIVATE KEY----- true
structure and passphrase toDER: ENCRYPTION_NOT_SUPPORTED: The encryption is not supported for the structure 'type-specific'
cipher without passphrase toPEM: PASSPHRASE_REQUIRED: The passphrase is required
cipher without passphrase toDER: PASSPHRASE_REQUIRED: The passphrase is required
encrypted structure without passphrase toPEM: PASSPHRASE_REQUIRED: The passphrase is required
encrypted structure without passphrase toDER: PASSPHRASE_REQUIRED: The passphrase is required
unknown structure toPEM: EXPORT_FAILED: The private key cannot be exported
unknown structure toDER: EXPORT_FAILED: The private key cannot be exported
unknown cipher toPEM: EXPORT_FAILED: The private key cannot be exported
unknown cipher toDER: EXPORT_FAILED: The private key cannot be exported
unknown option toPEM: PARAM_NOT_SUPPORTED: Parameter 'cypher' is not supported (supported parameters: structure, cipher)
unknown option toDER: PARAM_NOT_SUPPORTED: Parameter 'cypher' is not supported (supported parameters: structure, cipher)
option type toPEM: PARAM_TYPE_INVALID: Parameter 'cipher' has an invalid type
option type toDER: PARAM_TYPE_INVALID: Parameter 'cipher' has an invalid type
