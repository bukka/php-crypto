--TEST--
Crypto\PrivateKey::fromString with different formats
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\PrivateKey;

$key = PrivateKey::fromString(PKEY_EC_PRIVATE);
$formats = array(
	'PEM' => PKEY_EC_PRIVATE,
	'DER' => $key->toDER(),
	'type specific PEM' => $key->toPEM(null, array('structure' => 'type-specific')),
	'type specific DER' => $key->toDER(null, array('structure' => 'type-specific')),
	'key and certificate' => PKEY_EC_PRIVATE . PKEY_EC_CERTIFICATE,
	'certificate and key' => PKEY_EC_CERTIFICATE . PKEY_EC_PRIVATE,
	'parameters and key' => PKEY_EC_PARAMETERS . PKEY_EC_PRIVATE,
	'text before' => "some text\n" . PKEY_EC_PRIVATE,
);
foreach ($formats as $name => $data) {
	pkey_test($name, function() use ($key, $data) {
		return PrivateKey::fromString($data)->equals($key);
	});
}
pkey_test('PKCS#12', function() use ($key) {
	return PrivateKey::fromString(base64_decode(PKEY_EC_PKCS12), 'secret')->equals($key);
});
pkey_test('properties', function() use ($key) {
	return PrivateKey::fromString(PKEY_EC_PRIVATE, null, 'provider=default')->equals($key);
});

echo "# errors\n";
$data = array(
	'empty' => '',
	'invalid' => 'nnn',
	'public' => PKEY_EC_PUBLIC,
	'certificate' => PKEY_EC_CERTIFICATE,
	'parameters' => PKEY_EC_PARAMETERS,
	'truncated' => substr(PKEY_EC_PRIVATE, 0, 100),
	'damaged' => substr($key->toDER(), 0, 60),
);
foreach ($data as $name => $value) {
	pkey_test($name, function() use ($value) {
		return PrivateKey::fromString($value);
	});
}
pkey_test('properties', function() {
	return PrivateKey::fromString(PKEY_EC_PRIVATE, null, 'provider=nnn');
});
?>
--EXPECT--
PEM: true
DER: true
type specific PEM: true
type specific DER: true
key and certificate: true
certificate and key: true
parameters and key: true
text before: true
PKCS#12: true
properties: true
# errors
empty: KEY_NOT_FOUND: No private key found in the supplied data
invalid: KEY_NOT_FOUND: No private key found in the supplied data
public: KEY_NOT_FOUND: No private key found in the supplied data
certificate: KEY_NOT_FOUND: No private key found in the supplied data
parameters: KEY_NOT_FOUND: No private key found in the supplied data
truncated: KEY_NOT_FOUND: No private key found in the supplied data
damaged: KEY_NOT_FOUND: No private key found in the supplied data
properties: LOAD_FAILED: The private key cannot be loaded
