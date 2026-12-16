--TEST--
Crypto\PublicKey loading and export
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\PublicKey;

$path = __DIR__ . '/PublicKey_basic.tmp';
file_put_contents($path, PKEY_EC_PUBLIC);

$key = PublicKey::fromString(PKEY_EC_PUBLIC);
var_dump($key->toPEM() === PKEY_EC_PUBLIC);
var_dump(PublicKey::fromString($key->toDER())->equals($key));
var_dump(PublicKey::load($path)->equals($key), PublicKey::load("file://$path", 'provider=default')->equals($key));
var_dump(PublicKey::fromParams('EC', array(
	'group' => 'P-256', 'pub' => $key->getParam('pub')))->equals($key));

$rsa = Crypto\PrivateKey::generate('RSA')->getPublicKey();
$data = $rsa->toPEM(array('structure' => 'type-specific'));
echo strtok($data, "\n") . "\n";
var_dump(PublicKey::fromString($data)->equals($rsa));

echo "# errors\n";
pkey_test('private key', function() {
	return PublicKey::fromString(PKEY_EC_PRIVATE);
});
pkey_test('encrypted private key', function() {
	return PublicKey::fromString(Crypto\PrivateKey::fromString(PKEY_EC_PRIVATE)->toPEM('secret'));
});
pkey_test('certificate', function() {
	return PublicKey::fromString(PKEY_EC_CERTIFICATE);
});
pkey_test('not existing', function() use ($path) {
	return PublicKey::load("$path.nnn");
});
pkey_test('private parameter', function() use ($key) {
	return PublicKey::fromParams('EC', array(
		'group' => 'P-256', 'pub' => $key->getParam('pub'), 'priv' => 'nnn'));
});
pkey_test('public parameter missing', function() {
	return PublicKey::fromParams('EC', array('group' => 'P-256'));
});
pkey_test('cipher', function() use ($key) {
	return $key->toPEM(array('cipher' => 'AES-256-CBC'));
});
pkey_test('structure', function() use ($key) {
	return $key->toPEM(array('structure' => 'nnn'));
});
?>
--CLEAN--
<?php
@unlink(__DIR__ . '/PublicKey_basic.tmp');
?>
--EXPECTF--
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
-----BEGIN RSA PUBLIC KEY-----
bool(true)
# errors
private key: KEY_NOT_FOUND: No public key found in the supplied data
encrypted private key: KEY_NOT_FOUND: No public key found in the supplied data
certificate: KEY_NOT_FOUND: No public key found in the supplied data
not existing: LOAD_FAILED: The public key cannot be loaded
private parameter: PARAM_NOT_SUPPORTED: Parameter 'priv' is not supported (supported parameters: pub, group, %s)
public parameter missing: PUBLIC_KEY_MISSING: The public key is missing
cipher: PARAM_NOT_SUPPORTED: Parameter 'cipher' is not supported (supported parameters: structure)
structure: EXPORT_FAILED: The public key cannot be exported
