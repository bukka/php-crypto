--TEST--
Crypto\PrivateKey::fromParams basic usage.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\PrivateKey;

$params = PrivateKey::fromString(PKEY_EC_PRIVATE)->getParams();
// test vector from RFC 7748
$x25519 = hex2bin('77076d0a7318a57d3c16c17251b26645' . 'df4c2f87ebc0992ab177fba51db92c2a');

pkey_test('EC', function() use ($params) {
	return PrivateKey::fromParams('EC', array(
		'group' => 'P-256', 'pub' => $params['pub'], 'priv' => $params['priv']))->check();
});
pkey_test('X25519', function() use ($x25519) {
	return bin2hex(PrivateKey::fromParams('X25519', array('priv' => $x25519))->getParam('pub'));
});
// the integers can be passed as a string in big endian or as int
pkey_test('RSA', function() {
	return PrivateKey::fromParams('RSA', array('n' => 3233, 'e' => "\x11", 'd' => "\x0a\xc1"))->getParams()
			=== array('n' => "\x0c\xa1", 'e' => "\x11", 'd' => "\x0a\xc1");
});

echo "# errors\n";
$tests = array(
	array('nnn', array()),
	array('EC', array('group' => 'P-256', 'pub' => $params['pub'])),
	array('EC', array('group' => 'P-256', 'pub' => $params['pub'], 'prv' => $params['priv'])),
	array('EC', array('priv' => $params['priv'])),
	array('EC', array('group' => 'P-256', 'pub' => 'nnn', 'priv' => $params['priv'])),
	array('EC', array('group' => 256, 'priv' => $params['priv'])),
	array('X25519', array('priv' => 'nnn')),
	array('X25519', array('priv' => 1)),
);
foreach ($tests as $test) {
	pkey_test($test[0], function() use ($test) {
		return PrivateKey::fromParams($test[0], $test[1]);
	});
}
?>
--EXPECTF--
EC: true
X25519: 8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
RSA: true
# errors
nnn: PKEY_ALGORITHM_NOT_FOUND: Key algorithm 'nnn' not found
EC: PRIVATE_KEY_MISSING: The private key is missing
EC: PARAM_NOT_SUPPORTED: Parameter 'prv' is not supported (supported parameters: priv, pub, group, %s)
EC: IMPORT_FAILED: The private key cannot be created from the supplied parameters
EC: IMPORT_FAILED: The private key cannot be created from the supplied parameters
EC: PARAM_TYPE_INVALID: Parameter 'group' has an invalid type
X25519: IMPORT_FAILED: The private key cannot be created from the supplied parameters
X25519: PARAM_TYPE_INVALID: Parameter 'priv' has an invalid type
