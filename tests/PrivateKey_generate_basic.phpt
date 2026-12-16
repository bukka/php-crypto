--TEST--
Crypto\PrivateKey::generate basic usage.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\PrivateKey;

function generate($algorithm, $params = array(), $properties = null) {
	pkey_test($algorithm, function() use ($algorithm, $params, $properties) {
		$key = PrivateKey::generate($algorithm, $params, $properties);
		return $key->getAlgorithmName() . ' ' . $key->getBits() . ' ' . var_export($key->check(), true);
	});
}

generate('RSA');
generate('rsa', array('bits' => 3072), 'provider=default');
generate('RSA', array('e' => "\x01\0\x01"));
generate('RSA-PSS', array('digest' => 'SHA256'));
generate('EC', array('group' => 'P-384'));
generate('DH', array('group' => 'ffdhe2048'));
generate('X448');
generate('ED25519');

echo "# errors\n";
generate('nnn');
generate('RSA', array(), 'provider=nnn');
generate('EC');
generate('EC', array('group' => 'nnn'));
generate('EC', array('group' => "P-256\0"));
generate('EC', array('group' => 256));
generate('RSA', array('bits' => '3072'));
generate('RSA', array('bits' => -1));
generate('RSA', array('bit' => 3072));
generate('RSA', array(3072));
// the domain parameters are necessary
generate('DSA');
?>
--EXPECTF--
RSA: RSA 2048 true
rsa: RSA 3072 true
RSA: RSA 2048 true
RSA-PSS: RSA-PSS 2048 true
EC: EC 384 true
DH: DH 2048 true
X448: X448 448 true
ED25519: ED25519 256 true
# errors
nnn: PKEY_ALGORITHM_NOT_FOUND: Key algorithm 'nnn' not found
RSA: PKEY_ALGORITHM_NOT_FOUND: Key algorithm 'RSA' not found
EC: GENERATE_FAILED: Generating failed for the key algorithm 'EC' (missing or invalid parameters)
EC: GENERATE_FAILED: Generating failed for the key algorithm 'EC' (missing or invalid parameters)
EC: PARAM_VALUE_INVALID: Parameter 'group' must not contain null bytes
EC: PARAM_TYPE_INVALID: Parameter 'group' has an invalid type
RSA: PARAM_TYPE_INVALID: Parameter 'bits' has an invalid type
RSA: GENERATE_FAILED: Generating failed for the key algorithm 'RSA' (missing or invalid parameters)
RSA: PARAM_NOT_SUPPORTED: Parameter 'bit' is not supported (supported parameters: bits, primes, e%S)
RSA: PARAM_NOT_SUPPORTED: Parameter '0' is not supported (supported parameters: bits, primes, e%S)
DSA: GENERATE_FAILED: Generating failed for the key algorithm 'DSA' (missing or invalid parameters)
