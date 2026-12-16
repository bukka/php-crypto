--TEST--
Crypto\PrivateKey::sign and Crypto\PublicKey::verify errors.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\PublicKey;

$rsa = pkey_rsa_1024();

echo "# not supported\n";
foreach (array('X25519' => array(), 'DH' => array('group' => 'ffdhe2048')) as $algorithm => $params) {
	$key = PrivateKey::generate($algorithm, $params);
	pkey_test($algorithm, function() use ($key) {
		return $key->sign('data');
	});
	pkey_test($algorithm, function() use ($key) {
		return $key->sign('data', 'sha256');
	});
	pkey_test($algorithm, function() use ($key) {
		return $key->getPublicKey()->verify('data', 'signature');
	});
}

echo "# digest\n";
$tests = array(
	'unknown' => array($rsa, 'nnn'),
	'empty' => array($rsa, ''),
	'null byte' => array($rsa, "sha256\0"),
	'Ed25519' => array(PrivateKey::generate('ED25519'), 'sha512'),
);
foreach ($tests as $name => list($key, $digest)) {
	pkey_test($name, function() use ($key, $digest) {
		return $key->sign('data', $digest);
	});
	pkey_test($name, function() use ($key, $digest) {
		return $key->getPublicKey()->verify('data', 'signature', $digest);
	});
}

echo "# params\n";
function code($name, $callback) {
	// the list of the supported parameters depends on the OpenSSL version
	ob_start();
	pkey_test($name, $callback);
	echo implode(':', array_slice(explode(':', trim(ob_get_clean())), 0, 2)) . "\n";
}
$tests = array(
	'unknown' => array('nnn' => 1),
	'type' => array('mgf1-digest' => 1),
	'null byte' => array('pad-mode' => "pss\0"),
	'padding without digest' => array('pad-mode' => 'none'),
	'salt length without PSS' => array('saltlen' => 'digest'),
	'unknown MGF1 digest' => array('pad-mode' => 'pss', 'mgf1-digest' => 'nnn'),
);
foreach ($tests as $name => $params) {
	code($name, function() use ($rsa, $params) {
		return $rsa->sign('data', 'sha256', $params);
	});
	code($name, function() use ($rsa, $params) {
		return $rsa->getPublicKey()->verify('data', 'signature', 'sha256', $params);
	});
}

echo "# small key\n";
pkey_test('digest', function() {
	return PrivateKey::generate('RSA', array('bits' => 512))->sign('data', 'sha512');
});
?>
--EXPECT--
# not supported
X25519: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'X25519'
X25519: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'X25519'
X25519: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'X25519'
DH: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'DH'
DH: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'DH'
DH: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'DH'
# digest
unknown: DIGEST_NOT_SUPPORTED: The digest 'nnn' does not exist or it is not supported by the key algorithm 'RSA'
unknown: DIGEST_NOT_SUPPORTED: The digest 'nnn' does not exist or it is not supported by the key algorithm 'RSA'
empty: DIGEST_NOT_SUPPORTED: The digest '' does not exist or it is not supported by the key algorithm 'RSA'
empty: DIGEST_NOT_SUPPORTED: The digest '' does not exist or it is not supported by the key algorithm 'RSA'
null byte: DIGEST_NOT_SUPPORTED: The digest 'sha256' does not exist or it is not supported by the key algorithm 'RSA'
null byte: DIGEST_NOT_SUPPORTED: The digest 'sha256' does not exist or it is not supported by the key algorithm 'RSA'
Ed25519: DIGEST_NOT_SUPPORTED: The digest 'sha512' does not exist or it is not supported by the key algorithm 'ED25519'
Ed25519: DIGEST_NOT_SUPPORTED: The digest 'sha512' does not exist or it is not supported by the key algorithm 'ED25519'
# params
unknown: PARAM_NOT_SUPPORTED
unknown: PARAM_NOT_SUPPORTED
type: PARAM_TYPE_INVALID
type: PARAM_TYPE_INVALID
null byte: PARAM_VALUE_INVALID
null byte: PARAM_VALUE_INVALID
padding without digest: SIGN_FAILED
padding without digest: VERIFY_FAILED
salt length without PSS: SIGN_FAILED
salt length without PSS: VERIFY_FAILED
unknown MGF1 digest: SIGN_FAILED
unknown MGF1 digest: VERIFY_FAILED
# small key
digest: SIGN_FAILED: Signing failed (invalid parameters or data)
