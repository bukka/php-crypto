--TEST--
Crypto\DomainParameters basic usage.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\DomainParameters;

function test($algorithm, $params) {
	$domain = DomainParameters::generate($algorithm, $params);
	$pem = $domain->toPEM();
	echo $domain->getAlgorithmName() . ' ' . strtok($pem, "\n") . "\n";

	$copies = array(
		DomainParameters::fromString($pem),
		DomainParameters::fromParams($algorithm, $domain->getParams()),
		clone $domain,
	);
	foreach ($copies as $copy) {
		var_dump($copy->equals($domain) && $copy->check());
	}

	$key = $domain->generateKey();
	var_dump($key instanceof Crypto\PrivateKey, $key->check());
	var_dump($key->getDomainParameters()->equals($domain));

	// new key with the same parameters as the public key
	$new_key = $key->getPublicKey()->getDomainParameters()->generateKey();
	var_dump($new_key->getDomainParameters()->equals($domain), $new_key->equals($key));
}

test('EC', array('group' => 'P-256'));
test('DH', array('group' => 'ffdhe2048'));
test('DHX', array('group' => 'dh_2048_256'));
// the default type for this size is FIPS 186-2 that OpenSSL cannot check after the import of params
test('DSA', array('pbits' => 1024, 'qbits' => 160, 'type' => 'fips186_4'));

echo "# EC\n";
$path = __DIR__ . '/DomainParameters_basic.tmp';
file_put_contents($path, PKEY_EC_PARAMETERS . PKEY_EC_PRIVATE);
$domain = DomainParameters::load($path);
var_dump($domain->toPEM() === PKEY_EC_PARAMETERS, $domain->getParam('group'));
var_dump(DomainParameters::fromString($domain->toDER())->equals($domain));
var_dump($domain->equals(DomainParameters::generate('EC', array('group' => 'P-384'))));

echo "# errors\n";
foreach (array('RSA', 'RSA-PSS', 'X25519') as $algorithm) {
	pkey_test("$algorithm key", function() use ($algorithm) {
		return Crypto\PrivateKey::generate($algorithm)->getDomainParameters();
	});
	pkey_test("$algorithm generate", function() use ($algorithm) {
		return DomainParameters::generate($algorithm);
	});
	pkey_test("$algorithm params", function() use ($algorithm) {
		return DomainParameters::fromParams($algorithm, array());
	});
}
pkey_test('private key', function() {
	return DomainParameters::fromString(PKEY_EC_PRIVATE);
});
pkey_test('not existing', function() use ($path) {
	return DomainParameters::load("$path.nnn");
});
pkey_test('missing params', function() {
	return DomainParameters::fromParams('EC', array());
});
pkey_test('key param', function() {
	return DomainParameters::fromParams('EC', array('group' => 'P-256', 'pub' => 'nnn'));
});
pkey_test('missing generate params', function() {
	return DomainParameters::generate('EC');
});
?>
--CLEAN--
<?php
@unlink(__DIR__ . '/DomainParameters_basic.tmp');
?>
--EXPECTF--
EC -----BEGIN EC PARAMETERS-----
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(false)
DH -----BEGIN DH PARAMETERS-----
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(false)
DHX -----BEGIN X9.42 DH PARAMETERS-----
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(false)
DSA -----BEGIN DSA PARAMETERS-----
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(false)
# EC
bool(true)
string(10) "prime256v1"
bool(true)
bool(false)
# errors
RSA key: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA'
RSA generate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA'
RSA params: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA'
RSA-PSS key: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA-PSS'
RSA-PSS generate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA-PSS'
RSA-PSS params: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA-PSS'
X25519 key: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'X25519'
X25519 generate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'X25519'
X25519 params: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'X25519'
private key: KEY_NOT_FOUND: No domain parameters found in the supplied data
not existing: LOAD_FAILED: The domain parameters cannot be loaded
missing params: IMPORT_FAILED: The domain parameters cannot be created from the supplied parameters
key param: PARAM_NOT_SUPPORTED: Parameter 'pub' is not supported (supported parameters: group, %s)
missing generate params: GENERATE_FAILED: Generating failed for the key algorithm 'EC' (missing or invalid parameters)
