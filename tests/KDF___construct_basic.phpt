--TEST--
Crypto\KDF::__construct basic usage.
--FILE--
<?php
$codes = array_flip((new ReflectionClass('Crypto\KDFException'))->getConstants());

function test($callback) {
	global $codes;
	try {
		$result = $callback();
		echo is_string($result) ? 'DERIVED ' . strlen($result) . "\n" : "CREATED\n";
	}
	catch (Crypto\KDFException $e) {
		echo $codes[$e->getCode()] . ': ' . $e->getMessage() . "\n";
	}
}

function create($algorithm, $params = array()) {
	test(function() use ($algorithm, $params) {
		return new Crypto\KDF($algorithm, $params);
	});
}

$digest = 'sha256';
create('PBKDF2');
create('pbkdf2', array('digest' => &$digest, 'salt' => 'salt', 'iter' => 2000));
create('nnn');

echo "# not supported\n";
create('PBKDF2', array('digest' => 'sha256', 'iterations' => 2000));
create('PBKDF2', array("salt\0" => 'salt'));
create('PBKDF2', array('salt'));

echo "# type\n";
create('PBKDF2', array('iter' => '2000'));
create('PBKDF2', array('salt' => 1));
create('PBKDF2', array('salt' => null));

echo "# value\n";
create('PBKDF2', array('digest' => "sha256\0"));
create('PBKDF2', array('digest' => 'nnn'));
create('PBKDF2', array('iter' => -1));
create('PBKDF2', array('salt' => "sa\0lt"));
?>
--EXPECT--
CREATED
CREATED
KDF_ALGORITHM_NOT_FOUND: KDF algorithm 'nnn' not found
# not supported
PARAM_NOT_SUPPORTED: KDF parameter 'iterations' is not supported by the algorithm
PARAM_NOT_SUPPORTED: KDF parameter 'salt' is not supported by the algorithm
PARAM_NOT_SUPPORTED: KDF parameter '0' is not supported by the algorithm
# type
PARAM_TYPE_INVALID: KDF parameter 'iter' has an invalid type
PARAM_TYPE_INVALID: KDF parameter 'salt' has an invalid type
PARAM_TYPE_INVALID: KDF parameter 'salt' has an invalid type
# value
PARAM_VALUE_INVALID: KDF parameter 'digest' must not contain null bytes
INIT_FAILED: Initialization of KDF algorithm 'PBKDF2' failed (invalid parameters)
INIT_FAILED: Initialization of KDF algorithm 'PBKDF2' failed (invalid parameters)
CREATED
