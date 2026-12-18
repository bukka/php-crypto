--TEST--
Crypto\PKey::getParam basic usage.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

$private = Crypto\PrivateKey::fromString(PKEY_EC_PRIVATE);
$public = $private->getPublicKey();

var_dump($private->getParam('group'), $private->getParam('bits'));
var_dump(strlen($private->getParam('priv')));
// the public key is always compressed before OpenSSL 3.0.8
$x = $private->getParam('qx');
$y = $private->getParam('qy');
$pub = $private->getParam('pub');
var_dump($pub === "\x04$x$y" || $pub === chr(2 + (ord($y[31]) & 1)) . $x);
var_dump($public->getParam('pub') === $pub);
var_dump($public->getParam('encoded-pub-key') === "\x04$x$y");
var_dump($public->getParam(Crypto\Param::EC_PUB_X) === $x);

echo "# not available\n";
var_dump($public->getParam('priv'));

echo "# integers\n";
$rsa = Crypto\PrivateKey::generate('RSA');
var_dump(bin2hex($rsa->getParam('e')), strlen($rsa->getParam('n')), $rsa->getParam('max-size'));

echo "# the same value as in getParams\n";
foreach (array($private, $public, $rsa, $rsa->getPublicKey()) as $key) {
	foreach ($key->getParams() as $name => $value) {
		if ($key->getParam($name) !== $value) {
			echo "$name is different\n";
		}
	}
}

echo "# errors\n";
foreach (array('nnn', "bits\0", '') as $name) {
	pkey_test('param', function() use ($public, $name) {
		return $public->getParam($name);
	});
}
?>
--EXPECTF--
string(10) "prime256v1"
int(256)
int(32)
bool(true)
bool(true)
bool(true)
bool(true)
# not available
NULL
# integers
string(6) "010001"
int(256)
int(256)
# the same value as in getParams
# errors
param: PARAM_NOT_SUPPORTED: Parameter 'nnn' is not supported (supported parameters: bits, %s)
param: PARAM_NOT_SUPPORTED: Parameter 'bits' is not supported (supported parameters: bits, %s)
param: PARAM_NOT_SUPPORTED: Parameter '' is not supported (supported parameters: bits, %s)
