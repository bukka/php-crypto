--TEST--
Crypto\PKey::getParams basic usage.
--FILE--
<?php
function test($algorithm, $params = array()) {
	$private = Crypto\PrivateKey::generate($algorithm, $params);
	$public = $private->getPublicKey();
	echo $algorithm . ': ' . implode(' ', array_keys($private->getParams())) . "\n";
	var_dump(array_diff_key($private->getParams(), $public->getParams()) !== array());

	$private_copy = Crypto\PrivateKey::fromParams($algorithm, $private->getParams());
	$public_copy = Crypto\PublicKey::fromParams($algorithm, $public->getParams());
	var_dump($private_copy->getParams() === $private->getParams(), $private_copy->check());
	var_dump($public_copy->getParams() === $public->getParams(), $public_copy->equals($private));
}

test('RSA');
test('RSA', array('bits' => 3072, 'e' => 17));
test('EC', array('group' => 'P-521'));
test('DH', array('group' => 'ffdhe2048'));
test('X25519');
test('ED448');
?>
--EXPECTF--
RSA: n e d rsa-factor1 rsa-factor2 rsa-exponent1 rsa-exponent2 rsa-coefficient1
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
RSA: n e d rsa-factor1 rsa-factor2 rsa-exponent1 rsa-exponent2 rsa-coefficient1
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
EC: %Agroup%Apub%Apriv%A
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
DH: p %Agroup%A
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
X25519: pub priv
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
ED448: pub priv
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
