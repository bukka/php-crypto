--TEST--
Crypto\MAC::digest basic usage.
--FILE--
<?php
function test($name, $key, $params, $data, $expected) {
	$mac = new Crypto\MAC($name, pack('H*', $key), $params);
	$digest = bin2hex($mac->update(pack('H*', $data))->digest());
	echo $name . ' ' . ($digest === $expected ? 'OK' : "FAILED: $digest") . "\n";
}

// HMAC - RFC 2202 and RFC 4231
$key = bin2hex('Jefe');
$data = bin2hex('what do ya want for nothing?');
test('HMAC', $key, array('digest' => 'md5'), $data, '750c783e6ab0b503eaa86e310a5db738');
test('HMAC', $key, array('digest' => 'sha1'), $data, 'effcdf6ae5eb2fa2d27416d5f184df9c259a7c79');
test('HMAC', $key, array('digest' => 'sha256'), $data,
	'5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
// empty key
test('HMAC', '', array('digest' => 'sha256'), $data,
	hash_hmac('sha256', 'what do ya want for nothing?', ''));

// CMAC - NIST SP 800-38B
$params = array('cipher' => 'AES-128-CBC');
$key = '2b7e151628aed2a6abf7158809cf4f3c';
test('CMAC', $key, $params, '', 'bb1d6929e95937287fa37d129b756746');
test('CMAC', $key, $params, '6bc1bee22e409f96e93d7e117393172a', '070a16b46b4d4144f79bdd9dd04a287c');
test('CMAC', $key, $params,
	'6bc1bee22e409f96e93d7e117393172a' .
	'ae2d8a571e03ac9c9eb76fac45af8e51' .
	'30c81c46a35ce411',
	'dfa66747de9ae63030ca32611497c827');
test('CMAC', $key, $params,
	'6bc1bee22e409f96e93d7e117393172a' .
	'ae2d8a571e03ac9c9eb76fac45af8e51' .
	'30c81c46a35ce411e5fbc1191a0a52ef' .
	'f69f2445df4f9b17ad2b417be66c3710',
	'51f0bebf7e3b9d92fc49741779363cfe');
test('CMAC', '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4',
	array('cipher' => 'AES-256-CBC'),
	'6bc1bee22e409f96e93d7e117393172a', '28a7023f452e8f82bd4bf28d8c37c35c');
?>
--EXPECT--
HMAC OK
HMAC OK
HMAC OK
HMAC OK
CMAC OK
CMAC OK
CMAC OK
CMAC OK
CMAC OK
