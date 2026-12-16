--TEST--
Crypto\PrivateKey::sign with deterministic nonce for EC.
--SKIPIF--
<?php
try {
	Crypto\PrivateKey::generate('EC', array('group' => 'P-256'))->sign('', null, array('nonce-type' => 1));
} catch (Crypto\PKeyException $e) {
	die('skip nonce type not supported (OpenSSL 3.4+ required)');
}
?>
--FILE--
<?php
// RFC 6979
$key = Crypto\PrivateKey::fromParams('EC', array(
	'group' => 'P-256',
	'pub' => hex2bin('0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6'
		. '7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299'),
	'priv' => hex2bin('c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721'),
));
echo bin2hex($key->sign('sample', 'sha256', array(Crypto\Param::NONCE_TYPE => 1))) . "\n";
var_dump($key->sign('sample', 'sha256') === $key->sign('sample', 'sha256'));
?>
--EXPECT--
3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8
bool(false)
