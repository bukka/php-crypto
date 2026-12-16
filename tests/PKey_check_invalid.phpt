--TEST--
Crypto\PKey::check with invalid keys
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

$params = Crypto\PrivateKey::fromString(PKEY_EC_PRIVATE)->getParams();
$other = Crypto\PrivateKey::generate('EC', array('group' => 'P-256'))->getParams();
$params['priv'] = $other['priv'];
var_dump(Crypto\PrivateKey::fromParams('EC', $params)->check());

$rsa = Crypto\PrivateKey::generate('RSA')->getParams();
var_dump(Crypto\PrivateKey::fromParams('RSA', $rsa)->check());
$rsa['n'] = substr($rsa['n'], 0, -1) . chr(ord(substr($rsa['n'], -1)) ^ 2);
var_dump(Crypto\PrivateKey::fromParams('RSA', $rsa)->check());
?>
--EXPECT--
bool(false)
bool(true)
bool(false)
