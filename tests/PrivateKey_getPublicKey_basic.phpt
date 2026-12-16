--TEST--
Crypto\PrivateKey::getPublicKey basic usage.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

$public = Crypto\PrivateKey::fromString(PKEY_EC_PRIVATE)->getPublicKey();
var_dump($public instanceof Crypto\PublicKey, $public->toPEM() === PKEY_EC_PUBLIC);
var_dump(array_key_exists('priv', $public->getParams()), $public->getParam('priv'));

$rsa = Crypto\PrivateKey::generate('RSA');
var_dump(array_keys($rsa->getPublicKey()->getParams()));

// the restrictions have to be kept
$pss = Crypto\PrivateKey::generate('RSA-PSS', array('digest' => 'SHA384', 'mgf1-digest' => 'SHA384', 'saltlen' => 48));
$oid = hex2bin('0609608648016503040202');
var_dump(substr_count($pss->getPublicKey()->toDER(), $oid));
?>
--EXPECT--
bool(true)
bool(true)
bool(false)
NULL
array(2) {
  [0]=>
  string(1) "n"
  [1]=>
  string(1) "e"
}
int(2)
