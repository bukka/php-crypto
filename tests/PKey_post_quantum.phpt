--TEST--
Post-quantum keys
--SKIPIF--
<?php
if (!Crypto\PKey::hasAlgorithm('ML-KEM-768')) die('skip ML-KEM not supported (OpenSSL 3.5+ required)');
?>
--FILE--
<?php
foreach (array('ML-KEM-768' => 64, 'ML-DSA-65' => 32) as $algorithm => $seed_length) {
	$key = Crypto\PrivateKey::generate($algorithm);
	$public = $key->getPublicKey();
	echo $key->getAlgorithmName() . ' ' . strlen($key->getParam('seed')) . "\n";
	var_dump($key->check(), $public->check(), array_keys($public->getParams()));

	var_dump(Crypto\PrivateKey::fromParams($algorithm, array('seed' => $key->getParam('seed')))->equals($key));
	var_dump(Crypto\PrivateKey::fromString($key->toPEM())->equals($key));
	var_dump(Crypto\PublicKey::fromString($public->toPEM())->equals($key));

	$seed = str_repeat('s', $seed_length);
	var_dump(Crypto\PrivateKey::generate($algorithm, array('seed' => $seed))->getParam('seed') === $seed);
}
?>
--EXPECT--
ML-KEM-768 64
bool(true)
bool(true)
array(1) {
  [0]=>
  string(3) "pub"
}
bool(true)
bool(true)
bool(true)
bool(true)
ML-DSA-65 32
bool(true)
bool(true)
array(1) {
  [0]=>
  string(3) "pub"
}
bool(true)
bool(true)
bool(true)
bool(true)
