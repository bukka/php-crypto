--TEST--
Crypto\MAC::__clone basic usage.
--FILE--
<?php
$objects = array(
	new Crypto\MAC('HMAC', 'key', array('digest' => 'sha256')),
	new Crypto\MAC('CMAC', str_repeat('k', 16), array('cipher' => 'aes-128-cbc')),
);
foreach ($objects as $mac) {
	// before update
	$early_clone = clone $mac;
	$mac->update('data1');
	$clone = clone $mac;
	echo "{$clone->getAlgorithmName()} {$clone->getSize()} {$clone->getBlockSize()}\n";
	$digest = $mac->update('data2')->hexdigest();
	var_dump($clone->update('data2')->hexdigest() === $digest);
	var_dump($early_clone->update('data1data2')->hexdigest() === $digest);

	// after digest
	$clone = clone $mac;
	echo "{$clone->getAlgorithmName()} {$clone->getSize()} {$clone->getBlockSize()}\n";
	try {
		$clone->digest();
	}
	catch (Crypto\MACException $e) {
		var_dump($e->getCode() === Crypto\MACException::ALREADY_FINALIZED);
	}
}
?>
--EXPECT--
HMAC 32 64
bool(true)
bool(true)
HMAC 32 64
bool(true)
CMAC 16 16
bool(true)
bool(true)
CMAC 16 16
bool(true)
