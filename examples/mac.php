<?php

namespace Crypto;

$key = Rand::generate(32);
$data1 = "Test";
$data2 = "Data";

try {
	// HMAC
	$hmac = new MAC('HMAC', $key, ['digest' => 'sha256']);
	echo "Algorithm: " . $hmac->getAlgorithmName() . PHP_EOL;
	echo "Size: " . $hmac->getSize() . PHP_EOL;
	echo "Block size: " . $hmac->getBlockSize() . PHP_EOL;
	$digest = $hmac->update($data1)->update($data2)->digest();
	echo "HMAC: " . bin2hex($digest) . PHP_EOL;

	// verification (always use hash_equals for comparison)
	$hmac = new MAC('HMAC', $key, ['digest' => 'sha256']);
	$expected = $hmac->update($data1 . $data2)->digest();
	echo "Verified: " . (hash_equals($expected, $digest) ? 'yes' : 'no') . PHP_EOL;

	// CMAC
	$cmac = new MAC('CMAC', $key, ['cipher' => 'aes-256-cbc']);
	echo "CMAC: " . $cmac->update($data1 . $data2)->hexdigest() . PHP_EOL;
}
catch (MACException $e) {
	echo $e->getMessage() . PHP_EOL;
}
