--TEST--
Crypto\MAC cannot be used after digest.
--FILE--
<?php
foreach (array('digest', 'hexdigest') as $final) {
	$mac = new Crypto\MAC('HMAC', 'key', array('digest' => 'sha256'));
	$mac->update('data')->$final();
	foreach (array('update', 'digest', 'hexdigest') as $method) {
		try {
			$method === 'update' ? $mac->update('data') : $mac->$method();
		}
		catch (Crypto\MACException $e) {
			if ($e->getCode() === Crypto\MACException::ALREADY_FINALIZED) {
				echo $e->getMessage() . "\n";
			}
		}
	}
	// getters still work
	echo "{$mac->getAlgorithmName()} {$mac->getSize()} {$mac->getBlockSize()}\n";
}
?>
--EXPECT--
MAC object cannot be used after creating of digest
MAC object cannot be used after creating of digest
MAC object cannot be used after creating of digest
HMAC 32 64
MAC object cannot be used after creating of digest
MAC object cannot be used after creating of digest
MAC object cannot be used after creating of digest
HMAC 32 64
