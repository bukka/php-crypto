--TEST--
Crypto\MAC::__clone of GMAC.
--FILE--
<?php
$mac = new Crypto\MAC('GMAC', str_repeat('k', 16), array(
	'cipher' => 'aes-128-gcm',
	'iv' => str_repeat('i', 12),
));
$mac->update('data1');
// copying of the GCM context is not supported in older OpenSSL versions
try {
	$clone = clone $mac;
	var_dump($clone->update('data2')->digest() === $mac->update('data2')->digest());
}
catch (Crypto\MACException $e) {
	// the original object has to stay usable
	var_dump($e->getCode() === Crypto\MACException::CLONE_FAILED
		&& !isset($clone) && strlen($mac->digest()) === 16);
}
echo "DONE\n";
?>
--EXPECT--
bool(true)
DONE
