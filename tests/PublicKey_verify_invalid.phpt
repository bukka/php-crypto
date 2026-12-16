--TEST--
Crypto\PublicKey::verify returns false for all invalid signatures.
--FILE--
<?php
use Crypto\PrivateKey;

$algorithms = array(
	'RSA' => array('bits' => 1024),
	'RSA-PSS' => array('bits' => 1024),
	'EC' => array('group' => 'P-256'),
	'SM2' => array(),
	'ED25519' => array(),
	'ED448' => array(),
);
if (Crypto\PKey::hasAlgorithm('ML-DSA-44')) {
	$algorithms['ML-DSA-44'] = array();
}
foreach ($algorithms as $algorithm => $params) {
	$key = PrivateKey::generate($algorithm, $params);
	$public = $key->getPublicKey();
	$signature = $key->sign('data');
	$length = strlen($signature);
	$tests = array(
		'empty' => '',
		'short' => substr($signature, 0, -1),
		'long' => $signature . "\0",
		'zeros' => str_repeat("\0", $length),
		'ones' => str_repeat("\xff", $length),
		'text' => 'signature',
		'other key' => PrivateKey::generate($algorithm, $params)->sign('data'),
	);
	for ($i = 0; $i < $length; $i += 7) {
		$tests["byte $i"] = substr_replace($signature, chr(ord($signature[$i]) ^ 1), $i, 1);
	}
	foreach ($tests as $name => $value) {
		$result = $public->verify('data', $value);
		if ($result !== false) {
			echo "$algorithm $name: " . var_export($result, true) . "\n";
		}
	}
	if (!$public->verify('data', $signature)) {
		echo "$algorithm: valid signature failed\n";
	}
}
echo "done\n";
?>
--EXPECT--
done
