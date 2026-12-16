--TEST--
Crypto\PrivateKey::derive basic usage.
--FILE--
<?php
use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\PublicKey;

echo "# test vectors\n";
// RFC 7748
$private = PrivateKey::fromParams('X25519', array(
	'priv' => hex2bin('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')));
$public = PublicKey::fromParams('X25519', array(
	'pub' => hex2bin('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')));
echo 'X25519: ' . bin2hex($private->derive($public)) . "\n";
// RFC 5903
$private = PrivateKey::fromParams('EC', array('group' => 'P-256',
	'priv' => hex2bin('c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433')));
$public = PublicKey::fromParams('EC', array('group' => 'P-256',
	'pub' => hex2bin('04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63'
		. '56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab')));
$secret = $private->derive($public);
echo 'EC: ' . bin2hex($secret) . "\n";

echo "# KDF\n";
$params = array(
	Param::KDF_TYPE => Param::KDF_TYPE_X963,
	Param::KDF_DIGEST => 'sha256',
	Param::KDF_OUTLEN => 48,
	Param::KDF_UKM => 'info',
);
$key = $private->derive($public, $params);
echo bin2hex($key) . "\n";
$kdf = new Crypto\KDF('X963KDF', array('digest' => 'sha256', 'info' => 'info'));
var_dump($kdf->derive(48, array('key' => $secret)) === $key);

echo "# both sides\n";
$algorithms = array(
	'X25519' => array(),
	'X448' => array(),
	'EC' => array('group' => 'P-521'),
	'DH' => array('group' => 'ffdhe2048'),
	'DHX' => array('group' => 'dh_2048_256'),
);
foreach ($algorithms as $algorithm => $key_params) {
	$alice = PrivateKey::generate($algorithm, $key_params);
	$bob = PrivateKey::generate($algorithm, $key_params);
	$params = strpos($algorithm, 'DH') === 0 ? array(Param::DH_PAD => true) : array();
	$secret = $alice->derive($bob->getPublicKey(), $params);
	echo "$algorithm: " . strlen($secret) . ' ';
	var_dump($secret === $bob->derive($alice->getPublicKey(), $params));
}

echo "# DH padding\n";
$alice = PrivateKey::fromParams('DH', array(
	'group' => 'ffdhe2048', 'priv' => "\1" . str_repeat("\0", 26) . "\x01\xf5"));
$bob = PrivateKey::fromParams('DH', array(
	'group' => 'ffdhe2048', 'priv' => "\1" . str_repeat("\0", 26) . "\x30\x39"));
// the secret is the same as public key if the peer public key is the generator
$bob_public = PublicKey::fromParams('DH', array('group' => 'ffdhe2048',
	'pub' => $bob->derive(PublicKey::fromParams('DH', array('group' => 'ffdhe2048', 'pub' => 2)))));
$secret = $alice->derive($bob_public);
echo strlen($secret) . ' ' . hash('sha256', $secret) . "\n";
$padded_secret = $alice->derive($bob_public, array(Param::DH_PAD => true));
echo strlen($padded_secret) . ' ' . hash('sha256', $padded_secret) . "\n";
var_dump($padded_secret === "\0" . $secret);
?>
--EXPECT--
# test vectors
X25519: 4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
EC: d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de
# KDF
1660bc357314e58d942a6546ef9cc0a1ce31f1960ca93a8d77d2a2838bfd69e97e30a832431c5310593e0ed7e17cb399
bool(true)
# both sides
X25519: 32 bool(true)
X448: 56 bool(true)
EC: 66 bool(true)
DH: 256 bool(true)
DHX: 256 bool(true)
# DH padding
255 6c87fbb98db70d006125e45eb5c39b71eb3c5e88e202c5db6ef91be7a0768ad9
256 e4cca837575b7ae16d90c1365f79aed49d349045c772280fb27ccb55a1456ee3
bool(true)
