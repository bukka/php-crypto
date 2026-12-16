--TEST--
Crypto\PrivateKey::sign and Crypto\PublicKey::verify basic usage.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\PublicKey;

echo "# test vectors\n";
// calculated independently
$rsa = pkey_rsa_1024();
$rsa_signature = hex2bin('a44b767d2df920b1c1b1809ee3fe02b068f9f978e9486218179e4b50ca2f048943d7527d607c5e0e3c77300e'
	. 'a771d3b0ba19981c67ad3714d58f1b00406a8af8900f3d7ad3dc75f19361cff7cc21d0465888ea0405f17fb2'
	. '10007ffbdaeb685d442deea9276f8f6846c5a120a079ccfcced41d98e926602e92a45c10abe03207');
var_dump($rsa->sign('data', 'sha256') === $rsa_signature);
var_dump($rsa->getPublicKey()->verify('data', $rsa_signature, 'sha256'));
// RFC 8032
$ed25519 = PrivateKey::fromParams('ED25519', array(
	'priv' => hex2bin('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')));
$signature = $ed25519->sign('');
echo bin2hex($signature) . "\n";
var_dump($ed25519->getPublicKey()->verify('', $signature));
// RFC 6979
$ec = PublicKey::fromParams('EC', array('group' => 'P-256', 'pub' => hex2bin(
	'0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6'
	. '7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299')));
$signature = hex2bin('3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716'
	. '022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8');
var_dump($ec->verify('sample', $signature, 'sha256'));
var_dump($ec->verify('Sample', $signature, 'sha256'));

echo "# default digest\n";
var_dump($rsa->sign('data') === $rsa_signature);
var_dump($rsa->getPublicKey()->verify('data', $rsa_signature));

echo "# algorithms\n";
$keys = array(
	'RSA' => $rsa,
	'RSA-PSS' => PrivateKey::generate('RSA-PSS', array('bits' => 1024)),
	'EC' => PrivateKey::generate('EC', array('group' => 'P-384')),
	'DSA' => Crypto\DomainParameters::generate('DSA', array('pbits' => 1024, 'qbits' => 160))->generateKey(),
	'SM2' => PrivateKey::generate('SM2'),
	'ED25519' => $ed25519,
	'ED448' => PrivateKey::generate('ED448'),
);
$data = str_repeat("data\0", 10000);
foreach ($keys as $name => $key) {
	echo "$name:";
	$public = $key->getPublicKey();
	$digests = strpos($name, 'ED') === 0 ? array(null) : ($name === 'SM2' ? array(null, 'SM3') : array(null, 'sha256', 'SHA512'));
	foreach ($digests as $digest) {
		$signature = $key->sign($data, $digest);
		echo ' ' . result($public->verify($data, $signature, $digest)) . ' ' . result($public->verify("$data.", $signature, $digest));
	}
	echo "\n";
}
var_dump($rsa->getPublicKey()->verify('data', $rsa_signature, 'sha512'));
var_dump($keys['RSA-PSS']->getPublicKey()->verify('data', $rsa_signature));

function result($value) {
	return var_export($value, true);
}
?>
--EXPECT--
# test vectors
bool(true)
bool(true)
e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b
bool(true)
bool(true)
bool(false)
# default digest
bool(true)
bool(true)
# algorithms
RSA: true false true false true false
RSA-PSS: true false true false true false
EC: true false true false true false
DSA: true false true false true false
SM2: true false true false
ED25519: true false
ED448: true false
bool(false)
bool(false)
