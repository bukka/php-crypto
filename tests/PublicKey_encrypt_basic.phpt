--TEST--
Crypto\PublicKey::encrypt and Crypto\PrivateKey::decrypt basic usage.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;

$key = pkey_rsa_1024();
$public = $key->getPublicKey();
$oaep = array(Param::PAD_MODE => Param::PAD_MODE_OAEP, Param::DIGEST => 'sha256');

echo "# fixed values\n";
// encrypted independently
var_dump($key->decrypt(hex2bin('c805469331e5d65a1bf8d5996714df5e237bc7865267f67144d3dbe93d73a3fde0003a7997d988bfb2a4f279'
	. 'de6819803148edee00eb73e516430bafcaba355baf8c1481c3ea5937229f6becb0d1244dcf7c23186e268d06'
	. '81eae858cbb8e384eb37cb7be3ef4925e93d51bf537526e04125a831e65ef841fae3f734d1e1827c')));
var_dump($key->decrypt(hex2bin('0226946975d47b8f2c3ab4faae2e853720c770bdb1eb0f574a1e1c50d437525aaf5f24b2a8b1a6310c82df5f'
	. '77a9d5bc6426254eabdb939ad4aa1a4fd97cddb246c1061acd63b871fae0eaf90ec40314b26117633f0502a2'
	. '70b8cb97ef58956be4aa14a378fd53b5a6f329fe8b09ee7c844b472af806db3e5f43c2239875b284'), $oaep));
var_dump($key->decrypt(hex2bin('47b02f53cb34982186947e903cfe9742fcb2a31bc7e4408316dbfa301851319cea885b32d87d32f1c8894ad9'
	. '406158296431949d0c59cef2cdf950404af2ccf4adfd5d1b582028b89d3837dbdd81e57691c9f4433d8ee349'
	. '1cd6fd23b82bf067e22f86dd94b79f8e1f0cec95988db0074a5a092d4b949df721aa3d7ccef3f02b'), $oaep + array(Param::OAEP_LABEL => "label\0")));

echo "# paddings\n";
$tests = array(
	'default' => array(array(), 117),
	'PKCS#1' => array(array(Param::PAD_MODE => Param::PAD_MODE_PKCS1), 117),
	'OAEP' => array(array(Param::PAD_MODE => Param::PAD_MODE_OAEP), 86),
	'OAEP SHA-256' => array($oaep, 62),
	'OAEP SHA-256 with SHA-1 MGF1' => array($oaep + array(Param::MGF1_DIGEST => 'sha1'), 62),
	'OAEP label' => array($oaep + array(Param::OAEP_LABEL => 'label'), 62),
);
foreach ($tests as $name => list($params, $max_length)) {
	echo "$name:";
	foreach (array('data', '', "\0", str_repeat("\xff", $max_length)) as $data) {
		$encrypted = $public->encrypt($data, $params);
		echo ' ' . strlen($encrypted) . ' ' . var_export($key->decrypt($encrypted, $params) === $data, true);
	}
	echo ' ' . var_export($public->encrypt('data', $params) === $public->encrypt('data', $params), true);
	try {
		$public->encrypt(str_repeat('a', $max_length + 1), $params);
	} catch (Crypto\PKeyException $e) {
		echo ' ' . var_export($e->getCode() === Crypto\PKeyException::ENCRYPT_FAILED, true);
	}
	echo "\n";
}

echo "# no padding\n";
$data = str_repeat("\1", 128);
$params = array(Param::PAD_MODE => Param::PAD_MODE_NONE);
var_dump($key->decrypt($public->encrypt($data, $params), $params) === $data);

echo "# SM2\n";
$key = PrivateKey::generate('SM2');
$data = str_repeat("data\0", 1000);
foreach (array(array(), array(Param::DIGEST => 'sha256')) as $params) {
	var_dump($key->decrypt($key->getPublicKey()->encrypt($data, $params), $params) === $data);
}
?>
--EXPECT--
# fixed values
string(5) "PKCS1"
string(4) "OAEP"
string(10) "OAEP label"
# paddings
default: 128 true 128 true 128 true 128 true false true
PKCS#1: 128 true 128 true 128 true 128 true false true
OAEP: 128 true 128 true 128 true 128 true false true
OAEP SHA-256: 128 true 128 true 128 true 128 true false true
OAEP SHA-256 with SHA-1 MGF1: 128 true 128 true 128 true 128 true false true
OAEP label: 128 true 128 true 128 true 128 true false true
# no padding
bool(true)
# SM2
bool(true)
bool(true)
