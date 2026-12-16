--TEST--
Crypto\PrivateKey::sign and Crypto\PublicKey::verify with RSA-PSS padding.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\PublicKey;

$key = pkey_rsa_1024();
$public = $key->getPublicKey();
$pss = array(Param::PAD_MODE => Param::PAD_MODE_PSS);

echo "# test vector\n";
// calculated independently for empty salt
$signature = hex2bin('5992fd01cc4a7f6b81078b3c705d01692f31cbdabfc32bc274e03a77bc5b36dccabde07b5c10222c34fcc63a'
	. '68fc3e499a7abd6aa12e5066e4034f8fa4c1f0a2b81f6994c1c40d20fb9ef5de174e4921d23693a00be72b19'
	. 'a97b1561c908029da46fc5e4b798f0ecb17393e40ecf261423222b20bc5ec7f0ff7ed27fa59536bc');
var_dump($key->sign('data', 'sha256', $pss + array(Param::SALTLEN => '0')) === $signature);
var_dump($public->verify('data', $signature, 'sha256', $pss));

echo "# padding\n";
$signature = $key->sign('data', 'sha256', $pss);
var_dump($public->verify('data', $signature, 'sha256', $pss));
var_dump($public->verify('data', $signature, 'sha256'));
var_dump($public->verify('data', $key->sign('data', 'sha256'), 'sha256', $pss));
$pkcs1 = array(Param::PAD_MODE => Param::PAD_MODE_PKCS1);
var_dump($key->sign('data', 'sha256', $pkcs1) === $key->sign('data', 'sha256'));

echo "# salt length\n";
foreach (array(Param::SALTLEN_DIGEST, Param::SALTLEN_MAX, '20') as $length) {
	$signature = $key->sign('data', 'sha256', $pss + array(Param::SALTLEN => $length));
	echo "$length:";
	foreach (array(Param::SALTLEN_AUTO, $length, '32', '20') as $verify_length) {
		echo ' ' . var_export($public->verify('data', $signature, 'sha256',
				$pss + array(Param::SALTLEN => $verify_length)), true);
	}
	echo "\n";
}

echo "# MGF1 digest\n";
$mgf1 = $pss + array(Param::MGF1_DIGEST => 'sha1');
$signature = $key->sign('data', 'sha256', $mgf1);
var_dump($public->verify('data', $signature, 'sha256', $mgf1));
var_dump($public->verify('data', $signature, 'sha256', $pss));

echo "# restricted key\n";
$key = PrivateKey::generate('RSA-PSS', array(
	'bits' => 1024, 'digest' => 'SHA256', 'mgf1-digest' => 'SHA256', 'saltlen' => 32));
$public = $key->getPublicKey();
var_dump($public->verify('data', $key->sign('data'), 'sha256', array(Param::SALTLEN => Param::SALTLEN_DIGEST)));
pkey_test('digest', function() use ($key) {
	return $key->sign('data', 'sha512');
});
pkey_test('salt length', function() use ($key) {
	return $key->sign('data', 'sha256', array(Param::SALTLEN => '20'));
});
pkey_test('padding', function() use ($public) {
	return $public->verify('data', 'signature', 'sha256', array(Param::PAD_MODE => Param::PAD_MODE_PKCS1));
});
?>
--EXPECT--
# test vector
bool(true)
bool(true)
# padding
bool(true)
bool(false)
bool(false)
bool(true)
# salt length
digest: true true true false
max: true true false false
20: true true false true
# MGF1 digest
bool(true)
bool(false)
# restricted key
bool(true)
digest: DIGEST_NOT_SUPPORTED: The digest 'sha512' does not exist or it is not supported by the key algorithm 'RSA-PSS'
salt length: SIGN_FAILED: Signing failed (invalid parameters or data)
padding: VERIFY_FAILED: The signature cannot be verified (invalid parameters)
