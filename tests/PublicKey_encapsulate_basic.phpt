--TEST--
Crypto\PublicKey::encapsulate and Crypto\PrivateKey::decapsulate basic usage.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\PublicKey;

$private = PrivateKey::generate('RSA', array('bits' => 2048));
$public = $private->getPublicKey();

echo "# default operation\n";
$encapsulation = $public->encapsulate();
echo get_class($encapsulation) . ' ' . strlen($encapsulation->ciphertext) . ' '
	. strlen($encapsulation->sharedSecret) . "\n";
var_dump($private->decapsulate($encapsulation->ciphertext) === $encapsulation->sharedSecret);

echo "# selected operation\n";
$params = array(Param::KEM_OPERATION => Param::KEM_OPERATION_RSASVE);
$encapsulation2 = $public->encapsulate($params);
var_dump($private->decapsulate($encapsulation2->ciphertext, $params) === $encapsulation2->sharedSecret);
var_dump($private->decapsulate($encapsulation2->ciphertext) === $encapsulation2->sharedSecret);

echo "# random secret\n";
var_dump($encapsulation->sharedSecret === $encapsulation2->sharedSecret);
var_dump($encapsulation->ciphertext === $encapsulation2->ciphertext);

echo "# secret with leading zeros\n";
// calculated independently: ciphertext = secret ^ e mod n
$private = pkey_rsa_1024();
$secret = $private->decapsulate(hex2bin('4c03719546a31f5b5cdb155152640cb1d58c9c6678b2e88fca383d2c2c45e6b52ed71d765c6728885651bcf3'
		. '5ff8fea5408a5f1eb9a2310f0406a2bcb2848e3104fba8d80c951f56a5f836f2e95f48aa70c12f504f98ffe0'
		. '64a73dc2a10690501980ef45df00adcc619add826df1977da8ddc21af5bf1c12da8799f611b3b84d'));
echo strlen($secret) . "\n";
var_dump(bin2hex($secret) === '002963d67ef4f5bb51b52571fcafef404d9b8bb3adad7b840f182ce34301d7a724ae5d1d183ff1393354594d'
		. '3ed4b69236ebfafefe21de89d8fdabe1d5b884088a3ca5aa84bba88ec4093fab3d6c52c8d8e831189963b53f'
		. '27057680e96be84955958af49fd57599fb01248bc74a38d81790db557abe18406019e17b3c67bada');
?>
--EXPECT--
# default operation
Crypto\Encapsulation 256 256
bool(true)
# selected operation
bool(true)
bool(true)
# random secret
bool(false)
bool(false)
# secret with leading zeros
128
bool(true)
