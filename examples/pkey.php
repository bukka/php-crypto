<?php

namespace Crypto;

try {
	// generate key
	$private_key = PrivateKey::generate('EC', [Param::GROUP => 'P-256']);
	echo "Algorithm: " . $private_key->getAlgorithmName() . PHP_EOL;
	echo "Size: " . $private_key->getBits() . PHP_EOL;
	echo "Public key: " . bin2hex($private_key->getParam(Param::PUB)) . PHP_EOL;

	// export and load private key protected by passphrase
	$passphrase = bin2hex(Rand::generate(16));
	$pem = $private_key->toPEM($passphrase);
	echo $pem;
	$loaded_key = PrivateKey::fromString($pem, $passphrase);
	var_dump($loaded_key->equals($private_key));

	// export and load public key
	$pem = $private_key->getPublicKey()->toPEM();
	echo $pem;
	$public_key = PublicKey::fromString($pem);
	var_dump($public_key->check(), $public_key->equals($private_key));

	// create another key with the same domain parameters
	$other_key = $public_key->getDomainParameters()->generateKey();
	var_dump($other_key->equals($private_key));

	// sign data and verify the signature
	$signature = $private_key->sign('data', 'sha256');
	echo "Signature: " . bin2hex($signature) . PHP_EOL;
	var_dump($public_key->verify('data', $signature, 'sha256'));
	var_dump($public_key->verify('other data', $signature, 'sha256'));

	// encrypt and decrypt data
	$rsa_key = PrivateKey::generate('RSA', [Param::BITS => 2048]);
	$params = [Param::PAD_MODE => Param::PAD_MODE_OAEP, Param::DIGEST => 'sha256'];
	$encrypted = $rsa_key->getPublicKey()->encrypt('data', $params);
	echo "Decrypted: " . $rsa_key->decrypt($encrypted, $params) . PHP_EOL;

	// derive shared secret
	$alice_key = PrivateKey::generate('X25519');
	$bob_key = PrivateKey::generate('X25519');
	$secret = $alice_key->derive($bob_key->getPublicKey());
	var_dump($secret === $bob_key->derive($alice_key->getPublicKey()));
	// and use it for deriving of the key
	$hkdf = new KDF('HKDF', [Param::DIGEST => 'sha256', Param::INFO => 'example']);
	echo "Derived key: " . bin2hex($hkdf->derive(32, [Param::KEY => $secret])) . PHP_EOL;

	// encapsulate shared secret (ML-KEM is available since OpenSSL 3.5)
	$kem_key = PrivateKey::generate(PKey::hasAlgorithm('ML-KEM-768') ? 'ML-KEM-768' : 'RSA');
	$encapsulation = $kem_key->getPublicKey()->encapsulate();
	echo "KEM algorithm: " . $kem_key->getAlgorithmName() . PHP_EOL;
	echo "Ciphertext length: " . strlen($encapsulation->ciphertext) . PHP_EOL;
	var_dump($kem_key->decapsulate($encapsulation->ciphertext) === $encapsulation->sharedSecret);
}
catch (PKeyException $e) {
	echo $e->getMessage() . PHP_EOL;
}
