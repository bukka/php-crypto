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

	// derive shared secret
	$alice_key = PrivateKey::generate('X25519');
	$bob_key = PrivateKey::generate('X25519');
	$secret = $alice_key->derive($bob_key->getPublicKey());
	var_dump($secret === $bob_key->derive($alice_key->getPublicKey()));
	// and use it for deriving of the key
	$hkdf = new KDF('HKDF', [Param::DIGEST => 'sha256', Param::INFO => 'example']);
	echo "Derived key: " . bin2hex($hkdf->derive(32, [Param::KEY => $secret])) . PHP_EOL;

	// ML-KEM is available since OpenSSL 3.5
	if (PKey::hasAlgorithm('ML-KEM-768')) {
		$kem_key = PrivateKey::generate('ML-KEM-768');
		echo $kem_key->getPublicKey()->toPEM();
	}
}
catch (PKeyException $e) {
	echo $e->getMessage() . PHP_EOL;
}
