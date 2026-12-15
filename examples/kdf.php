<?php

namespace Crypto;

$password = 'password';
$salt = Rand::generate(16);

try {
	// PBKDF2
	$kdf = new KDF('PBKDF2', ['digest' => 'sha256', 'iter' => 600000]);
	$key = $kdf->derive(32, ['pass' => $password, 'salt' => $salt]);
	echo "PBKDF2: " . bin2hex($key) . PHP_EOL;

	// Argon2id is available since OpenSSL 3.2
	if (KDF::hasAlgorithm('ARGON2ID')) {
		$kdf = new KDF('ARGON2ID', ['memcost' => 65536, 'iter' => 3, 'lanes' => 4]);
		$key = $kdf->derive(32, ['pass' => $password, 'salt' => $salt]);
		echo "Argon2id: " . bin2hex($key) . PHP_EOL;
	}

	// more keys from a single secret using HKDF
	$kdf = new KDF('HKDF', ['digest' => 'sha256', 'key' => $key, 'salt' => $salt]);
	echo "Encryption key: " . bin2hex($kdf->derive(16, ['info' => 'encryption'])) . PHP_EOL;
	echo "MAC key: " . bin2hex($kdf->derive(32, ['info' => 'authentication'])) . PHP_EOL;
}
catch (KDFException $e) {
	echo $e->getMessage() . PHP_EOL;
}
