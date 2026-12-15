--TEST--
Crypto\Hash::__construct basic usage.
--FILE--
<?php
// basic creation
$hash = new Crypto\Hash('sha256');
if ($hash instanceof Crypto\Hash)
	echo "FOUND\n";
// invalid creation
try {
	$hash = new Crypto\Hash('nnn');	
}
catch (Crypto\HashException $e) {
	if ($e->getCode() === Crypto\HashException::HASH_ALGORITHM_NOT_FOUND) {
		echo "NOT FOUND\n";
	}
}
?>
--EXPECT--
FOUND
NOT FOUND
