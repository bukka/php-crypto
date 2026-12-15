--TEST--
Crypto\KDF::getAlgorithms basic usage.
--FILE--
<?php
$algorithms = Crypto\KDF::getAlgorithms();
var_dump(in_array('PBKDF2', $algorithms), in_array('HKDF', $algorithms));
foreach ($algorithms as $algorithm) {
	if (!Crypto\KDF::hasAlgorithm($algorithm)) {
		echo "$algorithm not found\n";
	}
}
// aliases contain object identifiers
var_dump(in_array('1.2.840.113549.1.5.12', $algorithms));
var_dump(in_array('1.2.840.113549.1.5.12', Crypto\KDF::getAlgorithms(true)));
// prefix
var_dump(Crypto\KDF::getAlgorithms(false, 'pbk'));
?>
--EXPECT--
bool(true)
bool(true)
bool(false)
bool(true)
array(1) {
  [0]=>
  string(6) "PBKDF2"
}
