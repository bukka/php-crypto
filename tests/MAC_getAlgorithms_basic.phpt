--TEST--
Crypto\MAC::getAlgorithms basic usage.
--FILE--
<?php
$algorithms = Crypto\MAC::getAlgorithms();
var_dump(in_array('HMAC', $algorithms), in_array('CMAC', $algorithms));
var_dump(array_keys($algorithms) === range(0, count($algorithms) - 1));
$sorted = $algorithms;
sort($sorted, SORT_STRING);
var_dump($sorted === $algorithms);

foreach ($algorithms as $algorithm) {
	if (!Crypto\MAC::hasAlgorithm($algorithm)) {
		echo "$algorithm not found\n";
	}
}

// aliases
$aliases = Crypto\MAC::getAlgorithms(true);
var_dump(array_diff($algorithms, $aliases));
var_dump(count(Crypto\MAC::getAlgorithms(true, 'KMAC')) > count(Crypto\MAC::getAlgorithms(false, 'KMAC')));

// prefix
var_dump(Crypto\MAC::getAlgorithms(false, 'hma'));
var_dump(Crypto\MAC::getAlgorithms(false, 'nnn'));
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
array(0) {
}
bool(true)
array(1) {
  [0]=>
  string(4) "HMAC"
}
array(0) {
}
