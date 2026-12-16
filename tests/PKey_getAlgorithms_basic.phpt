--TEST--
Crypto\PKey::getAlgorithms basic usage.
--FILE--
<?php
$algorithms = Crypto\PKey::getAlgorithms();
var_dump(array_values(array_intersect(array('DH', 'DSA', 'EC', 'ED25519', 'RSA', 'X25519'), $algorithms)));
var_dump(Crypto\PKey::getAlgorithms(false, 'x') === array_values(array_filter($algorithms, function($name) {
	return $name[0] === 'X';
})));
var_dump(in_array('id-ecPublicKey', $algorithms), in_array('id-ecPublicKey', Crypto\PKey::getAlgorithms(true)));
var_dump(Crypto\PKey::getAlgorithms(false, 'nnn'));
?>
--EXPECT--
array(6) {
  [0]=>
  string(2) "DH"
  [1]=>
  string(3) "DSA"
  [2]=>
  string(2) "EC"
  [3]=>
  string(7) "ED25519"
  [4]=>
  string(3) "RSA"
  [5]=>
  string(6) "X25519"
}
bool(true)
bool(false)
bool(true)
array(0) {
}
