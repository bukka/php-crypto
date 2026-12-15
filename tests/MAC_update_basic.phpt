--TEST--
Crypto\MAC::update basic usage.
--FILE--
<?php
$mac = new Crypto\MAC('HMAC', 'key', array('digest' => 'sha256'));
var_dump($mac->update('The quick brown fox ') === $mac);
echo $mac->update('jumps over ')->update('')->update('the lazy dog')->hexdigest() . "\n";
?>
--EXPECT--
bool(true)
f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8
