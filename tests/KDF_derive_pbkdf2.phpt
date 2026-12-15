--TEST--
Crypto\KDF::derive with PBKDF2.
--FILE--
<?php
function test($name, $params, $expected) {
	$kdf = new Crypto\KDF($name, $params);
	$key = bin2hex($kdf->derive(strlen($expected) / 2));
	echo $name . ' ' . ($key === $expected ? 'OK' : "FAILED: $key") . "\n";
}

function test_sha1($pass, $salt, $iter, $expected) {
	test('PBKDF2', array('digest' => 'sha1', 'pass' => $pass, 'salt' => $salt, 'iter' => $iter), $expected);
}
// RFC 6070
test_sha1('password', 'salt', 1, '0c60c80f961f0e71f3a9b524af6012062fe037a6');
test_sha1('password', 'salt', 2, 'ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957');
test_sha1('password', 'salt', 4096, '4b007901b765489abead49d926f721d065a429c1');
test_sha1('passwordPASSWORDpassword', 'saltSALTsaltSALTsaltSALTsaltSALTsalt', 4096,
	'3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038');
test_sha1("pass\0word", "sa\0lt", 4096, '56fa6aa75548099dcc37d7f03425e0c3');
?>
--EXPECT--
PBKDF2 OK
PBKDF2 OK
PBKDF2 OK
PBKDF2 OK
PBKDF2 OK
