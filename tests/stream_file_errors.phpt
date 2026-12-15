--TEST--
Stream crypto.file read, write and flush errors
--SKIPIF--
<?php if (!file_exists('/dev/full')) die('Skip: /dev/full is required'); ?>
--FILE--
<?php
$stream = fopen("crypto.file://" . __DIR__, "r");
var_dump(fread($stream, 10));
fclose($stream);

$stream = fopen("crypto.file://" . __FILE__, "r");
var_dump(fwrite($stream, 'data'));
fclose($stream);

$stream = fopen("crypto.file:///dev/full", "w");
var_dump(fwrite($stream, 'data'));
var_dump(fflush($stream));
?>
--EXPECTF--
Warning: fread(): Reading from the crypto stream failed (Is a directory) in %s on line %d
bool(false)

Warning: fwrite(): Writing to the crypto stream failed in %s on line %d
bool(false)
int(4)

Warning: fflush(): Flushing of the crypto stream failed (No space left on device) in %s on line %d
bool(false)
