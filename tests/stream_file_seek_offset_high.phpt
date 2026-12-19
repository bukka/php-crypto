--TEST--
Stream crypto.file seek with too high offset
--SKIPIF--
<?php if (PHP_INT_SIZE < 8) die('Skip: 64bit only'); ?>
--FILE--
<?php
$filename = __DIR__ . "/stream_file_seek_offset_high.tmp";
file_put_contents($filename, "data");
$stream = fopen("crypto.file://" . $filename, "r");
var_dump(fseek($stream, 2147483648));
var_dump(fseek($stream, 2));
var_dump(fread($stream, 2));
?>
--CLEAN--
<?php
@unlink(__DIR__ . "/stream_file_seek_offset_high.tmp");
?>
--EXPECTF--

Warning: fseek(): The offset greater than 2147483647 is not allowed in %s on line %d
int(-1)
int(0)
string(2) "ta"
