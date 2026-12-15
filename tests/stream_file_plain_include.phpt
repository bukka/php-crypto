--TEST--
Stream crypto.file plain include test
--FILE--
<?php
$file = __DIR__ . '/stream_file_plain_include.tmp';
file_put_contents($file, 'INCLUDED');
include 'crypto.file://' . $file;
?>
--CLEAN--
<?php
@unlink(__DIR__ . '/stream_file_plain_include.tmp');
?>
--EXPECT--
INCLUDED
