<?php
define('BASE_DIR', dirname(__DIR__));

$indent = 3;

$conf = array(
	array(
		'role' => 'doc',
		'pattern' => 'CREDITS',
	),
	array(
		'role' => 'doc',
		'pattern' => 'LICENSE',
	),
	array(
		'role' => 'doc',
		'pattern' => '*.md',
	),
	array(
		'role' => 'src',
		'pattern' => 'config.m4',
	),
	array(
		'role' => 'src',
		'pattern' => 'config.w32',
	),
	array(
		'role' => 'src',
		'pattern' => 'php_crypto*.h',
	),
	array(
		'role' => 'src',
		'pattern' => 'crypto*.c',
	),
	array(
		'role' => 'src',
		'pattern' => 'crypto*.stub.php',
	),
	array(
		'role' => 'src',
		'pattern' => 'crypto*_arginfo.h',
	),
	array(
		'dir' => 'docs',
		'role' => 'doc',
		'pattern' => '{*,*/*}.md',
	),
	array(
		'dir' => 'examples',
		'role' => 'doc',
		'pattern' => '*.php',
	),
	array(
		'dir' => 'tests',
		'role' => 'test',
		'pattern' => '*.{inc,phpt}',
	),
);

function print_files($indent_str, $role, $pattern, $rel_dir = "") {
	if ($rel_dir)
		$rel_dir .= "/";
	$abs_dir = BASE_DIR . "/" . $rel_dir;
	foreach (glob($abs_dir . $pattern, GLOB_BRACE) as $path) {
		printf('%s<file role="%s" name="%s"/>%s', $indent_str, $role, substr($path, strlen($abs_dir)), "\n");
	}
}

$indent_str = str_repeat(' ', $indent);
foreach ($conf as $e) {
	if (!isset($e['dir']))
		$e['dir'] = '';
	if ($e['dir']) {
		printf('%s<dir name="%s">%s', $indent_str, $e['dir'], "\n");
		$indent_str .= ' ';
	}
	print_files($indent_str, $e['role'], $e['pattern'], $e['dir']);
	if ($e['dir']) {
		$indent_str = str_repeat(' ', $indent);
		printf('%s</dir>%s', $indent_str, "\n");
	}
}

