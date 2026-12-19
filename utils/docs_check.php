<?php
/*
 * Checks that the reference documentation matches the stub files.
 *
 * Usage:
 *   php utils/docs_check.php               check docs/reference
 *   php utils/docs_check.php --signatures  print the signatures of all methods
 *
 * The check fails if a public method, constant or property of a class is not documented, if the
 * signature of a documented method differs from the stub or if a documented method does not exist.
 */

define('BASE_DIR', dirname(__DIR__));
define('REFERENCE_DIR', BASE_DIR . '/docs/reference');
define('LINE_WIDTH', 100);

/* The methods that are documented but that are not in the stub files (object handlers) */
const HANDLER_METHODS = array('__clone');

const PROPERTY_PATTERN = '/^public\s+(?:readonly\s+)?(?:[^\s$]+\s+)?\$(\w+)/';
const METHOD_PATTERN = '/^((?:(?:final|public|private|protected|static)\s+)+)function\s+(\w+)'
	. '\((.*)\)(?::\s*(.+?))?\s*\{\}$/';

function split_params($params) {
	$result = array();
	$depth = 0;
	$current = '';
	foreach (str_split($params) as $char) {
		if ($char === ',' && $depth === 0) {
			$result[] = trim($current);
			$current = '';
			continue;
		}
		if ($char === '(' || $char === '[') {
			$depth++;
		} elseif ($char === ')' || $char === ']') {
			$depth--;
		}
		$current .= $char;
	}
	if (trim($current) !== '') {
		$result[] = trim($current);
	}

	return $result;
}

function format_param($param, $doc_types) {
	$pattern = '/^((?:#\[[^\]]+\]\s*)*)(?:([^\s&$]+)\s+)?(&?\$(\w+))(?:\s*=\s*(.+))?$/';
	if (!preg_match($pattern, $param, $m)) {
		fwrite(STDERR, "Cannot parse parameter: $param\n");
		exit(2);
	}
	$type = $m[2] !== '' ? $m[2] : ($doc_types[$m[4]] ?? '');
	$result = trim($m[1]);
	if ($result !== '') {
		$result .= ' ';
	}
	if ($type !== '') {
		$result .= $type . ' ';
	}
	$result .= $m[3];
	if (isset($m[5])) {
		/* The default value that cannot be expressed in PHP is shown as in the PHP manual */
		$result .= ' = ' . ($m[5] === 'UNKNOWN' ? '?' : $m[5]);
	}

	return $result;
}

function format_signature($class, $modifiers, $name, $params, $return_type) {
	$start = $modifiers . ' ' . $class . '::' . $name . '(';
	$end = ')' . ($return_type !== '' ? ': ' . $return_type : '');
	$line = $start . implode(', ', $params) . $end;
	if (strlen($line) <= LINE_WIDTH) {
		return $line;
	}

	return $start . "\n    " . implode(",\n    ", $params) . "\n" . $end;
}

function parse_stubs() {
	$classes = array();
	foreach (glob(BASE_DIR . '/crypto*.stub.php') as $path) {
		$class = null;
		$doc = '';
		$in_doc = false;
		foreach (file($path, FILE_IGNORE_NEW_LINES) as $line) {
			$line = trim($line);
			if ($in_doc || strpos($line, '/**') === 0) {
				$doc = $in_doc ? $doc . "\n" . $line : $line;
				$in_doc = strpos($line, '*/') === false;
				continue;
			}
			if (preg_match('/^(?:(?:abstract|final)\s+)*class\s+(\w+)/', $line, $m)) {
				$class = $m[1];
				$classes[$class] = array(
					'methods' => array(),
					'constants' => array(),
					'properties' => array(),
				);
			} elseif ($class && preg_match('/^const\s+(\w+)\s*=/', $line, $m)) {
				$classes[$class]['constants'][] = $m[1];
			} elseif ($class && preg_match(PROPERTY_PATTERN, $line, $m)) {
				$classes[$class]['properties'][] = $m[1];
			} elseif ($class && preg_match(METHOD_PATTERN, $line, $m)) {
				$modifiers = trim(preg_replace('/\s+/', ' ', $m[1]));
				if (!preg_match('/\b(private|protected)\b/', $modifiers)) {
					$doc_types = array();
					if (preg_match_all('/@param\s+(\S+)\s+\$(\w+)/', $doc, $dm, PREG_SET_ORDER)) {
						foreach ($dm as $doc_param) {
							$doc_types[$doc_param[2]] = $doc_param[1];
						}
					}
					$params = array();
					foreach (split_params($m[3]) as $param) {
						$params[] = format_param($param, $doc_types);
					}
					$classes[$class]['methods'][$m[2]] = format_signature(
						$class, $modifiers, $m[2], $params, $m[4] ?? ''
					);
				}
			}
			if ($line !== '') {
				$doc = '';
			}
		}
	}
	ksort($classes);

	return $classes;
}

function parse_reference() {
	$pages = array();
	foreach (glob(REFERENCE_DIR . '/*.md') as $path) {
		$content = file_get_contents($path);
		if (!preg_match('/^# (\w+)$/m', $content, $m)) {
			continue;
		}
		$methods = array();
		foreach (preg_split('/^(?=## )/m', $content) as $section) {
			if (!preg_match('/^## (\w+)::(\w+)\n/', $section, $sm)) {
				continue;
			}
			$signature = preg_match('/^```php\n(.*?)\n```$/ms', $section, $cm) ? $cm[1] : null;
			$methods[$sm[1]][$sm[2]] = $signature;
		}
		$pages[$m[1]] = array(
			'path' => substr($path, strlen(BASE_DIR) + 1),
			'content' => $content,
			'methods' => $methods,
		);
	}

	return $pages;
}

$classes = parse_stubs();

if (in_array('--signatures', $argv, true)) {
	foreach ($classes as $class) {
		foreach ($class['methods'] as $signature) {
			echo $signature, "\n\n";
		}
	}
	exit(0);
}

$pages = parse_reference();
$errors = array();
foreach ($classes as $name => $class) {
	if (!$class['methods'] && !$class['constants'] && !$class['properties']) {
		continue;
	}
	if (!isset($pages[$name])) {
		$errors[] = "The class $name has no page in docs/reference";
		continue;
	}
	$page = $pages[$name];
	$documented = $page['methods'][$name] ?? array();
	foreach ($class['methods'] as $method => $signature) {
		if (!array_key_exists($method, $documented)) {
			$errors[] = "{$page['path']}: the method $name::$method is not documented";
		} elseif ($documented[$method] !== $signature) {
			$errors[] = "{$page['path']}: the signature of $name::$method should be\n$signature";
		}
	}
	foreach ($class['constants'] as $constant) {
		if (!preg_match('/(?:`|^#+ )(?:' . $name . '::)?' . $constant . '(?:`|$)/m', $page['content'])) {
			$errors[] = "{$page['path']}: the constant $name::$constant is not documented";
		}
	}
	foreach ($class['properties'] as $property) {
		if (!preg_match('/`\$' . $property . '`/', $page['content'])) {
			$errors[] = "{$page['path']}: the property $name::\$$property is not documented";
		}
	}
}
foreach ($pages as $page) {
	foreach ($page['methods'] as $name => $methods) {
		foreach ($methods as $method => $signature) {
			if (!isset($classes[$name]['methods'][$method]) && !in_array($method, HANDLER_METHODS, true)) {
				$errors[] = "{$page['path']}: the documented method $name::$method does not exist";
			}
		}
	}
}

if ($errors) {
	echo implode("\n", $errors), "\n";
	exit(1);
}
echo "The reference documentation matches the stub files\n";
