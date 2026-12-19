<?php
/**
 * Unit tests only need the extension classes. Integration tests also need the iTop instance the extension is
 * deployed in (found upwards from this folder, or ITOP_ROOT) and an administrator account (ITOP_AUTH_USER/ITOP_AUTH_PWD).
 */
if (PHP_SAPI !== 'cli') {
	http_response_code(403);
	exit;
}
require_once dirname(__DIR__).'/itop-risk-management/autoload.php';
spl_autoload_register(function (string $sClass) {
	if (str_starts_with($sClass, 'ItopRiskManagement\\Tests\\')) {
		$sFile = __DIR__.'/'.str_replace('\\', '/', substr($sClass, strlen('ItopRiskManagement\\Tests\\'))).'.php';
		if (is_file($sFile)) {
			require_once $sFile;
		}
	}
});

$sRoot = getenv('ITOP_ROOT') ?: __DIR__;
while (!file_exists($sRoot.'/approot.inc.php') && dirname($sRoot) !== $sRoot) {
	$sRoot = dirname($sRoot);
}
if (file_exists($sRoot.'/approot.inc.php') && getenv('ITOP_AUTH_USER')) {
	// PHPUnit includes this file from a function: the variables iTop sets at file level must stay global
	global $fItopStarted, $iItopInitialMemory;
	require_once $sRoot.'/approot.inc.php';
	require_once APPROOT.'application/application.inc.php';
	require_once APPROOT.'application/startup.inc.php';
	if (!UserRights::CheckCredentials(getenv('ITOP_AUTH_USER'), (string)getenv('ITOP_AUTH_PWD')) || !UserRights::Login(getenv('ITOP_AUTH_USER'))
		|| !UserRights::IsAdministrator()) {
		fwrite(STDERR, "ITOP_AUTH_USER/ITOP_AUTH_PWD must be an iTop administrator\n");
		exit(1);
	}
	define('RISKMGMT_TESTS_WITH_ITOP', true);
}
