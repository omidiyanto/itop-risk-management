<?php
/**
 * Imports (or updates) the MONARC knowledge base, the ISO/IEC 27001:2022 referential and the analysis models.
 * Idempotent: existing items are matched by UUID/code and kept.
 *
 *   php import-kb.php --auth_user=<admin login> --auth_pwd=<password> [--language=2] [--file=<MONARC SQL dump>]
 *
 * Languages: 1 French, 2 English, 3 German, 4 Dutch.
 *
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

if (PHP_SAPI !== 'cli') {
	http_response_code(403);
	exit;
}
// The module may be a copy (env-production) or a symbolic link (extensions): look for the iTop root upwards
$sRoot = __DIR__;
while (!file_exists($sRoot.'/approot.inc.php')) {
	if (dirname($sRoot) === $sRoot) {
		fwrite(STDERR, "iTop root not found\n");
		exit(1);
	}
	$sRoot = dirname($sRoot);
}
require_once $sRoot.'/approot.inc.php';
require_once APPROOT.'application/application.inc.php';
require_once APPROOT.'application/startup.inc.php';

$aOptions = getopt('', ['auth_user:', 'auth_pwd:', 'language::', 'file::']);
if (!UserRights::CheckCredentials($aOptions['auth_user'] ?? '', $aOptions['auth_pwd'] ?? '') || !UserRights::Login($aOptions['auth_user'])
	|| !UserRights::IsAdministrator()) {
	fwrite(STDERR, "An administrator account is required (--auth_user, --auth_pwd)\n");
	exit(1);
}

$sModuleDir = utils::GetAbsoluteModulePath('itop-risk-management');
$sFile = $aOptions['file'] ?? $sModuleDir.'data/monarc_data.sql';
$iLanguage = (int)($aOptions['language'] ?? MetaModel::GetModuleSetting('itop-risk-management', 'kb_language', 2));
if ($iLanguage < 1 || $iLanguage > 4 || !is_readable($sFile)) {
	fwrite(STDERR, "Invalid language or unreadable file\n");
	exit(1);
}
$fStart = microtime(true);
$aStats = (new \ItopRiskManagement\Service\KnowledgeBaseImporter($iLanguage))->ImportAll($sFile);
echo json_encode($aStats, JSON_PRETTY_PRINT).PHP_EOL.sprintf("Done in %.1f s\n", microtime(true) - $fStart);
