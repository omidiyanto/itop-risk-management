<?php
/**
 * PSR-4 autoloader of the module (no Composer dependency needed).
 *
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

spl_autoload_register(static function (string $sClass): void {
	$sPrefix = 'ItopRiskManagement\\';
	if (strncmp($sClass, $sPrefix, strlen($sPrefix)) !== 0) {
		return;
	}
	$sFile = __DIR__.'/src/'.str_replace('\\', '/', substr($sClass, strlen($sPrefix))).'.php';
	if (is_file($sFile)) {
		require_once $sFile;
	}
});
