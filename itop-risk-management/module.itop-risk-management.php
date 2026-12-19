<?php
/**
 * Risk Management (MONARC method) for iTop.
 *
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

SetupWebPage::AddModule(
	__FILE__, // Path to the current file, all other file names are relative to the directory containing this file
	'itop-risk-management/1.0.0',
	[
		// Identification
		'label' => 'Risk Management (MONARC method)',
		'category' => 'business',

		// Setup
		'dependencies' => [
			'itop-structure/3.0.0',
			'itop-config-mgmt/3.0.0',
		],
		'mandatory' => false,
		'visible' => true,
		'installer' => 'RiskManagementInstaller',

		// Components
		'datamodel' => [
			'autoload.php',
			// Hooks discovered by iTop through the declared classes: they must be loaded on every request
			'src/Hook/EventListener.php',
			'src/Hook/PopupMenuExtension.php',
			'model.itop-risk-management.php',
		],
		'webservice' => [],
		'data.struct' => [],
		'data.sample' => [],

		// Documentation
		'doc.manual_setup' => '',
		'doc.more_information' => 'https://www.monarc.lu/',

		// Default settings
		'settings' => [
			// Language of the MONARC knowledge base labels: 1 = French, 2 = English, 3 = German, 4 = Dutch
			'kb_language' => 2,
			// Import the MONARC knowledge base automatically when the module is installed for the first time
			'kb_import_on_install' => true,
			// Maximum size of an uploaded analysis file (bytes)
			'import_max_size' => 50 * 1024 * 1024,
		],
	]
);

if (!class_exists('RiskManagementInstaller')) {
	/**
	 * Loads the MONARC knowledge base (threats, vulnerabilities, controls, library, models) at first installation.
	 */
	class RiskManagementInstaller extends ModuleInstallerAPI
	{
		public static function AfterDataLoad(Config $oConfiguration, $sPreviousVersion, $sCurrentVersion)
		{
			if ($sPreviousVersion !== '' || !$oConfiguration->GetModuleSetting('itop-risk-management', 'kb_import_on_install', true)) {
				return;
			}
			// iTop evaluates this file from another location during setup: __DIR__ cannot be used here
			$sModuleDir = utils::GetAbsoluteModulePath('itop-risk-management');
			require_once $sModuleDir.'autoload.php';
			$oImporter = new \ItopRiskManagement\Service\KnowledgeBaseImporter(
				(int) $oConfiguration->GetModuleSetting('itop-risk-management', 'kb_language', 2)
			);
			$aStats = $oImporter->ImportAll($sModuleDir.'data/monarc_data.sql');
			SetupLog::Info('Risk management knowledge base imported: '.json_encode($aStats));
		}
	}
}
