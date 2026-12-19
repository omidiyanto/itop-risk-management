<?php
/**
 * Risk Management (MONARC method): recommendations of the treatment plan implemented by changes.
 *
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

SetupWebPage::AddModule(
	__FILE__,
	'itop-risk-management-bridge-change/1.0.0',
	[
		'label' => 'Risk Management: treatment plan in Change Management',
		'category' => 'business',
		'dependencies' => [
			'itop-risk-management/1.0.0',
			'itop-change-mgmt/3.0.0||itop-change-mgmt-itil/3.0.0',
		],
		'mandatory' => false,
		'visible' => false,
		'auto_select' => 'SetupInfo::ModuleIsSelected("itop-risk-management") && (SetupInfo::ModuleIsSelected("itop-change-mgmt") || SetupInfo::ModuleIsSelected("itop-change-mgmt-itil"))',
		'datamodel' => [],
		'webservice' => [],
		'data.struct' => [],
		'data.sample' => [],
		'doc.manual_setup' => '',
		'doc.more_information' => '',
		'settings' => [],
	]
);
