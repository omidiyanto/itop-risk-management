<?php
/**
 * Risk management workspace (MONARC method).
 *
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

use ItopRiskManagement\Controller\WorkspaceController;

require_once(APPROOT.'application/startup.inc.php');

$oController = new WorkspaceController(__DIR__.'/templates', WorkspaceController::MODULE);
$oController->SetDefaultOperation('Workspace');
$oController->HandleOperation();
