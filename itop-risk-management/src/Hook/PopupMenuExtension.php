<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Hook;

use DBObject;
use Dict;
use URLPopupMenuItem;
use utils;

/** "Open in the risk workspace" in the actions of an analysis and of what it contains. */
class PopupMenuExtension implements \iPopupMenuExtension
{
	/** Class => workspace tab showing it */
	private const TABS = [
		'RiskAnalysis' => 'risks', 'RiskInstance' => 'assets', 'RiskInformationRisk' => 'risks', 'RiskOperationalRisk' => 'oprisks',
		'RiskRecommendation' => 'plan', 'RiskSoa' => 'soa', 'RiskDeliverable' => 'deliverables', 'RiskSnapshot' => 'snapshots',
	];

	public static function EnumItems($iMenuId, $param)
	{
		if ($iMenuId !== self::MENU_OBJDETAILS_ACTIONS || !$param instanceof DBObject || $param->IsNew() || !isset(self::TABS[get_class($param)])) {
			return [];
		}
		$sClass = get_class($param);
		$aParams = ['analysis_id' => $sClass === 'RiskAnalysis' ? $param->GetKey() : $param->Get('analysis_id'), 'tab' => self::TABS[$sClass]];
		if ($sClass === 'RiskInstance') {
			$aParams['instance_id'] = $param->GetKey();
		} elseif ($sClass === 'RiskInformationRisk' || $sClass === 'RiskOperationalRisk') {
			$aParams['instance_id'] = $param->Get('instance_id');
		}
		$sUrl = utils::GetAbsoluteUrlAppRoot().'pages/exec.php?'.http_build_query(
			['exec_module' => 'itop-risk-management', 'exec_page' => 'index.php', 'c' => ['menu' => 'RiskManagement:Workspace']] + $aParams);

		return [new URLPopupMenuItem('RiskMgmt:OpenWorkspace', Dict::S('RiskMgmt:Action:OpenWorkspace'), $sUrl)];
	}
}
