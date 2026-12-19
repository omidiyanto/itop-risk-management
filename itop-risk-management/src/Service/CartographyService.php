<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

use CMDBSource;
use DBObject;
use MetaModel;

/**
 * Risk maps (MONARC AnrCartoRiskService): how many risks per impact × likelihood, current and residual.
 * A risk of a global object counts once, however many times the object is used (its highest value).
 */
final class CartographyService
{
	/** @return array<string, array> information and operational maps, current and residual */
	public static function Build(DBObject $oAnalysis): array
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$aInfo = CMDBSource::QueryToArray('SELECT r.`impact`, r.`max_risk`, r.`targeted_risk`, r.`amv_id`, r.`asset_id`, r.`threat_id`, r.`vulnerability_id`, r.`id`,'
			.' i.`object_id`, o.`scope` FROM `'.MetaModel::DBGetTable('RiskInformationRisk').'` AS r'
			.' JOIN `'.MetaModel::DBGetTable('RiskInstance').'` AS i ON i.`id` = r.`instance_id`'
			.' JOIN `'.MetaModel::DBGetTable('RiskObject').'` AS o ON o.`id` = i.`object_id`'
			." WHERE r.`analysis_id` = $iAnalysis", MYSQLI_ASSOC);
		$aOp = CMDBSource::QueryToArray('SELECT r.`id`, r.`net_prob`, r.`targeted_prob`, r.`net_risk`, r.`targeted_risk`,'
			.' MAX(CASE WHEN t.`is_hidden` = 0 THEN x.`net_value` END) AS net_impact, MAX(CASE WHEN t.`is_hidden` = 0 THEN x.`targeted_value` END) AS targeted_impact'
			.' FROM `'.MetaModel::DBGetTable('RiskOperationalRisk').'` AS r'
			.' LEFT JOIN `'.MetaModel::DBGetTable('RiskOperationalRiskImpact').'` AS x ON x.`oprisk_id` = r.`id`'
			.' LEFT JOIN `'.MetaModel::DBGetTable('RiskOpImpactType').'` AS t ON t.`id` = x.`op_impact_type_id`'
			." WHERE r.`analysis_id` = $iAnalysis GROUP BY r.`id`", MYSQLI_ASSOC);

		$aImpacts = range((int)$oAnalysis->Get('impact_scale_max'), max(0, (int)$oAnalysis->Get('impact_scale_min')));
		$aLikelihoods = RiskCalculator::LikelihoodHeaders((int)$oAnalysis->Get('threat_scale_min'), (int)$oAnalysis->Get('threat_scale_max'),
			(int)$oAnalysis->Get('vulnerability_scale_min'), (int)$oAnalysis->Get('vulnerability_scale_max'));
		$aInfoThresholds = [(int)$oAnalysis->Get('info_threshold_low'), (int)$oAnalysis->Get('info_threshold_high')];
		$aOpImpacts = range((int)$oAnalysis->Get('op_impact_scale_max'), max(0, (int)$oAnalysis->Get('op_impact_scale_min')));
		$aOpLikelihoods = range(max(0, (int)$oAnalysis->Get('op_likelihood_scale_min')), (int)$oAnalysis->Get('op_likelihood_scale_max'));
		$aOpThresholds = [(int)$oAnalysis->Get('op_threshold_low'), (int)$oAnalysis->Get('op_threshold_high')];

		$aMaps = [];
		foreach (['max_risk' => 'info_current', 'targeted_risk' => 'info_residual'] as $sColumn => $sCode) {
			$aPoints = [];
			foreach (self::InformationRisks($aInfo, $sColumn) as $aRisk) {
				$aCell = RiskCalculator::InformationCartographyCell((int)$aRisk['impact'], (int)$aRisk[$sColumn]);
				if ($aCell !== null) {
					$aPoints[] = [$aCell[0], $aCell[1], (int)$aRisk[$sColumn]];
				}
			}
			$aMaps[$sCode] = self::Map($aImpacts, $aLikelihoods, $aPoints, $aInfoThresholds);
		}
		foreach (['net' => 'op_current', 'targeted' => 'op_residual'] as $sMode => $sCode) {
			$aPoints = [];
			foreach ($aOp as $aRisk) {
				// Residual: risks without a targeted evaluation keep their current value, as in MONARC
				$sPrefix = ($sMode === 'targeted' && (int)$aRisk['targeted_risk'] !== -1) ? 'targeted' : 'net';
				if ((int)$aRisk[$sPrefix.'_risk'] >= 0 && $aRisk[$sPrefix.'_impact'] !== null) {
					$aPoints[] = [(int)$aRisk[$sPrefix.'_impact'], (int)$aRisk[$sPrefix.'_prob'], (int)$aRisk[$sPrefix.'_risk']];
				}
			}
			$aMaps[$sCode] = self::Map($aOpImpacts, $aOpLikelihoods, $aPoints, $aOpThresholds);
		}

		return $aMaps;
	}

	/** Risks of global objects are counted once per object and risk model (the highest value). */
	private static function InformationRisks(array $aRisks, string $sColumn): array
	{
		$aKept = [];
		foreach ($aRisks as $aRisk) {
			$sKey = $aRisk['scope'] === 'global'
				? implode(';', ['g', $aRisk['object_id'], $aRisk['asset_id'], $aRisk['threat_id'], $aRisk['vulnerability_id']])
				: 'r'.$aRisk['id'];
			if (!isset($aKept[$sKey]) || (int)$aRisk[$sColumn] > (int)$aKept[$sKey][$sColumn]) {
				$aKept[$sKey] = $aRisk;
			}
		}

		return $aKept;
	}

	/**
	 * @param array<array{0: int, 1: int, 2: int}> $aPoints impact, likelihood, risk value
	 *
	 * @return array{impacts: int[], likelihoods: int[], cells: array, totals: array<string, int>}
	 */
	public static function Map(array $aImpacts, array $aLikelihoods, array $aPoints, array $aThresholds): array
	{
		$aCells = [];
		foreach ($aImpacts as $iImpact) {
			foreach ($aLikelihoods as $iLikelihood) {
				$aCells[$iImpact][$iLikelihood] = ['count' => 0, 'level' => RiskCalculator::Level($iImpact * $iLikelihood, $aThresholds[0], $aThresholds[1])];
			}
		}
		$aTotals = ['low' => 0, 'medium' => 0, 'high' => 0];
		foreach ($aPoints as [$iImpact, $iLikelihood, $iValue]) {
			if (isset($aCells[$iImpact][$iLikelihood])) {
				$aCells[$iImpact][$iLikelihood]['count']++;
			}
			$sLevel = RiskCalculator::Level($iValue, $aThresholds[0], $aThresholds[1]);
			if (isset($aTotals[$sLevel])) {
				$aTotals[$sLevel]++;
			}
		}

		return ['impacts' => $aImpacts, 'likelihoods' => $aLikelihoods, 'cells' => $aCells, 'totals' => $aTotals];
	}
}
