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
 * Analysis level rules: creation from a model, scale lock, thresholds.
 */
class AnalysisService
{
	public const SCALE_FIELDS = [
		'impact_scale_min', 'impact_scale_max', 'threat_scale_min', 'threat_scale_max', 'vulnerability_scale_min',
		'vulnerability_scale_max', 'op_likelihood_scale_min', 'op_likelihood_scale_max', 'op_impact_scale_min', 'op_impact_scale_max',
	];
	public const THRESHOLD_FIELDS = ['info_threshold_low', 'info_threshold_high', 'op_threshold_low', 'op_threshold_high'];
	private const MODEL_FIELDS = ['show_rolf_brut'];

	/** Before the insert: settings come from the chosen model. */
	public static function ApplyModelSettings(DBObject $oAnalysis): void
	{
		$oModel = Repo::Get('RiskAnalysis', $oAnalysis->Get('model_id'));
		if ($oModel === null) {
			return;
		}
		foreach (array_merge(self::SCALE_FIELDS, self::THRESHOLD_FIELDS, self::MODEL_FIELDS) as $sAttCode) {
			$oAnalysis->Set($sAttCode, $oModel->Get($sAttCode));
		}
	}

	/** @return string[] issues */
	public static function Check(DBObject $oAnalysis, bool $bIsNew): array
	{
		$aIssues = [];
		foreach (['impact', 'threat', 'vulnerability', 'op_likelihood', 'op_impact'] as $sScale) {
			if ($oAnalysis->Get($sScale.'_scale_min') < 0 || $oAnalysis->Get($sScale.'_scale_min') >= $oAnalysis->Get($sScale.'_scale_max')) {
				$aIssues[] = \Dict::Format('RiskMgmt:Error:ScaleBounds', MetaModel::GetLabel('RiskAnalysis', $sScale.'_scale_min'));
			}
		}
		if ($oAnalysis->Get('info_threshold_low') > $oAnalysis->Get('info_threshold_high') || $oAnalysis->Get('op_threshold_low') > $oAnalysis->Get('op_threshold_high')) {
			$aIssues[] = \Dict::S('RiskMgmt:Error:Thresholds');
		}
		if (in_array($oAnalysis->Get('analysis_type'), ['analysis', 'snapshot'], true) && empty($oAnalysis->Get('org_id'))) {
			$aIssues[] = \Dict::S('RiskMgmt:Error:OrgRequired');
		}
		if (!$bIsNew) {
			$aChanged = array_intersect(array_keys($oAnalysis->ListChanges()), self::SCALE_FIELDS);
			if ($aChanged !== [] && !Context::IsBulk() && self::HasEvaluations((int)$oAnalysis->GetKey())) {
				$aIssues[] = \Dict::S('RiskMgmt:Error:ScalesLocked');
			}
			if (array_key_exists('analysis_type', $oAnalysis->ListChanges()) && !Context::IsBulk()) {
				$aIssues[] = \Dict::S('RiskMgmt:Error:TypeReadOnly');
			}
		}

		return $aIssues;
	}

	/** Scales can no longer change once something was evaluated with them. */
	public static function HasEvaluations(int $iAnalysisId): bool
	{
		$aQueries = [
			'SELECT RiskInformationRisk WHERE analysis_id = :id AND (threat_rate != -1 OR vulnerability_rate != -1)',
			'SELECT RiskInstanceConsequence WHERE analysis_id = :id AND (confidentiality != -1 OR integrity != -1 OR availability != -1)',
			'SELECT RiskOperationalRisk WHERE analysis_id = :id AND (brut_prob != -1 OR net_prob != -1 OR targeted_prob != -1)',
			'SELECT RiskOperationalRiskImpact WHERE analysis_id = :id AND (brut_value != -1 OR net_value != -1 OR targeted_value != -1)',
			'SELECT RiskThreatAssessment WHERE analysis_id = :id AND qualification != -1',
		];
		foreach ($aQueries as $sOql) {
			if (Repo::Count($sOql, ['id' => $iAnalysisId]) > 0) {
				return true;
			}
		}

		return false;
	}

	/** After the insert of an analysis: scales, questionnaire and SoA from the model (or built-in defaults). */
	public static function Initialize(DBObject $oAnalysis): void
	{
		if ($oAnalysis->Get('analysis_type') !== 'analysis') {
			return; // models and snapshots are filled by the code creating them
		}
		$iAnalysis = (int)$oAnalysis->GetKey();
		$oTemplate = Repo::Get('RiskAnalysis', $oAnalysis->Get('model_id'))
			?? Repo::FindOne("SELECT RiskAnalysis WHERE analysis_type = 'model'");
		Context::Bulk(function () use ($iAnalysis, $oTemplate, $oAnalysis) {
			if ($oTemplate !== null) {
				self::CopyScales((int)$oTemplate->GetKey(), $iAnalysis);
			} else {
				self::CreateDefaultScales($oAnalysis);
			}
		});
		self::Complete($oAnalysis);
	}

	/** Trend questions, referential (ISO 27001) and statement of applicability, for an analysis that has none of them. */
	public static function Complete(DBObject $oAnalysis): void
	{
		$aParams = ['a' => (int)$oAnalysis->GetKey()];
		Context::Bulk(function () use ($aParams) {
			if (Repo::Count('SELECT RiskTrendQuestion WHERE analysis_id = :a', $aParams) === 0) {
				foreach (Repo::Find('SELECT RiskQuestion', [], ['position' => true]) as $oQuestion) {
					Repo::Create('RiskTrendQuestion', [
						'analysis_id' => $aParams['a'], 'question_id' => $oQuestion->GetKey(), 'name' => $oQuestion->Get('name'),
						'type' => $oQuestion->Get('type'), 'multichoice' => $oQuestion->Get('multichoice'), 'position' => $oQuestion->Get('position'),
					]);
				}
			}
			if (Repo::Count('SELECT lnkRiskAnalysisToRiskReferential WHERE analysis_id = :a', $aParams) === 0) {
				$aIso = require dirname(__DIR__, 2).'/data/iso27001-2022.php';
				$oReferential = Repo::FindOne('SELECT RiskReferential WHERE uuid = :uuid', ['uuid' => $aIso['uuid']]);
				if ($oReferential !== null) {
					Repo::Create('lnkRiskAnalysisToRiskReferential', ['analysis_id' => $aParams['a'], 'referential_id' => $oReferential->GetKey()]);
				}
			}
			foreach (Repo::Find('SELECT lnkRiskAnalysisToRiskReferential WHERE analysis_id = :a', $aParams) as $oLink) {
				SoaService::AddReferential($aParams['a'], (int)$oLink->Get('referential_id'));
			}
		});
	}

	/** Copies impact types, scale comments, operational scales, compliance scale and metadata fields. */
	public static function CopyScales(int $iSource, int $iTarget): void
	{
		$aImpactTypes = [];
		foreach (Repo::Find('SELECT RiskImpactType WHERE analysis_id = :id', ['id' => $iSource]) as $oType) {
			$aImpactTypes[$oType->GetKey()] = Repo::Create('RiskImpactType', [
				'analysis_id' => $iTarget, 'code' => $oType->Get('code'), 'name' => $oType->Get('name'),
				'is_sys' => $oType->Get('is_sys'), 'is_hidden' => $oType->Get('is_hidden'), 'position' => $oType->Get('position'),
			])->GetKey();
		}
		foreach (Repo::Find('SELECT RiskScaleComment WHERE analysis_id = :id', ['id' => $iSource]) as $oComment) {
			Repo::Create('RiskScaleComment', [
				'analysis_id' => $iTarget, 'scale' => $oComment->Get('scale'), 'impact_type_id' => $aImpactTypes[$oComment->Get('impact_type_id')] ?? 0,
				'value' => $oComment->Get('value'), 'comment' => $oComment->Get('comment'),
			]);
		}
		$aOpTypes = [];
		foreach (Repo::Find('SELECT RiskOpImpactType WHERE analysis_id = :id', ['id' => $iSource]) as $oType) {
			$aOpTypes[$oType->GetKey()] = Repo::Create('RiskOpImpactType', [
				'analysis_id' => $iTarget, 'name' => $oType->Get('name'), 'is_hidden' => $oType->Get('is_hidden'), 'position' => $oType->Get('position'),
			])->GetKey();
		}
		foreach (Repo::Find('SELECT RiskOpScaleComment WHERE analysis_id = :id', ['id' => $iSource]) as $oComment) {
			Repo::Create('RiskOpScaleComment', [
				'analysis_id' => $iTarget, 'scale' => $oComment->Get('scale'), 'op_impact_type_id' => $aOpTypes[$oComment->Get('op_impact_type_id')] ?? 0,
				'scale_index' => $oComment->Get('scale_index'), 'value' => $oComment->Get('value'), 'comment' => $oComment->Get('comment'),
				'is_hidden' => $oComment->Get('is_hidden'),
			]);
		}
		foreach (Repo::Find('SELECT RiskSoaScaleComment WHERE analysis_id = :id', ['id' => $iSource]) as $oComment) {
			Repo::Create('RiskSoaScaleComment', [
				'analysis_id' => $iTarget, 'level' => $oComment->Get('level'), 'name' => $oComment->Get('name'),
				'colour' => $oComment->Get('colour'), 'is_hidden' => $oComment->Get('is_hidden'),
			]);
		}
		foreach (Repo::Find('SELECT RiskInstanceMetadataField WHERE analysis_id = :id', ['id' => $iSource]) as $oField) {
			Repo::Create('RiskInstanceMetadataField', ['analysis_id' => $iTarget, 'name' => $oField->Get('name')]);
		}
	}

	/** Built-in scales when no model exists (same structure as the MONARC blank model, without comments). */
	public static function CreateDefaultScales(DBObject $oAnalysis): void
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$iPosition = 0;
		foreach (Monarc::DEFAULT_IMPACT_TYPES as $sCode => $sName) {
			Repo::Create('RiskImpactType', ['analysis_id' => $iAnalysis, 'code' => $sCode, 'name' => $sName, 'is_sys' => true, 'position' => ++$iPosition]);
			if (in_array($sCode, Monarc::CID_CODES, true)) {
				continue;
			}
			$oOpType = Repo::Create('RiskOpImpactType', ['analysis_id' => $iAnalysis, 'name' => $sName, 'position' => $iPosition]);
			for ($i = (int)$oAnalysis->Get('op_impact_scale_min'); $i <= (int)$oAnalysis->Get('op_impact_scale_max'); $i++) {
				Repo::Create('RiskOpScaleComment', [
					'analysis_id' => $iAnalysis, 'scale' => 'impact', 'op_impact_type_id' => $oOpType->GetKey(), 'scale_index' => $i, 'value' => $i,
				]);
			}
		}
		for ($i = (int)$oAnalysis->Get('op_likelihood_scale_min'); $i <= (int)$oAnalysis->Get('op_likelihood_scale_max'); $i++) {
			Repo::Create('RiskOpScaleComment', ['analysis_id' => $iAnalysis, 'scale' => 'likelihood', 'scale_index' => $i, 'value' => $i]);
		}
		foreach (Monarc::SOA_SCALE as $iLevel => [$sLabel, $sColour]) {
			Repo::Create('RiskSoaScaleComment', ['analysis_id' => $iAnalysis, 'level' => $iLevel, 'name' => $sLabel, 'colour' => $sColour]);
		}
	}

	/** Thresholds changed: levels are derived values, refreshed in one statement per table. */
	public static function RefreshLevels(DBObject $oAnalysis): void
	{
		$iId = (int)$oAnalysis->GetKey();
		$sCase = fn(string $sColumn, int $iLow, int $iHigh) => "CASE WHEN `$sColumn` = -1 THEN 'none' WHEN `$sColumn` <= $iLow THEN 'low' WHEN `$sColumn` <= $iHigh THEN 'medium' ELSE 'high' END";
		$iLow = (int)$oAnalysis->Get('info_threshold_low');
		$iHigh = (int)$oAnalysis->Get('info_threshold_high');
		CMDBSource::Query('UPDATE `'.MetaModel::DBGetTable('RiskInformationRisk').'` SET `current_level` = '.$sCase('max_risk', $iLow, $iHigh)
			.', `residual_level` = '.$sCase('targeted_risk', $iLow, $iHigh)." WHERE `analysis_id` = $iId");
		$iLow = (int)$oAnalysis->Get('op_threshold_low');
		$iHigh = (int)$oAnalysis->Get('op_threshold_high');
		CMDBSource::Query('UPDATE `'.MetaModel::DBGetTable('RiskOperationalRisk').'` SET `net_level` = '.$sCase('net_risk', $iLow, $iHigh)
			.', `targeted_level` = '.$sCase('targeted_risk', $iLow, $iHigh)." WHERE `analysis_id` = $iId");
	}

	/** Recomputes impacts (parents first: they were inserted first), risks and levels, e.g. after an import. */
	public static function Recompute(DBObject $oAnalysis): void
	{
		$aParams = ['a' => $oAnalysis->GetKey()];
		foreach (Repo::Find('SELECT RiskInstance WHERE analysis_id = :a', $aParams, ['id' => true]) as $oInstance) {
			InstanceService::ComputeImpacts($oInstance);
			if ($oInstance->ListChanges() !== []) {
				Context::Bulk(fn() => $oInstance->DBUpdate());
			}
			RiskService::RefreshInstanceRisks((int)$oInstance->GetKey());
		}
		foreach (Repo::Find('SELECT RiskOperationalRisk WHERE analysis_id = :a', $aParams) as $oRisk) {
			RiskService::ComputeOperational($oRisk);
			if ($oRisk->ListChanges() !== []) {
				Context::Bulk(fn() => $oRisk->DBUpdate());
			}
		}
		self::RefreshLevels($oAnalysis);
	}

	public static function IsSnapshot(int $iAnalysisId): bool
	{
		$oAnalysis = Repo::Get('RiskAnalysis', $iAnalysisId);

		return $oAnalysis !== null && $oAnalysis->Get('analysis_type') === 'snapshot';
	}
}
