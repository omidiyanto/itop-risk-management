<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

use DBObject;
use MetaModel;
use UserRights;

/**
 * Information and operational risks: computation, validation, propagation and residual risk acceptance.
 */
class RiskService
{
	public const RESIDUAL_DECISION_FIELDS = ['residual_decision', 'residual_decided_at', 'residual_justification', 'residual_performed_by', 'residual_performed_on_behalf'];
	/** Evaluation shared by the assets of a global object (MONARC "brothers") */
	private const INFO_SYNC_FIELDS = [
		'threat_rate', 'threat_rate_auto', 'vulnerability_rate', 'kind_of_measure', 'reduction_amount', 'existing_controls',
		'owner_id', 'context', 'risk_source_id', 'last_review_date', 'review_frequency', 'next_reassessment_date',
		'residual_use_risk_owner', 'residual_approver_id', 'residual_decision', 'residual_decided_at', 'residual_justification',
		'residual_performed_by', 'residual_performed_on_behalf',
	];
	private const OP_SYNC_FIELDS = [
		'brut_prob', 'net_prob', 'targeted_prob', 'kind_of_measure', 'existing_controls', 'mitigation', 'owner_id', 'context',
		'risk_source_id', 'last_review_date', 'review_frequency', 'next_reassessment_date', 'residual_use_risk_owner', 'residual_approver_id',
		'residual_decision', 'residual_decided_at', 'residual_justification', 'residual_performed_by', 'residual_performed_on_behalf',
	];
	private const IMPACT_FIELDS = ['brut_value', 'net_value', 'targeted_value'];

	private static bool $bRecordingDecision = false;
	/** @var array<int, array{c:bool,i:bool,a:bool}> */
	private static array $aThreatCriteria = [];

	// ------------------------------------------------------------------ creation

	public static function CreateInformationRisks(DBObject $oInstance, ?DBObject $oSibling): void
	{
		$iAnalysis = (int)$oInstance->Get('analysis_id');
		$aBase = ['analysis_id' => $iAnalysis, 'instance_id' => $oInstance->GetKey(), 'asset_id' => $oInstance->Get('asset_id')];
		Context::Bulk(function () use ($oInstance, $oSibling, $iAnalysis, $aBase) {
			if ($oSibling !== null) {
				foreach (Repo::Find('SELECT RiskInformationRisk WHERE instance_id = :i', ['i' => $oSibling->GetKey()]) as $oRisk) {
					$aValues = $aBase + [
						'amv_id' => $oRisk->Get('amv_id'), 'threat_id' => $oRisk->Get('threat_id'), 'vulnerability_id' => $oRisk->Get('vulnerability_id'),
						'is_specific' => $oRisk->Get('is_specific'),
					];
					foreach (self::INFO_SYNC_FIELDS as $sAttCode) {
						$aValues[$sAttCode] = $oRisk->Get($sAttCode);
					}
					$oNew = Repo::Create('RiskInformationRisk', $aValues);
					foreach (Repo::Find('SELECT lnkRiskRecommendationToInformationRisk WHERE risk_id = :r', ['r' => $oRisk->GetKey()]) as $oLink) {
						Repo::Create('lnkRiskRecommendationToInformationRisk', [
							'recommendation_id' => $oLink->Get('recommendation_id'), 'risk_id' => $oNew->GetKey(), 'comment_after' => $oLink->Get('comment_after'),
						]);
					}
				}

				return;
			}
			$aQualifications = self::ThreatQualifications($iAnalysis);
			foreach (Repo::Find("SELECT RiskAMV WHERE asset_id = :asset AND status = 'active'", ['asset' => $oInstance->Get('asset_id')]) as $oAmv) {
				Repo::Create('RiskInformationRisk', $aBase + [
					'amv_id' => $oAmv->GetKey(), 'threat_id' => $oAmv->Get('threat_id'), 'vulnerability_id' => $oAmv->Get('vulnerability_id'),
					'threat_rate' => $aQualifications[(int)$oAmv->Get('threat_id')] ?? -1, 'threat_rate_auto' => true,
				]);
			}
		});
	}

	public static function CreateOperationalRisks(DBObject $oInstance, DBObject $oObject, ?DBObject $oSibling): void
	{
		$iAnalysis = (int)$oInstance->Get('analysis_id');
		$aBase = ['analysis_id' => $iAnalysis, 'instance_id' => $oInstance->GetKey(), 'object_id' => $oObject->GetKey()];
		$aOpTypes = Repo::Find('SELECT RiskOpImpactType WHERE analysis_id = :a', ['a' => $iAnalysis]);
		Context::Bulk(function () use ($oInstance, $oObject, $oSibling, $aBase, $aOpTypes) {
			if ($oSibling !== null) {
				foreach (Repo::Find('SELECT RiskOperationalRisk WHERE instance_id = :i', ['i' => $oSibling->GetKey()]) as $oRisk) {
					$aValues = $aBase + [
						'rolfrisk_id' => $oRisk->Get('rolfrisk_id'), 'code' => $oRisk->Get('code'), 'name' => $oRisk->Get('name'),
						'description' => $oRisk->Get('description'), 'is_specific' => $oRisk->Get('is_specific'),
					];
					foreach (self::OP_SYNC_FIELDS as $sAttCode) {
						$aValues[$sAttCode] = $oRisk->Get($sAttCode);
					}
					$oNew = Repo::Create('RiskOperationalRisk', $aValues);
					$aImpacts = [];
					foreach (Repo::Find('SELECT RiskOperationalRiskImpact WHERE oprisk_id = :r', ['r' => $oRisk->GetKey()]) as $oImpact) {
						$aImpacts[(int)$oImpact->Get('op_impact_type_id')] = $oImpact;
					}
					self::CreateImpacts($oNew, $aOpTypes, $aImpacts);
					foreach (Repo::Find('SELECT lnkRiskRecommendationToOperationalRisk WHERE risk_id = :r', ['r' => $oRisk->GetKey()]) as $oLink) {
						Repo::Create('lnkRiskRecommendationToOperationalRisk', [
							'recommendation_id' => $oLink->Get('recommendation_id'), 'risk_id' => $oNew->GetKey(), 'comment_after' => $oLink->Get('comment_after'),
						]);
					}
				}

				return;
			}
			if (empty($oObject->Get('rolftag_id'))) {
				return;
			}
			$aRolfRisks = Repo::Find('SELECT RiskRolfRisk AS r JOIN lnkRiskRolfRiskToRiskRolfTag AS l ON l.rolfrisk_id = r.id WHERE l.rolftag_id = :t',
				['t' => $oObject->Get('rolftag_id')], ['code' => true]);
			foreach ($aRolfRisks as $oRolfRisk) {
				$oNew = Repo::Create('RiskOperationalRisk', $aBase + [
					'rolfrisk_id' => $oRolfRisk->GetKey(), 'code' => $oRolfRisk->Get('code'), 'name' => $oRolfRisk->Get('name'),
					'description' => $oRolfRisk->Get('description'),
				]);
				self::CreateImpacts($oNew, $aOpTypes, []);
			}
		});
	}

	/** @param DBObject[] $aOpTypes @param array<int, DBObject> $aSourceImpacts impact type id => impact to copy */
	public static function CreateImpacts(DBObject $oRisk, array $aOpTypes, array $aSourceImpacts): void
	{
		foreach ($aOpTypes as $oType) {
			$aValues = ['analysis_id' => $oRisk->Get('analysis_id'), 'oprisk_id' => $oRisk->GetKey(), 'op_impact_type_id' => $oType->GetKey()];
			if (isset($aSourceImpacts[(int)$oType->GetKey()])) {
				foreach (self::IMPACT_FIELDS as $sAttCode) {
					$aValues[$sAttCode] = $aSourceImpacts[(int)$oType->GetKey()]->Get($sAttCode);
				}
			}
			Repo::Create('RiskOperationalRiskImpact', $aValues);
		}
	}

	/** @return array<int, int> threat id => probability of the threats assessment */
	public static function ThreatQualifications(int $iAnalysis): array
	{
		$aResult = [];
		foreach (Repo::Find('SELECT RiskThreatAssessment WHERE analysis_id = :a AND qualification != -1', ['a' => $iAnalysis]) as $oAssessment) {
			$aResult[(int)$oAssessment->Get('threat_id')] = (int)$oAssessment->Get('qualification');
		}

		return $aResult;
	}

	// ------------------------------------------------------------------ information risks

	public static function ComputeInformation(DBObject $oRisk): void
	{
		$oInstance = Repo::Get('RiskInstance', $oRisk->Get('instance_id'));
		$oAnalysis = Repo::Get('RiskAnalysis', $oRisk->Get('analysis_id'));
		if ($oInstance === null || $oAnalysis === null) {
			return;
		}
		$aValues = RiskCalculator::InformationRisk(
			['c' => (int)$oInstance->Get('confidentiality'), 'i' => (int)$oInstance->Get('integrity'), 'a' => (int)$oInstance->Get('availability')],
			self::ThreatCriteria((int)$oRisk->Get('threat_id')),
			(int)$oRisk->Get('threat_rate'), (int)$oRisk->Get('vulnerability_rate'), (int)$oRisk->Get('reduction_amount')
		);
		$oRisk->Set('asset_id', $oInstance->Get('asset_id'));
		$oRisk->Set('risk_confidentiality', $aValues['risk_c']);
		$oRisk->Set('risk_integrity', $aValues['risk_i']);
		$oRisk->Set('risk_availability', $aValues['risk_a']);
		$oRisk->Set('impact', $aValues['impact']);
		$oRisk->Set('max_risk', $aValues['max_risk']);
		$oRisk->Set('targeted_risk', $aValues['targeted_risk']);
		$iLow = (int)$oAnalysis->Get('info_threshold_low');
		$iHigh = (int)$oAnalysis->Get('info_threshold_high');
		$oRisk->Set('current_level', RiskCalculator::Level($aValues['max_risk'], $iLow, $iHigh));
		$oRisk->Set('residual_level', RiskCalculator::Level($aValues['targeted_risk'], $iLow, $iHigh));
	}

	/** @return array{c:bool,i:bool,a:bool} */
	private static function ThreatCriteria(int $iThreat): array
	{
		if (!isset(self::$aThreatCriteria[$iThreat])) {
			$oThreat = Repo::Get('RiskThreat', $iThreat);
			self::$aThreatCriteria[$iThreat] = [
				'c' => $oThreat !== null && (bool)$oThreat->Get('confidentiality'),
				'i' => $oThreat !== null && (bool)$oThreat->Get('integrity'),
				'a' => $oThreat !== null && (bool)$oThreat->Get('availability'),
			];
		}

		return self::$aThreatCriteria[$iThreat];
	}

	/** Threat criteria changed in the knowledge base: every risk of this threat is recomputed. */
	public static function ThreatChanged(DBObject $oThreat, array $aChanges): void
	{
		unset(self::$aThreatCriteria[(int)$oThreat->GetKey()]);
		if (array_intersect(array_keys($aChanges), ['confidentiality', 'integrity', 'availability']) === []) {
			return;
		}
		// Snapshots keep the values they were taken with
		$aRisks = Repo::Find("SELECT r FROM RiskInformationRisk AS r JOIN RiskAnalysis AS a ON r.analysis_id = a.id WHERE a.analysis_type != 'snapshot' AND r.threat_id = :t",
			['t' => $oThreat->GetKey()]);
		foreach ($aRisks as $oRisk) {
			self::SaveComputed($oRisk);
		}
	}

	public static function BeforeWriteInformation(DBObject $oRisk, bool $bIsNew): void
	{
		if ($bIsNew && !Context::IsBulk()) {
			$oInstance = Repo::Get('RiskInstance', $oRisk->Get('instance_id'));
			if ($oInstance !== null) {
				$oRisk->Set('asset_id', $oInstance->Get('asset_id'));
				$oAmv = Repo::FindOne('SELECT RiskAMV WHERE asset_id = :as AND threat_id = :t AND vulnerability_id = :v', [
					'as' => $oInstance->Get('asset_id'), 't' => $oRisk->Get('threat_id'), 'v' => $oRisk->Get('vulnerability_id'),
				]);
				$oRisk->Set('amv_id', $oAmv === null ? 0 : $oAmv->GetKey());
				$oRisk->Set('is_specific', $oAmv === null);
			}
			if ((int)$oRisk->Get('threat_rate') === -1) {
				$iQualification = self::ThreatQualifications((int)$oRisk->Get('analysis_id'))[(int)$oRisk->Get('threat_id')] ?? -1;
				$oRisk->Set('threat_rate', $iQualification);
				$oRisk->Set('threat_rate_auto', true);
			}
		}
		if (!$bIsNew && !Context::IsBulk() && !Context::IsPropagating() && array_key_exists('threat_rate', $oRisk->ListChanges())) {
			// A probability set on the risk no longer follows the threats assessment (MONARC "mh" flag)
			$oRisk->Set('threat_rate_auto', false);
		}
		self::BeforeWriteCommon($oRisk);
	}

	/** @return string[] issues */
	public static function CheckInformation(DBObject $oRisk): array
	{
		$oAnalysis = Repo::Get('RiskAnalysis', $oRisk->Get('analysis_id'));
		if ($oAnalysis === null) {
			return [];
		}
		$aIssues = [];
		$iThreat = (int)$oRisk->Get('threat_rate');
		$iVuln = (int)$oRisk->Get('vulnerability_rate');
		$iReduction = (int)$oRisk->Get('reduction_amount');
		if (!RiskCalculator::IsInScale($iThreat, (int)$oAnalysis->Get('threat_scale_min'), (int)$oAnalysis->Get('threat_scale_max'))) {
			$aIssues[] = \Dict::Format('RiskMgmt:Error:OutOfScale', MetaModel::GetLabel('RiskInformationRisk', 'threat_rate'), $oAnalysis->Get('threat_scale_min'), $oAnalysis->Get('threat_scale_max'));
		}
		if (!RiskCalculator::IsInScale($iVuln, (int)$oAnalysis->Get('vulnerability_scale_min'), (int)$oAnalysis->Get('vulnerability_scale_max'))) {
			$aIssues[] = \Dict::Format('RiskMgmt:Error:OutOfScale', MetaModel::GetLabel('RiskInformationRisk', 'vulnerability_rate'), $oAnalysis->Get('vulnerability_scale_min'), $oAnalysis->Get('vulnerability_scale_max'));
		}
		if ($iReduction < 0 || $iReduction > max(0, $iVuln)) {
			$aIssues[] = \Dict::S('RiskMgmt:Error:Reduction');
		}

		return array_merge($aIssues, self::CheckCommon($oRisk));
	}

	public static function AfterWriteInformation(DBObject $oRisk, bool $bIsNew): void
	{
		if (Context::IsBulk() || Context::IsPropagating()) {
			return;
		}
		$aSiblings = self::GlobalSiblingInstances($oRisk);
		if ($aSiblings === []) {
			return;
		}
		Context::Propagating(function () use ($oRisk, $bIsNew, $aSiblings) {
			foreach ($aSiblings as $oSiblingInstance) {
				$oTwin = self::FindInformationTwin($oRisk, (int)$oSiblingInstance->GetKey());
				$aValues = [];
				foreach (self::INFO_SYNC_FIELDS as $sAttCode) {
					$aValues[$sAttCode] = $oRisk->Get($sAttCode);
				}
				if ($oTwin === null) {
					if ($bIsNew) {
						Repo::Create('RiskInformationRisk', $aValues + [
							'analysis_id' => $oRisk->Get('analysis_id'), 'instance_id' => $oSiblingInstance->GetKey(), 'amv_id' => $oRisk->Get('amv_id'),
							'threat_id' => $oRisk->Get('threat_id'), 'vulnerability_id' => $oRisk->Get('vulnerability_id'), 'is_specific' => $oRisk->Get('is_specific'),
						]);
					}
					continue;
				}
				Repo::Update($oTwin, $aValues);
			}
		});
	}

	/** Specific risk deleted on a global object: deleted on the other assets too. */
	public static function AfterDeleteInformation(DBObject $oRisk): void
	{
		if (Context::IsBulk() || Context::IsPropagating()) {
			return;
		}
		Context::Propagating(function () use ($oRisk) {
			foreach (self::GlobalSiblingInstances($oRisk) as $oSiblingInstance) {
				$oTwin = self::FindInformationTwin($oRisk, (int)$oSiblingInstance->GetKey());
				if ($oTwin !== null) {
					$oTwin->DBDelete();
				}
			}
		});
	}

	public static function FindInformationTwin(DBObject $oRisk, int $iInstance): ?DBObject
	{
		return Repo::FindOne('SELECT RiskInformationRisk WHERE instance_id = :i AND threat_id = :t AND vulnerability_id = :v', [
			'i' => $iInstance, 't' => $oRisk->Get('threat_id'), 'v' => $oRisk->Get('vulnerability_id'),
		]);
	}

	/** @return DBObject[] the other assets of the same global object in the analysis */
	public static function GlobalSiblingInstances(DBObject $oRisk): array
	{
		$oInstance = Repo::Get('RiskInstance', $oRisk->Get('instance_id'));
		$oObject = $oInstance === null ? null : Repo::Get('RiskObject', $oInstance->Get('object_id'));
		if ($oObject === null || $oObject->Get('scope') !== 'global') {
			return [];
		}

		return Repo::Find('SELECT RiskInstance WHERE analysis_id = :a AND object_id = :o AND id != :i', [
			'a' => $oInstance->Get('analysis_id'), 'o' => $oObject->GetKey(), 'i' => $oInstance->GetKey(),
		]);
	}

	public static function RefreshInstanceRisks(int $iInstance): void
	{
		foreach (Repo::Find('SELECT RiskInformationRisk WHERE instance_id = :i', ['i' => $iInstance]) as $oRisk) {
			self::SaveComputed($oRisk);
		}
	}

	private static function SaveComputed(DBObject $oRisk): void
	{
		self::ComputeInformation($oRisk);
		if (count($oRisk->ListChanges()) > 0) {
			Context::Propagating(fn() => $oRisk->DBUpdate());
		}
	}

	/** Threats assessment changed: risks following it (or all of them when forced) take the new probability. */
	public static function PropagateThreatAssessment(DBObject $oAssessment, array $aChanges): void
	{
		$bForce = (bool)$oAssessment->Get('force_qualification');
		if (!$bForce && !array_key_exists('qualification', $aChanges)) {
			return;
		}
		$sOql = 'SELECT RiskInformationRisk WHERE analysis_id = :a AND threat_id = :t'.($bForce ? '' : ' AND threat_rate_auto = 1');
		$aRisks = Repo::Find($sOql, ['a' => $oAssessment->Get('analysis_id'), 't' => $oAssessment->Get('threat_id')]);
		Context::Propagating(function () use ($aRisks, $oAssessment) {
			foreach ($aRisks as $oRisk) {
				Repo::Update($oRisk, ['threat_rate' => (int)$oAssessment->Get('qualification'), 'threat_rate_auto' => true]);
			}
		});
		if ($bForce) {
			$oAssessment->Set('force_qualification', false); // saved again by iTop (controlled re-entrance)
		}
	}

	/** @return string[] issues */
	public static function CheckThreatAssessment(DBObject $oAssessment): array
	{
		$oAnalysis = Repo::Get('RiskAnalysis', $oAssessment->Get('analysis_id'));
		if ($oAnalysis !== null && !RiskCalculator::IsInScale((int)$oAssessment->Get('qualification'), (int)$oAnalysis->Get('threat_scale_min'), (int)$oAnalysis->Get('threat_scale_max'))) {
			return [\Dict::Format('RiskMgmt:Error:OutOfScale', MetaModel::GetLabel('RiskThreatAssessment', 'qualification'), $oAnalysis->Get('threat_scale_min'), $oAnalysis->Get('threat_scale_max'))];
		}

		return [];
	}

	// ------------------------------------------------------------------ operational risks

	public static function ComputeOperational(DBObject $oRisk): void
	{
		$oAnalysis = Repo::Get('RiskAnalysis', $oRisk->Get('analysis_id'));
		if ($oAnalysis === null) {
			return;
		}
		$aHidden = [];
		foreach (Repo::Find('SELECT RiskOpImpactType WHERE analysis_id = :a AND is_hidden = 1', ['a' => $oAnalysis->GetKey()]) as $oType) {
			$aHidden[(int)$oType->GetKey()] = true;
		}
		$aValues = ['brut' => [], 'net' => [], 'targeted' => []];
		foreach (InstanceService::Rows($oRisk, 'impacts_list', 'SELECT RiskOperationalRiskImpact WHERE oprisk_id = :id') as $oImpact) {
			if (isset($aHidden[(int)$oImpact->Get('op_impact_type_id')])) {
				continue;
			}
			foreach (array_keys($aValues) as $sKind) {
				$aValues[$sKind][] = (int)$oImpact->Get($sKind.'_value');
			}
		}
		foreach (['brut' => 'brut_risk', 'net' => 'net_risk', 'targeted' => 'targeted_risk'] as $sKind => $sAttCode) {
			$oRisk->Set($sAttCode, RiskCalculator::OperationalRisk((int)$oRisk->Get($sKind.'_prob'), $aValues[$sKind]));
		}
		$iLow = (int)$oAnalysis->Get('op_threshold_low');
		$iHigh = (int)$oAnalysis->Get('op_threshold_high');
		$oRisk->Set('net_level', RiskCalculator::Level((int)$oRisk->Get('net_risk'), $iLow, $iHigh));
		$oRisk->Set('targeted_level', RiskCalculator::Level((int)$oRisk->Get('targeted_risk'), $iLow, $iHigh));
	}

	public static function BeforeWriteOperational(DBObject $oRisk, bool $bIsNew): void
	{
		if ($bIsNew && !Context::IsBulk() && empty($oRisk->Get('rolfrisk_id'))) {
			$oRisk->Set('is_specific', true);
			$oInstance = Repo::Get('RiskInstance', $oRisk->Get('instance_id'));
			if ($oInstance !== null) {
				$oRisk->Set('object_id', $oInstance->Get('object_id'));
			}
		}
		self::BeforeWriteCommon($oRisk);
	}

	/** @return string[] issues */
	public static function CheckOperational(DBObject $oRisk): array
	{
		$oAnalysis = Repo::Get('RiskAnalysis', $oRisk->Get('analysis_id'));
		if ($oAnalysis === null) {
			return [];
		}
		$aIssues = [];
		foreach (['brut_prob', 'net_prob', 'targeted_prob'] as $sAttCode) {
			if (!RiskCalculator::IsInScale((int)$oRisk->Get($sAttCode), (int)$oAnalysis->Get('op_likelihood_scale_min'), (int)$oAnalysis->Get('op_likelihood_scale_max'))) {
				$aIssues[] = \Dict::Format('RiskMgmt:Error:OutOfScale', MetaModel::GetLabel('RiskOperationalRisk', $sAttCode), $oAnalysis->Get('op_likelihood_scale_min'), $oAnalysis->Get('op_likelihood_scale_max'));
			}
		}

		return array_merge($aIssues, self::CheckCommon($oRisk));
	}

	/** Impact values are the values of the visible levels of the impact type (MONARC verifyScaleValue). @return string[] */
	public static function CheckOperationalImpact(DBObject $oImpact): array
	{
		$aAllowed = [];
		foreach (Repo::Find("SELECT RiskOpScaleComment WHERE op_impact_type_id = :t AND scale = 'impact' AND is_hidden = 0", ['t' => $oImpact->Get('op_impact_type_id')]) as $oComment) {
			$aAllowed[] = (int)$oComment->Get('value');
		}
		$aIssues = [];
		foreach (self::IMPACT_FIELDS as $sAttCode) {
			$iValue = (int)$oImpact->Get($sAttCode);
			if ($iValue !== -1 && !in_array($iValue, $aAllowed, true)) {
				$aIssues[] = \Dict::Format('RiskMgmt:Error:NotAllowedValue', MetaModel::GetLabel('RiskOperationalRiskImpact', $sAttCode), implode(', ', $aAllowed));
			}
		}

		return $aIssues;
	}

	public static function AfterWriteOperational(DBObject $oRisk, bool $bIsNew): void
	{
		if ($bIsNew && !Context::IsBulk() && Repo::Count('SELECT RiskOperationalRiskImpact WHERE oprisk_id = :r', ['r' => $oRisk->GetKey()]) === 0) {
			Context::Bulk(fn() => self::CreateImpacts($oRisk, Repo::Find('SELECT RiskOpImpactType WHERE analysis_id = :a', ['a' => $oRisk->Get('analysis_id')]), []));
		}
		if (Context::IsBulk() || Context::IsPropagating()) {
			return;
		}
		$aSiblings = self::GlobalSiblingInstances($oRisk);
		if ($aSiblings === []) {
			return;
		}
		Context::Propagating(function () use ($oRisk, $bIsNew, $aSiblings) {
			$aValues = [];
			foreach (self::OP_SYNC_FIELDS as $sAttCode) {
				$aValues[$sAttCode] = $oRisk->Get($sAttCode);
			}
			foreach ($aSiblings as $oSiblingInstance) {
				$oTwin = self::FindOperationalTwin($oRisk, (int)$oSiblingInstance->GetKey());
				if ($oTwin === null && $bIsNew) {
					$oTwin = Repo::Create('RiskOperationalRisk', $aValues + [
						'analysis_id' => $oRisk->Get('analysis_id'), 'instance_id' => $oSiblingInstance->GetKey(), 'object_id' => $oRisk->Get('object_id'),
						'rolfrisk_id' => $oRisk->Get('rolfrisk_id'), 'code' => $oRisk->Get('code'), 'name' => $oRisk->Get('name'),
						'description' => $oRisk->Get('description'), 'is_specific' => $oRisk->Get('is_specific'),
					]);
				} elseif ($oTwin !== null) {
					Repo::Update($oTwin, $aValues);
				}
			}
		});
	}

	/** Impact changed on a global object: same value on the twin risks of the other assets. */
	public static function SyncOperationalImpact(DBObject $oImpact): void
	{
		if (Context::IsBulk() || Context::IsPropagating()) {
			return;
		}
		$oRisk = Repo::Get('RiskOperationalRisk', $oImpact->Get('oprisk_id'));
		if ($oRisk === null) {
			return;
		}
		Context::Propagating(function () use ($oRisk, $oImpact) {
			foreach (self::GlobalSiblingInstances($oRisk) as $oSiblingInstance) {
				$oTwin = self::FindOperationalTwin($oRisk, (int)$oSiblingInstance->GetKey());
				$oTwinImpact = $oTwin === null ? null : Repo::FindOne('SELECT RiskOperationalRiskImpact WHERE oprisk_id = :r AND op_impact_type_id = :t',
					['r' => $oTwin->GetKey(), 't' => $oImpact->Get('op_impact_type_id')]);
				if ($oTwinImpact !== null) {
					$aValues = [];
					foreach (self::IMPACT_FIELDS as $sAttCode) {
						$aValues[$sAttCode] = $oImpact->Get($sAttCode);
					}
					Repo::Update($oTwinImpact, $aValues);
				}
			}
		});
	}

	public static function AfterDeleteOperational(DBObject $oRisk): void
	{
		if (Context::IsBulk() || Context::IsPropagating()) {
			return;
		}
		Context::Propagating(function () use ($oRisk) {
			foreach (self::GlobalSiblingInstances($oRisk) as $oSiblingInstance) {
				$oTwin = self::FindOperationalTwin($oRisk, (int)$oSiblingInstance->GetKey());
				if ($oTwin !== null) {
					$oTwin->DBDelete();
				}
			}
		});
	}

	private static function FindOperationalTwin(DBObject $oRisk, int $iInstance): ?DBObject
	{
		if (!empty($oRisk->Get('rolfrisk_id'))) {
			return Repo::FindOne('SELECT RiskOperationalRisk WHERE instance_id = :i AND rolfrisk_id = :r', ['i' => $iInstance, 'r' => $oRisk->Get('rolfrisk_id')]);
		}

		return Repo::FindOne('SELECT RiskOperationalRisk WHERE instance_id = :i AND ISNULL(rolfrisk_id) AND name = :n', ['i' => $iInstance, 'n' => $oRisk->Get('name')]);
	}

	/** New operational impact type: every operational risk gets an impact for it. */
	public static function AddOpImpactType(DBObject $oType): void
	{
		Context::Bulk(function () use ($oType) {
			foreach (Repo::Find('SELECT RiskOperationalRisk WHERE analysis_id = :a', ['a' => $oType->Get('analysis_id')]) as $oRisk) {
				Repo::Create('RiskOperationalRiskImpact', ['analysis_id' => $oType->Get('analysis_id'), 'oprisk_id' => $oRisk->GetKey(), 'op_impact_type_id' => $oType->GetKey()]);
			}
		});
	}

	public static function RefreshOperationalRisks(int $iAnalysis): void
	{
		foreach (Repo::Find('SELECT RiskOperationalRisk WHERE analysis_id = :a', ['a' => $iAnalysis]) as $oRisk) {
			self::ComputeOperational($oRisk);
			if (count($oRisk->ListChanges()) > 0) {
				Context::Propagating(fn() => $oRisk->DBUpdate());
			}
		}
	}

	// ------------------------------------------------------------------ review and residual risk acceptance (both risk kinds)

	private static function BeforeWriteCommon(DBObject $oRisk): void
	{
		if (!empty($oRisk->Get('last_review_date')) && empty($oRisk->Get('next_reassessment_date'))) {
			$oRisk->Set('next_reassessment_date', RiskCalculator::NextReassessmentDate($oRisk->Get('last_review_date'), $oRisk->Get('review_frequency')));
		}
		if (Context::IsBulk() || Context::IsPropagating()) {
			return;
		}
		// The effective approver is always stored in residual_approver_id
		if (empty($oRisk->Get('owner_id'))) {
			$oRisk->Set('residual_use_risk_owner', false);
		}
		if ($oRisk->Get('residual_use_risk_owner')) {
			$oRisk->Set('residual_approver_id', $oRisk->Get('owner_id'));
		}
		if (!$oRisk->IsNew() && (int)$oRisk->GetOriginal('residual_approver_id') !== (int)$oRisk->Get('residual_approver_id')) {
			self::ClearDecision($oRisk);
		}
	}

	private static function ClearDecision(DBObject $oRisk): void
	{
		$oRisk->Set('residual_decision', '');
		$oRisk->Set('residual_decided_at', null);
		$oRisk->Set('residual_justification', '');
		$oRisk->Set('residual_performed_by', '');
		$oRisk->Set('residual_performed_on_behalf', false);
	}

	/** @return string[] issues */
	private static function CheckCommon(DBObject $oRisk): array
	{
		$aIssues = [];
		if (Context::IsBulk() || Context::IsPropagating()) {
			return $aIssues;
		}
		$aChanges = $oRisk->ListChanges();
		if (!self::$bRecordingDecision) {
			foreach (self::RESIDUAL_DECISION_FIELDS as $sAttCode) {
				if (array_key_exists($sAttCode, $aChanges) && !empty($aChanges[$sAttCode])) {
					$aIssues[] = \Dict::S('RiskMgmt:Error:DecisionThroughAction');
					break;
				}
			}
		}
		$iAnalysis = (int)$oRisk->Get('analysis_id');
		if (array_key_exists('owner_id', $aChanges) && !empty($oRisk->Get('owner_id')) && !self::IsTeamMember($iAnalysis, (int)$oRisk->Get('owner_id'), 'is_risk_owner')) {
			$aIssues[] = \Dict::S('RiskMgmt:Error:OwnerNotInTeam');
		}
		if (array_key_exists('residual_approver_id', $aChanges) && !empty($oRisk->Get('residual_approver_id'))
			&& !self::IsTeamMember($iAnalysis, (int)$oRisk->Get('residual_approver_id'), 'is_residual_approver')) {
			$aIssues[] = \Dict::S('RiskMgmt:Error:ApproverNotInTeam');
		}
		if (!$oRisk->IsNew() && empty($oRisk->Get('next_reassessment_date')) && $oRisk->Get('triggers_list')->Count() > 0) {
			$aIssues[] = \Dict::S('RiskMgmt:Error:TriggersNeedDate');
		}

		return $aIssues;
	}

	public static function IsTeamMember(int $iAnalysis, int $iPerson, string $sRole): bool
	{
		return Repo::Count("SELECT lnkRiskAnalysisToPerson WHERE analysis_id = :a AND person_id = :p AND is_active = 1 AND $sRole = 1",
				['a' => $iAnalysis, 'p' => $iPerson]) > 0;
	}

	/**
	 * Records the residual risk decision. Only the approver's own user account can decide; when the approver has no
	 * user account, the decision is recorded on their behalf (MONARC ResidualRiskAcceptance rules).
	 */
	public static function RecordResidualDecision(DBObject $oRisk, string $sDecision, string $sJustification): void
	{
		if (!in_array($sDecision, ['accepted', 'not_accepted'], true)) {
			throw new \InvalidArgumentException(\Dict::S('RiskMgmt:Error:InvalidDecision'));
		}
		$iApprover = (int)$oRisk->Get('residual_approver_id');
		if ($iApprover === 0) {
			throw new \InvalidArgumentException(\Dict::S('RiskMgmt:Error:NoApprover'));
		}
		$aApproverUsers = array_map(fn($oUser) => (int)$oUser->GetKey(), Repo::Find('SELECT User WHERE contactid = :p', ['p' => $iApprover]));
		$bOnBehalf = $aApproverUsers === [];
		if (!$bOnBehalf && !in_array((int)UserRights::GetUserId(), $aApproverUsers, true)) {
			throw new \InvalidArgumentException(\Dict::S('RiskMgmt:Error:NotTheApprover'));
		}
		$oPerson = Repo::Get('Person', UserRights::GetContactId());
		$sBy = UserRights::GetUserFriendlyName().($oPerson !== null && $oPerson->Get('email') !== '' ? ' <'.$oPerson->Get('email').'>' : '');
		self::$bRecordingDecision = true;
		try {
			Repo::Update($oRisk, [
				'residual_decision' => $sDecision, 'residual_decided_at' => date('Y-m-d H:i:s'), 'residual_justification' => $sJustification,
				'residual_performed_by' => $sBy, 'residual_performed_on_behalf' => $bOnBehalf,
			]);
		} finally {
			self::$bRecordingDecision = false;
		}
	}
}
