<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Hook;

use Combodo\iTop\Service\Events\EventData;
use Combodo\iTop\Service\Events\EventService;
use Combodo\iTop\Service\Events\iEventServiceSetup;
use DBObject;
use DeletionPlan;
use ItopRiskManagement\Service\AnalysisService;
use ItopRiskManagement\Service\Context;
use ItopRiskManagement\Service\InstanceService;
use ItopRiskManagement\Service\KnowledgeBaseSync;
use ItopRiskManagement\Service\RecommendationService;
use ItopRiskManagement\Service\Repo;
use ItopRiskManagement\Service\RiskService;
use ItopRiskManagement\Service\SoaService;
use MetaModel;

/**
 * Applies the MONARC rules on every write, whatever the channel (forms, workspace, REST, CSV import).
 */
class EventListener implements iEventServiceSetup
{
	/** Classes whose objects belong to one analysis */
	public const ANALYSIS_CLASSES = [
		'lnkRiskAnalysisToPerson', 'lnkRiskAnalysisToRiskReferential', 'RiskImpactType', 'RiskScaleComment', 'RiskOpImpactType',
		'RiskOpScaleComment', 'RiskSoaScaleComment', 'RiskInstanceMetadataField', 'RiskInstance', 'RiskInstanceConsequence',
		'RiskInstanceMetadata', 'RiskInformationRisk', 'RiskOperationalRisk', 'RiskOperationalRiskImpact', 'RiskThreatAssessment',
		'RiskTrendQuestion', 'lnkRiskTrendQuestionToRiskQuestionChoice', 'RiskInterview', 'RiskInterestedParty', 'RiskReassessmentTrigger',
		'lnkRiskInformationRiskToTrigger', 'lnkRiskOperationalRiskToTrigger', 'RiskRecommendationSet', 'RiskRecommendation',
		'lnkRiskRecommendationToInformationRisk', 'lnkRiskRecommendationToOperationalRisk', 'RiskRecommendationHistory', 'RiskSoa',
		'RiskDeliverable', 'RiskSnapshot', 'RiskRecordActor', 'RiskRecordDataCategory', 'RiskRecordRecipient', 'RiskRecordProcessor',
		'RiskRecord', 'RiskRecordPersonalData', 'RiskRecordInternationalTransfer', 'lnkRiskRecordToJointController',
		'lnkRiskRecordToRecipient', 'lnkRiskRecordToProcessor', 'lnkRiskRecordPersonalDataToCategory',
	];

	/** Classes identified by a UUID, as in MONARC: kept across exports and imports */
	public const UUID_CLASSES = ['RiskThreat', 'RiskVulnerability', 'RiskAsset', 'RiskAMV', 'RiskReferential', 'RiskMeasure', 'RiskObject',
		'RiskRecommendationSet', 'RiskRecommendation'];

	public function RegisterEventsAndListeners()
	{
		$aAnalysisAndContent = array_merge(['RiskAnalysis'], self::ANALYSIS_CLASSES);
		EventService::RegisterListener(EVENT_DB_CHECK_TO_WRITE, [self::class, 'OnCheckToWrite'], array_merge($aAnalysisAndContent, ['lnkRiskObjectToRiskObject']));
		EventService::RegisterListener(EVENT_DB_BEFORE_WRITE, [self::class, 'OnBeforeWrite'],
			array_unique(array_merge(['RiskAnalysis', 'RiskInstance', 'RiskInformationRisk', 'RiskOperationalRisk'], self::UUID_CLASSES)));
		EventService::RegisterListener(EVENT_DB_COMPUTE_VALUES, [self::class, 'OnComputeValues'], ['RiskInstance', 'RiskInformationRisk', 'RiskOperationalRisk']);
		EventService::RegisterListener(EVENT_DB_AFTER_WRITE, [self::class, 'OnAfterWrite'], [
			'RiskAnalysis', 'RiskInstance', 'RiskInstanceConsequence', 'RiskInformationRisk', 'RiskOperationalRisk', 'RiskOperationalRiskImpact',
			'RiskThreatAssessment', 'RiskThreat', 'RiskImpactType', 'RiskOpImpactType', 'lnkRiskAnalysisToRiskReferential', 'RiskMeasure',
			'lnkRiskRecommendationToInformationRisk', 'lnkRiskRecommendationToOperationalRisk',
			'RiskAMV', 'lnkRiskObjectToRiskObject', 'RiskObject', 'lnkRiskRolfRiskToRiskRolfTag',
		]);
		EventService::RegisterListener(EVENT_DB_CHECK_TO_DELETE, [self::class, 'OnCheckToDelete'],
			array_merge($aAnalysisAndContent, ['RiskAMV', 'RiskRolfRisk', 'lnkRiskObjectToRiskObject']));
		EventService::RegisterListener(EVENT_DB_AFTER_DELETE, [self::class, 'OnAfterDelete'], [
			'lnkRiskAnalysisToRiskReferential', 'RiskInformationRisk', 'RiskOperationalRisk',
			'lnkRiskRecommendationToInformationRisk', 'lnkRiskRecommendationToOperationalRisk', 'lnkRiskRolfRiskToRiskRolfTag',
		]);
		EventService::RegisterListener(EVENT_DB_LINKS_CHANGED, [self::class, 'OnLinksChanged'], ['RiskInstance', 'RiskOperationalRisk']);
	}

	public static function OnCheckToWrite(EventData $oEventData): void
	{
		/** @var DBObject $oObject */
		$oObject = $oEventData->Get('object');
		$bIsNew = (bool)$oEventData->Get('is_new');
		$aIssues = [];
		switch (get_class($oObject)) {
			case 'RiskAnalysis':
				$aIssues = AnalysisService::Check($oObject, $bIsNew);
				if (!$bIsNew && !Context::IsBulk() && $oObject->GetOriginal('analysis_type') === 'snapshot') {
					$aIssues[] = \Dict::S('RiskMgmt:Error:SnapshotReadOnly');
				}
				break;
			case 'RiskInstance':
				$aIssues = InstanceService::Check($oObject, $bIsNew);
				break;
			case 'RiskInstanceConsequence':
				$aIssues = InstanceService::CheckConsequence($oObject);
				break;
			case 'RiskInformationRisk':
				$aIssues = RiskService::CheckInformation($oObject);
				break;
			case 'RiskOperationalRisk':
				$aIssues = RiskService::CheckOperational($oObject);
				break;
			case 'RiskOperationalRiskImpact':
				$aIssues = RiskService::CheckOperationalImpact($oObject);
				break;
			case 'RiskThreatAssessment':
				$aIssues = RiskService::CheckThreatAssessment($oObject);
				break;
			case 'lnkRiskObjectToRiskObject':
				$aIssues = InstanceService::CheckComposition($oObject);
				break;
			case 'RiskImpactType':
				if (!$bIsNew && !Context::IsBulk() && $oObject->Get('is_sys') && array_key_exists('code', $oObject->ListChanges())) {
					$aIssues[] = \Dict::S('RiskMgmt:Error:SystemImpactType');
				}
				break;
			case 'lnkRiskInformationRiskToTrigger':
			case 'lnkRiskOperationalRiskToTrigger':
				$oRisk = Repo::Get(MetaModel::GetAttributeDef(get_class($oObject), 'risk_id')->GetTargetClass(), $oObject->Get('risk_id'));
				if (!Context::IsBulk() && $oRisk !== null && empty($oRisk->Get('next_reassessment_date'))) {
					$aIssues[] = \Dict::S('RiskMgmt:Error:TriggersNeedDate');
				}
				break;
		}
		if (in_array(get_class($oObject), self::ANALYSIS_CLASSES, true)) {
			$aIssues = array_merge($aIssues, self::CheckAnalysisScope($oObject));
		}
		foreach (array_unique($aIssues) as $sIssue) {
			$oObject->AddCheckIssue($sIssue);
		}
	}

	/** Everything an object references must belong to its analysis; snapshots are read-only. @return string[] */
	private static function CheckAnalysisScope(DBObject $oObject): array
	{
		$sClass = get_class($oObject);
		$aAnalysisIds = [];
		foreach (MetaModel::ListAttributeDefs($sClass) as $sAttCode => $oAttDef) {
			if (!$oAttDef->IsExternalKey() || empty($oObject->Get($sAttCode))) {
				continue;
			}
			$sTarget = $oAttDef->GetTargetClass();
			if ($sTarget === 'RiskAnalysis') {
				if ($sAttCode === 'analysis_id') {
					$aAnalysisIds[] = (int)$oObject->Get($sAttCode);
				}
				continue;
			}
			if (in_array($sTarget, self::ANALYSIS_CLASSES, true)) {
				$oTarget = Repo::Get($sTarget, $oObject->Get($sAttCode));
				if ($oTarget !== null) {
					$aAnalysisIds[] = Repo::AnalysisIdOf($oTarget);
				}
			}
		}
		$aAnalysisIds = array_values(array_unique($aAnalysisIds));
		$aIssues = [];
		if (count($aAnalysisIds) > 1) {
			$aIssues[] = \Dict::S('RiskMgmt:Error:OtherAnalysis');
		}
		if ($aAnalysisIds !== [] && !Context::IsBulk() && !self::OnlyResetsKeys($oObject) && AnalysisService::IsSnapshot($aAnalysisIds[0])) {
			$aIssues[] = \Dict::S('RiskMgmt:Error:SnapshotReadOnly');
		}

		return $aIssues;
	}

	/** Deleting a person, a CI, ... empties the references to it, snapshots included. */
	private static function OnlyResetsKeys(DBObject $oObject): bool
	{
		if ($oObject->IsNew()) {
			return false;
		}
		foreach ($oObject->ListChanges() as $sAttCode => $value) {
			if (!MetaModel::GetAttributeDef(get_class($oObject), $sAttCode)->IsExternalKey() || !empty($value)) {
				return false;
			}
		}

		return true;
	}

	public static function OnBeforeWrite(EventData $oEventData): void
	{
		$oObject = $oEventData->Get('object');
		$bIsNew = (bool)$oEventData->Get('is_new');
		if ($bIsNew && in_array(get_class($oObject), self::UUID_CLASSES, true) && trim((string)$oObject->Get('uuid')) === '') {
			$oObject->Set('uuid', \ItopRiskManagement\Service\Monarc::Uuid());
		}
		switch (get_class($oObject)) {
			case 'RiskAnalysis':
				if ($bIsNew && !Context::IsBulk()) {
					AnalysisService::ApplyModelSettings($oObject);
				}
				break;
			case 'RiskInstance':
				if ($bIsNew) {
					InstanceService::BeforeInsert($oObject);
				}
				break;
			case 'RiskInformationRisk':
				RiskService::BeforeWriteInformation($oObject, $bIsNew);
				break;
			case 'RiskOperationalRisk':
				RiskService::BeforeWriteOperational($oObject, $bIsNew);
				break;
		}
	}

	public static function OnComputeValues(EventData $oEventData): void
	{
		$oObject = $oEventData->Get('object');
		switch (get_class($oObject)) {
			case 'RiskInstance':
				InstanceService::ComputeImpacts($oObject);
				break;
			case 'RiskInformationRisk':
				RiskService::ComputeInformation($oObject);
				break;
			case 'RiskOperationalRisk':
				RiskService::ComputeOperational($oObject);
				break;
		}
	}

	public static function OnAfterWrite(EventData $oEventData): void
	{
		$oObject = $oEventData->Get('object');
		$bIsNew = (bool)$oEventData->Get('is_new');
		$aChanges = $oEventData->Get('changes') ?? [];
		$bBulk = Context::IsBulk();
		switch (get_class($oObject)) {
			case 'RiskAnalysis':
				if ($bIsNew && !$bBulk) {
					AnalysisService::Initialize($oObject);
				} elseif (array_intersect(array_keys($aChanges), AnalysisService::THRESHOLD_FIELDS) !== []) {
					AnalysisService::RefreshLevels($oObject);
				}
				break;
			case 'RiskInstance':
				if ($bIsNew && !$bBulk) {
					InstanceService::BuildContent($oObject);
				} elseif (!$bIsNew && !$bBulk) {
					InstanceService::Propagate($oObject, $aChanges);
				}
				break;
			case 'RiskInstanceConsequence':
				if (!$bBulk && !Context::IsPropagating()) {
					InstanceService::SyncGlobalConsequence($oObject);
				}
				break;
			case 'RiskInformationRisk':
				RiskService::AfterWriteInformation($oObject, $bIsNew);
				break;
			case 'RiskOperationalRisk':
				RiskService::AfterWriteOperational($oObject, $bIsNew);
				break;
			case 'RiskOperationalRiskImpact':
				RiskService::SyncOperationalImpact($oObject);
				break;
			case 'RiskThreatAssessment':
				if (!$bBulk) {
					RiskService::PropagateThreatAssessment($oObject, $bIsNew ? ['qualification' => $oObject->Get('qualification')] : $aChanges);
				}
				break;
			case 'RiskThreat':
				RiskService::ThreatChanged($oObject, $aChanges);
				break;
			case 'RiskImpactType':
				if ($bIsNew && !$bBulk) {
					InstanceService::AddImpactType($oObject);
				} elseif (array_key_exists('is_hidden', $aChanges)) {
					InstanceService::ImpactTypeVisibilityChanged($oObject);
				}
				break;
			case 'RiskOpImpactType':
				if ($bIsNew && !$bBulk) {
					RiskService::AddOpImpactType($oObject);
				} elseif (array_key_exists('is_hidden', $aChanges)) {
					RiskService::RefreshOperationalRisks((int)$oObject->Get('analysis_id'));
				}
				break;
			case 'lnkRiskAnalysisToRiskReferential':
				if ($bIsNew && !$bBulk) {
					SoaService::AddReferential((int)$oObject->Get('analysis_id'), (int)$oObject->Get('referential_id'));
				}
				break;
			case 'RiskMeasure':
				if ($bIsNew && !$bBulk) {
					SoaService::AddMeasure($oObject);
				}
				break;
			case 'lnkRiskRecommendationToInformationRisk':
			case 'lnkRiskRecommendationToOperationalRisk':
				if ($bIsNew) {
					RecommendationService::AfterLinkInsert($oObject);
				}
				break;
			case 'RiskAMV':
				if (($bIsNew || array_key_exists('status', $aChanges)) && !$bBulk) {
					KnowledgeBaseSync::AmvAdded($oObject);
				}
				break;
			case 'lnkRiskObjectToRiskObject':
				if ($bIsNew && !$bBulk) {
					KnowledgeBaseSync::CompositionAdded($oObject);
				}
				break;
			case 'RiskObject':
				if (!$bIsNew && !$bBulk && array_key_exists('rolftag_id', $aChanges)) {
					KnowledgeBaseSync::SyncOperationalRisks($oObject);
				}
				break;
			case 'lnkRiskRolfRiskToRiskRolfTag':
				if (!$bBulk) {
					KnowledgeBaseSync::RolfTagLinkChanged($oObject);
				}
				break;
		}
	}

	public static function OnCheckToDelete(EventData $oEventData): void
	{
		$oObject = $oEventData->Get('object');
		/** @var DeletionPlan $oPlan */
		$oPlan = $oEventData->Get('deletion_plan');
		$sClass = get_class($oObject);
		// What goes with the object is added to the plan first, so that the user sees it before confirming
		switch ($sClass) {
			case 'RiskInstance':
				KnowledgeBaseSync::InstanceDeleting($oObject, $oPlan);
				break;
			case 'RiskAMV':
				KnowledgeBaseSync::AmvDeleting($oObject, $oPlan);
				return;
			case 'RiskRolfRisk':
				KnowledgeBaseSync::RolfRiskDeleting($oObject, $oPlan);
				return;
			case 'lnkRiskObjectToRiskObject':
				KnowledgeBaseSync::CompositionRemoving($oObject, $oPlan);
				return;
			case 'RiskSnapshot':
				KnowledgeBaseSync::AddToPlan(array_filter([Repo::Get('RiskAnalysis', $oObject->Get('snapshot_id'))]), $oPlan);
				break;
		}
		if (Context::IsBulk() || self::IsCascadeFromOutside($oPlan)) {
			return;
		}
		$iAnalysis = $sClass === 'RiskAnalysis' ? 0 : Repo::AnalysisIdOf($oObject);
		$bAnalysisDeleted = $iAnalysis > 0 && self::IsInPlan($oPlan, 'RiskAnalysis', $iAnalysis);
		if ($iAnalysis > 0 && !$bAnalysisDeleted && AnalysisService::IsSnapshot($iAnalysis)) {
			$oObject->AddDeleteIssue(\Dict::S('RiskMgmt:Error:SnapshotReadOnly'));

			return;
		}
		if ($bAnalysisDeleted) {
			return;
		}
		switch ($sClass) {
			case 'RiskInstance':
				// Components of a composition go with their parent (MONARC: only root instances can be deleted)
				if ($oObject->Get('level') !== 'root' && !self::IsInPlan($oPlan, 'RiskInstance', (int)$oObject->Get('parent_id'))) {
					$oObject->AddDeleteIssue(\Dict::S('RiskMgmt:Error:DeleteComponent'));
				}
				break;
			case 'RiskInformationRisk':
			case 'RiskOperationalRisk':
				if (!$oObject->Get('is_specific') && !self::IsInPlan($oPlan, 'RiskInstance', (int)$oObject->Get('instance_id'))) {
					$oObject->AddDeleteIssue(\Dict::S('RiskMgmt:Error:DeleteModelRisk'));
				}
				break;
			case 'RiskImpactType':
				if ($oObject->Get('is_sys')) {
					$oObject->AddDeleteIssue(\Dict::S('RiskMgmt:Error:SystemImpactType'));
				}
				break;
		}
	}

	private static function IsInPlan(DeletionPlan $oPlan, string $sClass, int $iId): bool
	{
		return $iId > 0 && isset($oPlan->ListDeletes()[$sClass][$iId]);
	}

	/** The deletion started outside the analyses (knowledge base, person, ...): what depends on it must follow. */
	private static function IsCascadeFromOutside(DeletionPlan $oPlan): bool
	{
		return array_diff(array_keys($oPlan->ListDeletes()), self::ANALYSIS_CLASSES, ['RiskAnalysis']) !== [];
	}

	public static function OnAfterDelete(EventData $oEventData): void
	{
		$oObject = $oEventData->Get('object');
		switch (get_class($oObject)) {
			case 'lnkRiskAnalysisToRiskReferential':
				if (!Context::IsBulk() && Repo::Get('RiskAnalysis', $oObject->Get('analysis_id')) !== null) {
					SoaService::RemoveReferential((int)$oObject->Get('analysis_id'), (int)$oObject->Get('referential_id'));
				}
				break;
			case 'RiskInformationRisk':
				if ($oObject->Get('is_specific')) {
					RiskService::AfterDeleteInformation($oObject);
				}
				break;
			case 'RiskOperationalRisk':
				if ($oObject->Get('is_specific')) {
					RiskService::AfterDeleteOperational($oObject);
				}
				break;
			case 'lnkRiskRecommendationToInformationRisk':
			case 'lnkRiskRecommendationToOperationalRisk':
				RecommendationService::AfterLinkDelete($oObject);
				break;
			case 'lnkRiskRolfRiskToRiskRolfTag':
				if (!Context::IsBulk()) {
					KnowledgeBaseSync::RolfTagLinkChanged($oObject);
				}
				break;
		}
	}

	/** Consequences or operational impacts were written directly: the host recomputes (iTop saves it if needed). */
	public static function OnLinksChanged(EventData $oEventData): void
	{
		if (Context::IsBulk()) {
			return;
		}
		$oObject = $oEventData->Get('object');
		if ($oObject instanceof \RiskInstance) {
			InstanceService::ComputeImpacts($oObject);
		} elseif ($oObject instanceof \RiskOperationalRisk) {
			RiskService::ComputeOperational($oObject);
		}
	}
}
