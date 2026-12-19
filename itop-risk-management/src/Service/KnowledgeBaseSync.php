<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

use DBObject;
use DeletionPlan;
use MetaModel;

/**
 * Knowledge base changes reach the analyses (MONARC propagates its knowledge base to the instances).
 * Snapshots are never touched: they keep the state of the analysis when they were taken.
 */
class KnowledgeBaseSync
{
	/** @return DBObject[] */
	private static function LiveInstances(string $sCondition, array $aParams): array
	{
		return Repo::Find("SELECT i FROM RiskInstance AS i JOIN RiskAnalysis AS a ON i.analysis_id = a.id WHERE a.analysis_type != 'snapshot' AND $sCondition", $aParams);
	}

	/** New information risk model: the assets of this type get the risk. */
	public static function AmvAdded(DBObject $oAmv): void
	{
		if ($oAmv->Get('status') !== 'active') {
			return;
		}
		$aQualifications = [];
		foreach (self::LiveInstances('i.asset_id = :asset', ['asset' => $oAmv->Get('asset_id')]) as $oInstance) {
			$aKey = ['i' => $oInstance->GetKey(), 't' => $oAmv->Get('threat_id'), 'v' => $oAmv->Get('vulnerability_id')];
			if (Repo::Count('SELECT RiskInformationRisk WHERE instance_id = :i AND threat_id = :t AND vulnerability_id = :v', $aKey) > 0) {
				continue;
			}
			$iAnalysis = (int)$oInstance->Get('analysis_id');
			$aQualifications[$iAnalysis] ??= RiskService::ThreatQualifications($iAnalysis);
			Context::Bulk(fn() => Repo::Create('RiskInformationRisk', [
				'analysis_id' => $iAnalysis, 'instance_id' => $oInstance->GetKey(), 'asset_id' => $oInstance->Get('asset_id'),
				'amv_id' => $oAmv->GetKey(), 'threat_id' => $oAmv->Get('threat_id'), 'vulnerability_id' => $oAmv->Get('vulnerability_id'),
				'threat_rate' => $aQualifications[$iAnalysis][(int)$oAmv->Get('threat_id')] ?? -1, 'threat_rate_auto' => true,
			]));
		}
	}

	/** Information risk model deleted: its risks in live analyses are deleted with it (shown in the deletion plan). */
	public static function AmvDeleting(DBObject $oAmv, DeletionPlan $oPlan): void
	{
		$aRisks = Repo::Find("SELECT r FROM RiskInformationRisk AS r JOIN RiskAnalysis AS a ON r.analysis_id = a.id WHERE a.analysis_type != 'snapshot' AND r.amv_id = :amv",
			['amv' => $oAmv->GetKey()]);
		self::AddToPlan($aRisks, $oPlan);
	}

	/** Operational risk model deleted: same for the operational risks. */
	public static function RolfRiskDeleting(DBObject $oRolfRisk, DeletionPlan $oPlan): void
	{
		$aRisks = Repo::Find("SELECT r FROM RiskOperationalRisk AS r JOIN RiskAnalysis AS a ON r.analysis_id = a.id WHERE a.analysis_type != 'snapshot' AND r.rolfrisk_id = :rolf",
			['rolf' => $oRolfRisk->GetKey()]);
		self::AddToPlan($aRisks, $oPlan);
	}

	/** Component added to a library object: the assets of the object get the component. */
	public static function CompositionAdded(DBObject $oLink): void
	{
		$oChildObject = Repo::Get('RiskObject', $oLink->Get('child_id'));
		if ($oChildObject === null) {
			return;
		}
		$bHasChildren = Repo::Count('SELECT lnkRiskObjectToRiskObject WHERE parent_id = :o', ['o' => $oChildObject->GetKey()]) > 0;
		foreach (self::LiveInstances('i.object_id = :o', ['o' => $oLink->Get('parent_id')]) as $oParent) {
			if ($oParent->Get('level') === 'leaf') {
				Context::Bulk(fn() => Repo::Update($oParent, ['level' => 'inter']));
			}
			$oChild = MetaModel::NewObject('RiskInstance', [
				'analysis_id' => $oParent->Get('analysis_id'), 'object_id' => $oChildObject->GetKey(), 'parent_id' => $oParent->GetKey(),
				'level' => $bHasChildren ? 'inter' : 'leaf',
				'position' => 1 + Repo::Count('SELECT RiskInstance WHERE parent_id = :p', ['p' => $oParent->GetKey()]),
			]);
			Context::Bulk(fn() => $oChild->DBInsert());
			InstanceService::BuildContent($oChild, 1);
		}
	}

	/** Component removed from a library object: its assets (with their subtree and risks) go with it. */
	public static function CompositionRemoving(DBObject $oLink, DeletionPlan $oPlan): void
	{
		$aInstances = Repo::Find("SELECT c FROM RiskInstance AS c JOIN RiskInstance AS p ON c.parent_id = p.id JOIN RiskAnalysis AS a ON c.analysis_id = a.id
			WHERE a.analysis_type != 'snapshot' AND c.level != 'root' AND c.object_id = :child AND p.object_id = :parent",
			['child' => $oLink->Get('child_id'), 'parent' => $oLink->Get('parent_id')]);
		self::AddToPlan($aInstances, $oPlan);
	}

	/** The operational risks of the assets follow the tag of their library object (specific risks are kept). */
	public static function SyncOperationalRisks(DBObject $oObject): void
	{
		$aRolfIds = [];
		if (!empty($oObject->Get('rolftag_id'))) {
			foreach (Repo::Find('SELECT lnkRiskRolfRiskToRiskRolfTag WHERE rolftag_id = :t', ['t' => $oObject->Get('rolftag_id')]) as $oLink) {
				$aRolfIds[(int)$oLink->Get('rolfrisk_id')] = true;
			}
		}
		foreach (self::LiveInstances('i.object_id = :o', ['o' => $oObject->GetKey()]) as $oInstance) {
			Context::Bulk(function () use ($oInstance, $oObject, $aRolfIds) {
				$aExisting = [];
				foreach (Repo::Find('SELECT RiskOperationalRisk WHERE instance_id = :i AND is_specific = 0', ['i' => $oInstance->GetKey()]) as $oRisk) {
					if (isset($aRolfIds[(int)$oRisk->Get('rolfrisk_id')])) {
						$aExisting[(int)$oRisk->Get('rolfrisk_id')] = true;
					} else {
						$oRisk->DBDelete();
					}
				}
				$aOpTypes = Repo::Find('SELECT RiskOpImpactType WHERE analysis_id = :a', ['a' => $oInstance->Get('analysis_id')]);
				foreach (array_keys(array_diff_key($aRolfIds, $aExisting)) as $iRolfRisk) {
					$oRolfRisk = Repo::Get('RiskRolfRisk', $iRolfRisk);
					$oRisk = Repo::Create('RiskOperationalRisk', [
						'analysis_id' => $oInstance->Get('analysis_id'), 'instance_id' => $oInstance->GetKey(), 'object_id' => $oObject->GetKey(),
						'rolfrisk_id' => $iRolfRisk, 'code' => $oRolfRisk->Get('code'), 'name' => $oRolfRisk->Get('name'),
						'description' => $oRolfRisk->Get('description'),
					]);
					RiskService::CreateImpacts($oRisk, $aOpTypes, []);
				}
			});
		}
	}

	/** An operational risk model joined or left a tag: the objects using the tag are synchronized. */
	public static function RolfTagLinkChanged(DBObject $oLink): void
	{
		foreach (Repo::Find('SELECT RiskObject WHERE rolftag_id = :t', ['t' => $oLink->Get('rolftag_id')]) as $oObject) {
			self::SyncOperationalRisks($oObject);
		}
	}

	/** @param DBObject[] $aObjects */
	public static function AddToPlan(array $aObjects, DeletionPlan $oPlan): void
	{
		foreach ($aObjects as $oObject) {
			if (!isset($oPlan->ListDeletes()[get_class($oObject)][$oObject->GetKey()])) {
				$oObject->CheckToDelete($oPlan);
			}
		}
	}

	/** Components of an asset are deleted with it (iTop would only empty their parent). */
	public static function InstanceDeleting(DBObject $oInstance, DeletionPlan $oPlan): void
	{
		self::AddToPlan(Repo::Find('SELECT RiskInstance WHERE parent_id = :p', ['p' => $oInstance->GetKey()]), $oPlan);
	}
}
