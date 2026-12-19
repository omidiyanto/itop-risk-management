<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

use DBObject;

/**
 * Analysed assets (MONARC instances): instantiation of library objects, impacts, inheritance and propagation.
 */
class InstanceService
{
	private const MAX_DEPTH = 20;
	private const CRITERIA = ['c' => 'confidentiality', 'i' => 'integrity', 'a' => 'availability'];

	/** Before the insert: the asset type and default name come from the library object. */
	public static function BeforeInsert(DBObject $oInstance): void
	{
		// iTop keeps the allowed parents found by the first check of the request: assets created since must be accepted
		\MetaModel::GetAttributeDef('RiskInstance', 'parent_id')->GetValuesDef()->SetCondition(new \DBObjectSearch('RiskInstance'));
		$oObject = Repo::Get('RiskObject', $oInstance->Get('object_id'));
		if ($oObject === null) {
			return;
		}
		$oInstance->Set('asset_id', $oObject->Get('asset_id'));
		if (trim((string)$oInstance->Get('name')) === '') {
			$oInstance->Set('name', $oObject->Get('name'));
		}
		if ((int)$oInstance->Get('position') === 0) {
			$oInstance->Set('position', 1 + Repo::Count('SELECT RiskInstance WHERE analysis_id = :a AND parent_id = :p',
				['a' => $oInstance->Get('analysis_id'), 'p' => (int)$oInstance->Get('parent_id')]));
		}
	}

	/** @return string[] issues */
	public static function Check(DBObject $oInstance, bool $bIsNew): array
	{
		$aIssues = [];
		if (!$bIsNew && !Context::IsBulk()) {
			$aChanges = $oInstance->ListChanges();
			if (array_key_exists('object_id', $aChanges)) {
				$aIssues[] = \Dict::S('RiskMgmt:Error:InstanceObjectReadOnly');
			}
			if (array_key_exists('parent_id', $aChanges) && $oInstance->Get('level') !== 'root') {
				$aIssues[] = \Dict::S('RiskMgmt:Error:InstanceCompositionMove');
			}
			$iParent = (int)$oInstance->Get('parent_id');
			for ($i = 0; $iParent > 0 && $i < 100; $i++) {
				if ($iParent === (int)$oInstance->GetKey()) {
					$aIssues[] = \Dict::S('RiskMgmt:Error:InstanceCycle');
					break;
				}
				$oParent = Repo::Get('RiskInstance', $iParent);
				$iParent = $oParent === null ? 0 : (int)$oParent->Get('parent_id');
			}
		}

		return $aIssues;
	}

	/** Compute C/I/A from the consequences (in memory: form edits are taken into account) and the parent. */
	public static function ComputeImpacts(DBObject $oInstance): void
	{
		$iAnalysis = (int)$oInstance->Get('analysis_id');
		$aCidTypes = [];
		foreach (Repo::Find("SELECT RiskImpactType WHERE analysis_id = :a AND code IN ('C', 'I', 'A')", ['a' => $iAnalysis]) as $oType) {
			$aCidTypes[(int)$oType->GetKey()] = true;
		}
		$aValues = ['c' => [], 'i' => [], 'a' => []];
		foreach (self::Rows($oInstance, 'consequences_list', 'SELECT RiskInstanceConsequence WHERE instance_id = :id') as $oConsequence) {
			if ($oConsequence->Get('is_hidden') || isset($aCidTypes[(int)$oConsequence->Get('impact_type_id')])) {
				continue;
			}
			foreach (self::CRITERIA as $sCriterion => $sAttCode) {
				$aValues[$sCriterion][] = (int)$oConsequence->Get($sAttCode);
			}
		}
		$oParent = Repo::Get('RiskInstance', $oInstance->Get('parent_id'));
		foreach (self::CRITERIA as $sCriterion => $sAttCode) {
			$aImpact = RiskCalculator::AssetImpact($aValues[$sCriterion], $oParent === null ? null : (int)$oParent->Get($sAttCode));
			$oInstance->Set($sAttCode, $aImpact['value']);
			$oInstance->Set($sAttCode.'_inherited', $aImpact['inherited']);
		}
		$oInstance->Set('root_id', $oParent === null ? 0 : ((int)$oParent->Get('root_id') ?: (int)$oParent->GetKey()));
	}

	/**
	 * Rows of a linked list: the in-memory list when a form changed it, else the database (the in-memory list of an
	 * object created in this request still points to its temporary id).
	 *
	 * @return iterable<DBObject>
	 */
	public static function Rows(DBObject $oHost, string $sLinkSetAttCode, string $sOql): iterable
	{
		$oSet = $oHost->Get($sLinkSetAttCode);
		if ($oSet->HasDelta()) {
			return $oSet;
		}

		return $oHost->IsNew() ? [] : Repo::Find($sOql, ['id' => $oHost->GetKey()]);
	}

	/** After the insert of a user-placed asset: consequences, risks, operational risks and components. */
	public static function BuildContent(DBObject $oInstance, int $iDepth = 0): void
	{
		$oObject = Repo::Get('RiskObject', $oInstance->Get('object_id'));
		if ($oObject === null) {
			return;
		}
		$iAnalysis = (int)$oInstance->Get('analysis_id');
		$iInstance = (int)$oInstance->GetKey();
		$oSibling = null;
		if ($oObject->Get('scope') === 'global') {
			$oSibling = Repo::FindOne('SELECT RiskInstance WHERE analysis_id = :a AND object_id = :o AND id != :i',
				['a' => $iAnalysis, 'o' => $oObject->GetKey(), 'i' => $iInstance]);
		}
		self::CreateConsequences($oInstance, $oSibling);
		RiskService::CreateInformationRisks($oInstance, $oSibling);
		RiskService::CreateOperationalRisks($oInstance, $oObject, $oSibling);
		if ($oSibling !== null) {
			foreach (Repo::Find('SELECT RiskInstanceMetadata WHERE instance_id = :i', ['i' => $oSibling->GetKey()]) as $oMetadata) {
				Repo::Create('RiskInstanceMetadata', [
					'analysis_id' => $iAnalysis, 'instance_id' => $iInstance, 'field_id' => $oMetadata->Get('field_id'), 'value' => $oMetadata->Get('value'),
				]);
			}
		}
		if ($iDepth >= self::MAX_DEPTH) {
			return;
		}
		$aLinks = Repo::Find('SELECT lnkRiskObjectToRiskObject WHERE parent_id = :o', ['o' => $oObject->GetKey()], ['position' => true]);
		foreach ($aLinks as $iIndex => $oLink) {
			$oChildObject = Repo::Get('RiskObject', $oLink->Get('child_id'));
			if ($oChildObject === null) {
				continue;
			}
			$bHasChildren = Repo::Count('SELECT lnkRiskObjectToRiskObject WHERE parent_id = :o', ['o' => $oChildObject->GetKey()]) > 0;
			$oChild = \MetaModel::NewObject('RiskInstance', [
				'analysis_id' => $iAnalysis, 'object_id' => $oChildObject->GetKey(), 'parent_id' => $iInstance,
				'level' => $bHasChildren ? 'inter' : 'leaf', 'position' => $iIndex + 1,
			]);
			// The components are built here (not by the insert listener) to control the depth
			Context::Bulk(fn() => $oChild->DBInsert());
			self::BuildContent($oChild, $iDepth + 1);
		}
		// Consequences copied from a global sibling carry values. The root is still in its insert: iTop saves it afterwards.
		self::ComputeImpacts($oInstance);
		if (!\DBObject::IsObjectCurrentlyInCrud('RiskInstance', (string)$oInstance->GetKey()) && count($oInstance->ListChanges()) > 0) {
			$oInstance->DBUpdate();
		}
	}

	private static function CreateConsequences(DBObject $oInstance, ?DBObject $oSibling): void
	{
		$aValues = ['analysis_id' => $oInstance->Get('analysis_id'), 'instance_id' => $oInstance->GetKey()];
		$aExisting = []; // consequences entered in the creation form
		foreach (Repo::Find('SELECT RiskInstanceConsequence WHERE instance_id = :i', ['i' => $oInstance->GetKey()]) as $oConsequence) {
			$aExisting[(int)$oConsequence->Get('impact_type_id')] = true;
		}
		if ($oSibling !== null) {
			foreach (Repo::Find('SELECT RiskInstanceConsequence WHERE instance_id = :i', ['i' => $oSibling->GetKey()]) as $oConsequence) {
				if (isset($aExisting[(int)$oConsequence->Get('impact_type_id')])) {
					continue;
				}
				Repo::Create('RiskInstanceConsequence', $aValues + [
					'impact_type_id' => $oConsequence->Get('impact_type_id'), 'is_hidden' => $oConsequence->Get('is_hidden'),
					'confidentiality' => $oConsequence->Get('confidentiality'), 'integrity' => $oConsequence->Get('integrity'),
					'availability' => $oConsequence->Get('availability'),
				]);
			}

			return;
		}
		foreach (Repo::Find("SELECT RiskImpactType WHERE analysis_id = :a AND code NOT IN ('C', 'I', 'A')", ['a' => $oInstance->Get('analysis_id')]) as $oType) {
			if (!isset($aExisting[(int)$oType->GetKey()])) {
				Repo::Create('RiskInstanceConsequence', $aValues + ['impact_type_id' => $oType->GetKey(), 'is_hidden' => $oType->Get('is_hidden')]);
			}
		}
	}

	/** New impact type: every asset gets a consequence for it. */
	public static function AddImpactType(DBObject $oType): void
	{
		if (in_array($oType->Get('code'), Monarc::CID_CODES, true)) {
			return;
		}
		foreach (Repo::Find('SELECT RiskInstance WHERE analysis_id = :a', ['a' => $oType->Get('analysis_id')]) as $oInstance) {
			Repo::Create('RiskInstanceConsequence', [
				'analysis_id' => $oType->Get('analysis_id'), 'instance_id' => $oInstance->GetKey(), 'impact_type_id' => $oType->GetKey(),
				'is_hidden' => $oType->Get('is_hidden'),
			]);
		}
	}

	/** Impact type shown or hidden: same for its consequences (the impacts are then recomputed). */
	public static function ImpactTypeVisibilityChanged(DBObject $oType): void
	{
		foreach (Repo::Find('SELECT RiskInstanceConsequence WHERE impact_type_id = :t', ['t' => $oType->GetKey()]) as $oConsequence) {
			Repo::Update($oConsequence, ['is_hidden' => $oType->Get('is_hidden')]);
		}
	}

	/** After an update: impacts or tree position changed, so components and risks follow. */
	public static function Propagate(DBObject $oInstance, array $aChanges): void
	{
		$aWatched = ['confidentiality', 'integrity', 'availability', 'root_id', 'parent_id'];
		if (array_intersect(array_keys($aChanges), $aWatched) === []) {
			return;
		}
		foreach (Repo::Find('SELECT RiskInstance WHERE parent_id = :i', ['i' => $oInstance->GetKey()]) as $oChild) {
			self::ComputeImpacts($oChild);
			if (count($oChild->ListChanges()) > 0) {
				$oChild->DBUpdate();
			}
		}
		if (array_intersect(array_keys($aChanges), ['confidentiality', 'integrity', 'availability']) !== []) {
			RiskService::RefreshInstanceRisks((int)$oInstance->GetKey());
		}
	}

	/** Consequence changed on an asset of a global object: same values on the other assets of that object. */
	public static function SyncGlobalConsequence(DBObject $oConsequence): void
	{
		$oInstance = Repo::Get('RiskInstance', $oConsequence->Get('instance_id'));
		$oObject = $oInstance === null ? null : Repo::Get('RiskObject', $oInstance->Get('object_id'));
		if ($oObject === null || $oObject->Get('scope') !== 'global') {
			return;
		}
		Context::Propagating(function () use ($oConsequence, $oInstance) {
			$aSiblings = Repo::Find('SELECT RiskInstanceConsequence AS c JOIN RiskInstance AS i ON c.instance_id = i.id
				WHERE i.object_id = :o AND i.analysis_id = :a AND c.instance_id != :self AND c.impact_type_id = :t', [
				'o' => $oInstance->Get('object_id'), 'a' => $oInstance->Get('analysis_id'), 'self' => $oInstance->GetKey(),
				't' => $oConsequence->Get('impact_type_id'),
			]);
			foreach ($aSiblings as $oSibling) {
				Repo::Update($oSibling, [
					'confidentiality' => $oConsequence->Get('confidentiality'), 'integrity' => $oConsequence->Get('integrity'),
					'availability' => $oConsequence->Get('availability'), 'is_hidden' => $oConsequence->Get('is_hidden'),
				]);
			}
		});
	}

	/** Consequence values must be in the impact scale. @return string[] issues */
	public static function CheckConsequence(DBObject $oConsequence): array
	{
		$oAnalysis = Repo::Get('RiskAnalysis', $oConsequence->Get('analysis_id'));
		if ($oAnalysis === null) {
			return [];
		}
		$aIssues = [];
		foreach (self::CRITERIA as $sAttCode) {
			if (!RiskCalculator::IsInScale((int)$oConsequence->Get($sAttCode), (int)$oAnalysis->Get('impact_scale_min'), (int)$oAnalysis->Get('impact_scale_max'))) {
				$aIssues[] = \Dict::Format('RiskMgmt:Error:OutOfScale', \MetaModel::GetLabel('RiskInstanceConsequence', $sAttCode),
					$oAnalysis->Get('impact_scale_min'), $oAnalysis->Get('impact_scale_max'));
			}
		}

		return $aIssues;
	}

	/** Composition of library objects must stay acyclic. @return string[] issues */
	public static function CheckComposition(DBObject $oLink): array
	{
		$iParent = (int)$oLink->Get('parent_id');
		$aToVisit = [(int)$oLink->Get('child_id')];
		$aSeen = [];
		while ($aToVisit !== []) {
			$iCurrent = array_pop($aToVisit);
			if ($iCurrent === $iParent) {
				return [\Dict::S('RiskMgmt:Error:CompositionCycle')];
			}
			if (isset($aSeen[$iCurrent])) {
				continue;
			}
			$aSeen[$iCurrent] = true;
			foreach (Repo::Find('SELECT lnkRiskObjectToRiskObject WHERE parent_id = :p', ['p' => $iCurrent]) as $oChildLink) {
				$aToVisit[] = (int)$oChildLink->Get('child_id');
			}
		}

		return [];
	}
}
