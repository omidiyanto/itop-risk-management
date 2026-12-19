<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

use CMDBObject;
use CMDBSource;
use DBObjectSearch;
use DBObjectSet;
use MetaModel;

/**
 * Loads the MONARC knowledge base (monarc_common dump) and the ISO/IEC 27001:2022 referential.
 * Idempotent: existing items (same UUID or code) are kept untouched, only missing ones are created.
 */
class KnowledgeBaseImporter
{
	private const DEFAULT_RISK_SOURCES = [
		'External attacker', 'Internal malicious user', 'Internal accidental user', 'Supplier / third party',
		'System failure', 'Software defect', 'Natural event', 'Organizational or process weakness', 'Other',
	];
	private const GUIDE_TYPES = [1 => 'context', 2 => 'management', 3 => 'threats', 4 => 'assets'];

	private int $iLanguage;
	/** @var array<string, array<string, int>> class => key value => id */
	private array $aKeys = [];
	private array $aStats = [];

	/** @param int $iLanguage MONARC label column: 1 French, 2 English, 3 German, 4 Dutch */
	public function __construct(int $iLanguage = 2)
	{
		$this->iLanguage = in_array($iLanguage, [1, 2, 3, 4], true) ? $iLanguage : 2;
	}

	public function ImportAll(string $sFile, ?int $iModelOrgId = null): array
	{
		CMDBObject::SetTrackInfo('Risk management knowledge base import');
		$aData = MonarcSqlDump::Read($sFile, array_keys(MonarcSqlDump::COLUMNS));

		Context::Bulk(function () use ($aData, $iModelOrgId) {
			$aThemes = $this->ImportThemes($aData['themes']);
			$this->ImportThreats($aData['threats'], $aThemes);
			$this->ImportSimple('RiskVulnerability', $aData['vulnerabilities'], fn($r) => [
				'code' => $r['code'], 'name' => $this->Label($r, 'label'), 'description' => $this->Label($r, 'description'),
				'mode' => $r['mode'] === '1' ? 'specific' : 'generic', 'status' => $r['status'] === '0' ? 'inactive' : 'active',
			]);
			$this->ImportSimple('RiskAsset', $aData['assets'], fn($r) => [
				'code' => $r['code'], 'name' => $this->Label($r, 'label'), 'description' => $this->Label($r, 'description'),
				'type' => $r['type'] === '1' ? 'primary' : 'secondary',
				'mode' => $r['mode'] === '1' ? 'specific' : 'generic', 'status' => $r['status'] === '0' ? 'inactive' : 'active',
			]);
			$this->ImportAmvs($aData['amvs']);
			$this->ImportReferentials($aData['referentials'], $aData['soacategory'], $aData['measures']);
			$this->BulkLinks('lnkRiskMeasureToRiskAMV', 'measure_id', 'amv_id', array_map(
				fn($r) => [$this->Id('RiskMeasure', $r['measure_id']), $this->Id('RiskAMV', $r['amv_id'])], $aData['measures_amvs']));
			$this->BulkLinks('lnkRiskMeasureToRiskMeasure', 'measure_id', 'linked_measure_id', array_map(
				fn($r) => [$this->Id('RiskMeasure', $r['father_id']), $this->Id('RiskMeasure', $r['child_id'])], $aData['measures_measures']));
			$this->ImportRolf($aData['rolf_tags'], $aData['rolf_risks'], $aData['rolf_risks_tags']);
			$this->ImportLibrary($aData['objects_categories'], $aData['objects'], $aData['objects_objects']);
			$this->ImportQuestions($aData['questions'], $aData['questions_choices']);
			$this->ImportGuides($aData['guides'], $aData['guides_items']);
			foreach (self::DEFAULT_RISK_SOURCES as $sName) {
				$this->Ensure('RiskSource', 'name', $sName, ['name' => $sName, 'is_active' => true]);
			}
			$this->ImportIso27001(dirname(__DIR__, 2).'/data/iso27001-2022.php');
			$this->ImportModels($aData, $iModelOrgId);
		});

		return $this->aStats;
	}

	// ------------------------------------------------------------------ knowledge base

	private function ImportThemes(array $aRows): array
	{
		$aMap = [];
		foreach ($aRows as $r) {
			$sName = $this->Label($r, 'label');
			$aMap[$r['id']] = $this->Ensure('RiskTheme', 'name', $sName, ['name' => $sName]);
		}

		return $aMap;
	}

	private function ImportThreats(array $aRows, array $aThemes): void
	{
		$this->ImportSimple('RiskThreat', $aRows, fn($r) => [
			'code' => $r['code'], 'name' => $this->Label($r, 'label'), 'description' => $this->Label($r, 'description'),
			'theme_id' => $aThemes[$r['theme_id']] ?? 0,
			'confidentiality' => $r['c'] === '1', 'integrity' => $r['i'] === '1', 'availability' => $r['a'] === '1',
			'mode' => $r['mode'] === '1' ? 'specific' : 'generic', 'status' => $r['status'] === '0' ? 'inactive' : 'active',
		]);
	}

	/** KB classes identified by a MONARC uuid (rows with a "uuid" column). */
	private function ImportSimple(string $sClass, array $aRows, callable $fValues): void
	{
		foreach ($aRows as $r) {
			$this->Ensure($sClass, 'uuid', $r['uuid'], ['uuid' => $r['uuid']] + $fValues($r));
		}
	}

	private function ImportAmvs(array $aRows): void
	{
		foreach ($aRows as $r) {
			$iAsset = $this->Id('RiskAsset', $r['asset_id']);
			$iThreat = $this->Id('RiskThreat', $r['threat_id']);
			$iVuln = $this->Id('RiskVulnerability', $r['vulnerability_id']);
			if ($iAsset === 0 || $iThreat === 0 || $iVuln === 0) {
				continue;
			}
			$this->Ensure('RiskAMV', 'uuid', $r['uuid'], [
				'uuid' => $r['uuid'], 'asset_id' => $iAsset, 'threat_id' => $iThreat, 'vulnerability_id' => $iVuln,
				'status' => $r['status'] === '0' ? 'inactive' : 'active',
			]);
		}
	}

	private function ImportReferentials(array $aReferentials, array $aCategories, array $aMeasures): void
	{
		foreach ($aReferentials as $r) {
			$this->Ensure('RiskReferential', 'uuid', $r['uuid'], ['uuid' => $r['uuid'], 'name' => $this->Label($r, 'label')]);
		}
		$aCategoryIds = [];
		foreach ($aCategories as $r) {
			$iReferential = $this->Id('RiskReferential', $r['referential_uuid']);
			if ($iReferential === 0) {
				continue;
			}
			$sName = $this->Label($r, 'label');
			$aCategoryIds[$r['id']] = $this->Ensure('RiskMeasureCategory', 'ref_name', $iReferential.'|'.$sName, [
				'referential_id' => $iReferential, 'name' => $sName, 'status' => $r['status'] === '0' ? 'inactive' : 'active',
			]);
		}
		foreach ($aMeasures as $r) {
			$iReferential = $this->Id('RiskReferential', $r['referential_uuid']);
			if ($iReferential === 0) {
				continue;
			}
			$this->Ensure('RiskMeasure', 'uuid', $r['uuid'], [
				'uuid' => $r['uuid'], 'referential_id' => $iReferential, 'category_id' => $aCategoryIds[$r['soacategory_id']] ?? 0,
				'code' => $r['code'], 'name' => $this->Label($r, 'label'), 'status' => $r['status'] === '0' ? 'inactive' : 'active',
			]);
		}
	}

	private function ImportRolf(array $aTags, array $aRisks, array $aLinks): void
	{
		$aTagIds = [];
		foreach ($aTags as $r) {
			$aTagIds[$r['id']] = $this->Ensure('RiskRolfTag', 'code', $r['code'], ['code' => $r['code'], 'name' => $this->Label($r, 'label')]);
		}
		// MONARC library objects reference tags by their numeric id
		$this->aRolfTagsByMonarcId = $aTagIds;
		$aRiskIds = [];
		foreach ($aRisks as $r) {
			$aRiskIds[$r['id']] = $this->Ensure('RiskRolfRisk', 'code', $r['code'], [
				'code' => $r['code'], 'name' => $this->Label($r, 'label'), 'description' => $this->Label($r, 'description'),
			]);
		}
		$this->BulkLinks('lnkRiskRolfRiskToRiskRolfTag', 'rolfrisk_id', 'rolftag_id', array_map(
			fn($r) => [$aRiskIds[$r['rolf_risk_id']] ?? 0, $aTagIds[$r['rolf_tag_id']] ?? 0], $aLinks));
	}

	private function ImportLibrary(array $aCategories, array $aObjects, array $aCompositions): void
	{
		// Parents first: categories reference their parent
		$aCategoryIds = [];
		$aPending = $aCategories;
		while ($aPending !== []) {
			$iBefore = count($aPending);
			foreach ($aPending as $iIndex => $r) {
				if ($r['parent_id'] !== null && !isset($aCategoryIds[$r['parent_id']])) {
					continue;
				}
				$sName = $this->Label($r, 'label');
				$iParent = $r['parent_id'] === null ? 0 : $aCategoryIds[$r['parent_id']];
				$aCategoryIds[$r['id']] = $this->Ensure('RiskObjectCategory', 'parent_name', $iParent.'|'.$sName, [
					'name' => $sName, 'parent_id' => $iParent, 'position' => (int)$r['position'],
				]);
				unset($aPending[$iIndex]);
			}
			if (count($aPending) === $iBefore) {
				break; // orphan categories: parent missing from the dump
			}
		}
		foreach ($aObjects as $r) {
			$iAsset = $this->Id('RiskAsset', $r['asset_id']);
			if ($iAsset === 0) {
				continue;
			}
			$this->Ensure('RiskObject', 'uuid', $r['uuid'], [
				'uuid' => $r['uuid'], 'name' => $this->Label($r, 'name'), 'description' => $this->Label($r, 'label'),
				'category_id' => $aCategoryIds[$r['object_category_id']] ?? 0, 'asset_id' => $iAsset,
				'rolftag_id' => $r['rolf_tag_id'] === null ? 0 : $this->RolfTagIdByMonarcId($r['rolf_tag_id']),
				'scope' => $r['scope'] === '2' ? 'global' : 'local', 'mode' => $r['mode'] === '1' ? 'specific' : 'generic',
			]);
		}
		foreach ($aCompositions as $r) {
			$iParent = $this->Id('RiskObject', $r['father_id']);
			$iChild = $this->Id('RiskObject', $r['child_id']);
			if ($iParent === 0 || $iChild === 0) {
				continue;
			}
			$this->Ensure('lnkRiskObjectToRiskObject', 'pair', $iParent.'|'.$iChild, [
				'parent_id' => $iParent, 'child_id' => $iChild, 'position' => (int)$r['position'],
			]);
		}
	}

	private array $aRolfTagsByMonarcId = [];

	private function RolfTagIdByMonarcId(string $sMonarcId): int
	{
		return $this->aRolfTagsByMonarcId[$sMonarcId] ?? 0;
	}

	private function ImportQuestions(array $aQuestions, array $aChoices): void
	{
		$aIds = [];
		foreach ($aQuestions as $r) {
			$sName = $this->Label($r, 'label');
			$aIds[$r['id']] = $this->Ensure('RiskQuestion', 'name', $sName, [
				'name' => $sName, 'type' => $r['type'] === '2' ? 'choice' : 'text', 'multichoice' => $r['multichoice'] === '1',
				'position' => (int)$r['position'],
			]);
		}
		foreach ($aChoices as $r) {
			if (!isset($aIds[$r['question_id']])) {
				continue;
			}
			$sName = $this->Label($r, 'label');
			$this->Ensure('RiskQuestionChoice', 'question_name', $aIds[$r['question_id']].'|'.$sName, [
				'question_id' => $aIds[$r['question_id']], 'name' => $sName, 'position' => (int)$r['position'],
			]);
		}
	}

	private function ImportGuides(array $aGuides, array $aItems): void
	{
		usort($aItems, fn($a, $b) => (int)$a['position'] <=> (int)$b['position']);
		foreach ($aGuides as $r) {
			$sType = self::GUIDE_TYPES[(int)$r['type']] ?? null;
			if ($sType === null) {
				continue;
			}
			$sText = $this->Label($r, 'description');
			foreach ($aItems as $aItem) {
				if ($aItem['guide_id'] === $r['id']) {
					$sText .= "\n- ".$this->Label($aItem, 'description');
				}
			}
			$this->Ensure('RiskGuide', 'type', $sType, ['type' => $sType, 'description' => $sText]);
		}
	}

	public function ImportIso27001(string $sDataFile): void
	{
		$aIso = require $sDataFile;
		$iReferential = $this->Ensure('RiskReferential', 'uuid', $aIso['uuid'], ['uuid' => $aIso['uuid'], 'name' => $aIso['name']]);
		$aCategories = [];
		foreach ($aIso['categories'] as $sTheme => $sName) {
			$aCategories[$sTheme] = $this->Ensure('RiskMeasureCategory', 'ref_name', $iReferential.'|'.$sName, [
				'referential_id' => $iReferential, 'name' => $sName, 'code' => 'A.'.$sTheme,
			]);
		}
		// ISO 27002:2013 controls by code, to inherit their risk links
		$aSourceMeasures = [];
		$iSource = $this->Id('RiskReferential', $aIso['source_referential_uuid']);
		if ($iSource !== 0) {
			$oSet = new DBObjectSet(DBObjectSearch::FromOQL_AllData('SELECT RiskMeasure WHERE referential_id = :ref'), [], ['ref' => $iSource]);
			while ($oMeasure = $oSet->Fetch()) {
				$aSourceMeasures[$oMeasure->Get('code')] = (int)$oMeasure->GetKey();
			}
		}
		$aMappings = [];
		$aAmvLinks = [];
		foreach ($aIso['controls'] as $sCode => [$sTitle, $aOldCodes]) {
			$sUuid = self::Uuid('iso27001-2022:'.$sCode);
			$iMeasure = $this->Ensure('RiskMeasure', 'uuid', $sUuid, [
				'uuid' => $sUuid, 'referential_id' => $iReferential, 'category_id' => $aCategories[strtok($sCode, '.')],
				'code' => 'A.'.$sCode, 'name' => $sTitle,
			]);
			foreach ($aOldCodes as $sOldCode) {
				if (isset($aSourceMeasures[$sOldCode])) {
					$aMappings[] = [$iMeasure, $aSourceMeasures[$sOldCode]];
					$aMappings[] = [$aSourceMeasures[$sOldCode], $iMeasure];
					$aAmvLinks[] = [$iMeasure, $aSourceMeasures[$sOldCode]];
				}
			}
		}
		$this->BulkLinks('lnkRiskMeasureToRiskMeasure', 'measure_id', 'linked_measure_id', $aMappings);
		// Inherit the information risk models of the replaced controls
		$aInherited = [];
		foreach ($aAmvLinks as [$iNew, $iOld]) {
			$oSet = new DBObjectSet(DBObjectSearch::FromOQL_AllData('SELECT lnkRiskMeasureToRiskAMV WHERE measure_id = :m'), [], ['m' => $iOld]);
			$oSet->OptimizeColumnLoad(['lnkRiskMeasureToRiskAMV' => ['amv_id']]);
			while ($oLink = $oSet->Fetch()) {
				$aInherited[] = [$iNew, (int)$oLink->Get('amv_id')];
			}
		}
		$this->BulkLinks('lnkRiskMeasureToRiskAMV', 'measure_id', 'amv_id', $aInherited);
	}

	// ------------------------------------------------------------------ models

	private function ImportModels(array $aData, ?int $iOrgId): void
	{
		$iOrgId = $iOrgId ?: (int)CMDBSource::QueryToScalar('SELECT MIN(id) FROM '.MetaModel::DBGetTable('Organization'));
		if ($iOrgId === 0) {
			return; // no organization yet: analyses will use the built-in defaults
		}
		$aAnrs = array_column($aData['anrs'], null, 'id');
		foreach ($aData['models'] as $aModel) {
			if ($aModel['is_deleted'] === '1' || !isset($aAnrs[$aModel['anr_id']])) {
				continue;
			}
			$aAnr = $aAnrs[$aModel['anr_id']];
			$sName = $this->Label($aModel, 'label');
			if ($this->ModelExists($sName)) {
				continue;
			}
			$aScales = [];
			foreach ($aData['scales'] as $aScale) {
				if ($aScale['anr_id'] === $aModel['anr_id']) {
					$aScales[(int)$aScale['type']] = $aScale;
				}
			}
			if (count($aScales) !== 3) {
				continue;
			}
			$aImpactTypes = array_values(array_filter($aData['scales_impact_types'], fn($r) => $r['anr_id'] === $aModel['anr_id']));
			$aComments = array_values(array_filter($aData['scales_comments'], fn($r) => $r['anr_id'] === $aModel['anr_id']));
			$this->CreateModel($sName, $this->Label($aModel, 'description'), $iOrgId, $aAnr, $aModel, $aScales, $aImpactTypes, $aComments);
		}
	}

	private function ModelExists(string $sName): bool
	{
		$oSet = new DBObjectSet(DBObjectSearch::FromOQL_AllData("SELECT RiskAnalysis WHERE analysis_type = 'model' AND name = :name"), [], ['name' => $sName]);

		return $oSet->CountExceeds(0);
	}

	private function CreateModel(string $sName, string $sDescription, int $iOrgId, array $aAnr, array $aModel, array $aScales, array $aImpactTypes, array $aComments): void
	{
		[$aImpact, $aThreat, $aVuln] = [$aScales[1], $aScales[2], $aScales[3]];
		$oModel = MetaModel::NewObject('RiskAnalysis', [
			'name' => $sName, 'description' => $sDescription, 'org_id' => $iOrgId, 'analysis_type' => 'model',
			'info_threshold_low' => (int)$aAnr['seuil1'], 'info_threshold_high' => (int)$aAnr['seuil2'],
			'op_threshold_low' => (int)$aAnr['seuil_rolf1'], 'op_threshold_high' => (int)$aAnr['seuil_rolf2'],
			'impact_scale_min' => (int)$aImpact['min'], 'impact_scale_max' => (int)$aImpact['max'],
			'threat_scale_min' => (int)$aThreat['min'], 'threat_scale_max' => (int)$aThreat['max'],
			'vulnerability_scale_min' => (int)$aVuln['min'], 'vulnerability_scale_max' => (int)$aVuln['max'],
			'op_likelihood_scale_min' => (int)$aThreat['min'], 'op_likelihood_scale_max' => (int)$aThreat['max'],
			'op_impact_scale_min' => 0, 'op_impact_scale_max' => (int)$aImpact['max'] - (int)$aImpact['min'],
			'show_rolf_brut' => $aModel['show_rolf_brut'] === '1',
		]);
		$oModel->DBInsert();
		$iModel = (int)$oModel->GetKey();
		$this->Count('RiskAnalysis');

		$aTypeIds = [];
		$aTypes = [];
		usort($aImpactTypes, fn($a, $b) => (int)$a['position'] <=> (int)$b['position']);
		foreach ($aImpactTypes as $r) {
			$iType = (int)$r['type'];
			$sCode = Monarc::IMPACT_TYPE_CODES[$iType] ?? 'X'.$r['id'];
			$oType = MetaModel::NewObject('RiskImpactType', [
				'analysis_id' => $iModel, 'code' => $sCode, 'name' => $this->Label($r, 'label'),
				'is_sys' => $r['is_sys'] === '1', 'is_hidden' => $r['is_hidden'] === '1', 'position' => (int)$r['position'],
			]);
			$oType->DBInsertNoReload();
			$aTypeIds[$r['id']] = (int)$oType->GetKey();
			$aTypes[$r['id']] = $r;
		}
		$aScaleTypes = [];
		foreach ($aScales as $iScaleType => $aScale) {
			$aScaleTypes[$aScale['id']] = $iScaleType;
		}
		usort($aComments, fn($a, $b) => (int)$a['val'] <=> (int)$b['val']);
		$aThreatComments = [];
		$aImpactComments = [];
		foreach ($aComments as $r) {
			$iScaleType = $aScaleTypes[$r['scale_id']] ?? 0;
			if ($iScaleType === 0) {
				continue;
			}
			$sComment = $this->Label($r, 'comment');
			MetaModel::NewObject('RiskScaleComment', [
				'analysis_id' => $iModel, 'scale' => Monarc::SCALE_TYPES[$iScaleType],
				'impact_type_id' => $aTypeIds[$r['scale_type_impact_id']] ?? 0, 'value' => (int)$r['val'], 'comment' => $sComment,
			])->DBInsertNoReload();
			if ($iScaleType === 2) {
				$aThreatComments[(int)$r['val']] = $sComment;
			} elseif ($iScaleType === 1 && isset($aTypes[$r['scale_type_impact_id']])) {
				$aImpactComments[$r['scale_type_impact_id']][(int)$r['val']] = $sComment;
			}
		}
		// Operational risk scales derived from the information risk scales (MONARC migration 20210521090000)
		$iMin = (int)$aImpact['min'];
		$iMax = (int)$aImpact['max'];
		foreach ($aImpactTypes as $r) {
			if (in_array((int)$r['type'], [1, 2, 3], true)) {
				continue;
			}
			$oOpType = MetaModel::NewObject('RiskOpImpactType', [
				'analysis_id' => $iModel, 'name' => $this->Label($r, 'label'), 'is_hidden' => $r['is_hidden'] === '1', 'position' => (int)$r['position'],
			]);
			$oOpType->DBInsertNoReload();
			for ($iValue = $iMin; $iValue <= $iMax; $iValue++) {
				MetaModel::NewObject('RiskOpScaleComment', [
					'analysis_id' => $iModel, 'scale' => 'impact', 'op_impact_type_id' => $oOpType->GetKey(),
					'scale_index' => $iValue - $iMin, 'value' => $iValue, 'comment' => $aImpactComments[$r['id']][$iValue] ?? '',
				])->DBInsertNoReload();
			}
		}
		for ($iValue = (int)$aThreat['min']; $iValue <= (int)$aThreat['max']; $iValue++) {
			MetaModel::NewObject('RiskOpScaleComment', [
				'analysis_id' => $iModel, 'scale' => 'likelihood', 'scale_index' => $iValue, 'value' => $iValue,
				'comment' => $aThreatComments[$iValue] ?? '',
			])->DBInsertNoReload();
		}
		foreach (Monarc::SOA_SCALE as $iLevel => [$sLabel, $sColour]) {
			MetaModel::NewObject('RiskSoaScaleComment', [
				'analysis_id' => $iModel, 'level' => $iLevel, 'name' => $sLabel, 'colour' => $sColour,
			])->DBInsertNoReload();
		}
	}

	// ------------------------------------------------------------------ helpers

	/** Creates the object unless one with the same key exists; returns its id. */
	private function Ensure(string $sClass, string $sKey, string $sKeyValue, array $aValues): int
	{
		if (!isset($this->aKeys[$sClass][$sKey])) {
			$this->aKeys[$sClass][$sKey] = $this->LoadKeys($sClass, $sKey);
		}
		if (isset($this->aKeys[$sClass][$sKey][$sKeyValue])) {
			return $this->aKeys[$sClass][$sKey][$sKeyValue];
		}
		foreach ($aValues as $sAttCode => $value) {
			if (is_string($value) && MetaModel::GetAttributeDef($sClass, $sAttCode) instanceof \AttributeString) {
				$aValues[$sAttCode] = mb_substr($value, 0, 255);
			}
		}
		$oObject = MetaModel::NewObject($sClass, $aValues);
		$oObject->DBInsertNoReload();
		$this->Count($sClass);
		return $this->aKeys[$sClass][$sKey][$sKeyValue] = (int)$oObject->GetKey();
	}

	/** @return array<string, int> */
	private function LoadKeys(string $sClass, string $sKey): array
	{
		$aComposite = [
			'ref_name' => ['referential_id', 'name'], 'parent_name' => ['parent_id', 'name'], 'pair' => ['parent_id', 'child_id'],
			'question_name' => ['question_id', 'name'],
		];
		$aAttCodes = $aComposite[$sKey] ?? [$sKey];
		$oSet = new DBObjectSet(DBObjectSearch::FromOQL_AllData("SELECT $sClass"));
		$oSet->OptimizeColumnLoad([$sClass => $aAttCodes]);
		$aResult = [];
		while ($oObject = $oSet->Fetch()) {
			$aParts = array_map(fn($sAttCode) => (string)$oObject->Get($sAttCode), $aAttCodes);
			$aResult[implode('|', $aParts)] = (int)$oObject->GetKey();
		}

		return $aResult;
	}

	/** Id of a KB item from its MONARC uuid (0 when unknown). */
	private function Id(string $sClass, ?string $sUuid): int
	{
		if ($sUuid === null) {
			return 0;
		}
		if (!isset($this->aKeys[$sClass]['uuid'])) {
			$this->aKeys[$sClass]['uuid'] = $this->LoadKeys($sClass, 'uuid');
		}

		return $this->aKeys[$sClass]['uuid'][$sUuid] ?? 0;
	}

	/**
	 * Inserts many link rows at once (tens of thousands for the control mappings): plain SQL, no history.
	 *
	 * @param array<int, array{0:int,1:int}> $aPairs
	 */
	private function BulkLinks(string $sClass, string $sKey1, string $sKey2, array $aPairs): void
	{
		$sTable = MetaModel::DBGetTable($sClass);
		$sCol1 = array_values(MetaModel::GetAttributeDef($sClass, $sKey1)->GetSQLExpressions())[0];
		$sCol2 = array_values(MetaModel::GetAttributeDef($sClass, $sKey2)->GetSQLExpressions())[0];
		$aExisting = [];
		foreach (CMDBSource::QueryToArray("SELECT `$sCol1` AS a, `$sCol2` AS b FROM `$sTable`") as $aRow) {
			$aExisting[$aRow['a'].'|'.$aRow['b']] = true;
		}
		$aValues = [];
		foreach ($aPairs as [$i1, $i2]) {
			$i1 = (int)$i1;
			$i2 = (int)$i2;
			if ($i1 === 0 || $i2 === 0 || isset($aExisting["$i1|$i2"])) {
				continue;
			}
			$aExisting["$i1|$i2"] = true;
			$aValues[] = "($i1,$i2)";
		}
		foreach (array_chunk($aValues, 1000) as $aChunk) {
			CMDBSource::Query("INSERT INTO `$sTable` (`$sCol1`, `$sCol2`) VALUES ".implode(',', $aChunk));
		}
		$this->aStats[$sClass] = ($this->aStats[$sClass] ?? 0) + count($aValues);
	}

	private function Label(array $aRow, string $sPrefix): string
	{
		foreach ([$this->iLanguage, 2, 1, 3, 4] as $iLanguage) {
			$sValue = trim((string)($aRow[$sPrefix.$iLanguage] ?? ''));
			if ($sValue !== '') {
				return $sValue;
			}
		}

		return '';
	}

	private function Count(string $sClass): void
	{
		$this->aStats[$sClass] = ($this->aStats[$sClass] ?? 0) + 1;
	}

	/** Deterministic UUID (same input, same UUID) so that re-imports find the items they created. */
	public static function Uuid(string $sSeed): string
	{
		$sHash = md5($sSeed);

		return sprintf('%s-%s-5%s-a%s-%s', substr($sHash, 0, 8), substr($sHash, 8, 4), substr($sHash, 13, 3), substr($sHash, 17, 3), substr($sHash, 20, 12));
	}
}
