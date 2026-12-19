<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

/**
 * Reads an analysis exported by MONARC (export of an analysis, JSON, MONARC 2.13 and later) into the import format
 * of AnalysisTransfer: the knowledge base items it uses (found by their MONARC identifiers, created when missing),
 * the rows of the analysis, and the links between the knowledge base items it brings. Risk values are recomputed
 * after the import. The file is untrusted: values are type-checked here, then against the data model by the import.
 */
final class MonarcAnalysisReader
{
	private const MAX_DEPTH = 64;

	/** @var array<string, array<int, array>> knowledge base items: class => file id => values */
	private array $aObjects = [];
	/** @var array<string, array<string, int>> */
	private array $aObjectKeys = [];
	/** @var array<string, array<int, array>> rows of the analysis: class => row id => columns */
	private array $aRows = [];
	private int $iNextRow = 0;
	/** @var array<string, array> links between knowledge base items, created with the items they belong to */
	private array $aLinks = [];
	/** @var string[] */
	private array $aWarnings = [];
	/** @var array<int, int> MONARC scale impact type (1 = C ... 8 = P, custom above) => RiskImpactType row */
	private array $aImpactTypes = [];
	/** @var array<int, int> MONARC operational scale type id => RiskOpImpactType row */
	private array $aOpImpactTypes = [];
	/** @var array<int, int> compliance level => RiskSoaScaleComment row */
	private array $aSoaLevels = [];
	/** @var array<int, array<int, bool>> RiskInstance row => non C/I/A impact type rows with a consequence */
	private array $aInstances = [];
	/** @var array<int, array<int, bool>> RiskOperationalRisk row => impact type rows with a value */
	private array $aOpRisks = [];
	private array $aRecommendations = [];
	private array $aRecommendationSets = [];
	private array $aRecommendationLinks = [];
	private array $aMetadataFields = [];
	private array $aThreatEvaluations = [];
	private array $aActors = [];
	private array $aDataCategories = [];
	private array $aRecipients = [];
	private array $aProcessors = [];
	private array $aMembers = [];
	/** @var array<string, array> full data of library objects, information risk models and controls, by uuid */
	private array $aLibrary = [];
	private array $aAmvs = [];
	private array $aMeasures = [];
	private array $aVisited = [];
	private bool $bLikelihoodComments = false;

	public static function Read(array $aData): array
	{
		$oReader = new self();
		$oReader->Index($aData);
		$oReader->KnowledgeBase($aData);
		$aAnalysis = $oReader->Analysis($aData);
		$oReader->Scales($aData, $aAnalysis);
		$oReader->Team($aData);
		$oReader->Statement($aData);
		$aKnowledgeBase = self::A($aData['knowledgeBase'] ?? []);
		foreach (self::A($aKnowledgeBase['recommendationSets'] ?? []) as $aSet) {
			foreach (self::A(self::A($aSet)['recommendations'] ?? []) as $aRecommendation) {
				$oReader->Recommendation(self::A($aRecommendation) + ['recommendationSet' => self::A($aSet)]);
			}
		}
		foreach (self::A($aData['instances'] ?? []) as $aInstance) {
			$oReader->Instance(self::A($aInstance), 0, 0, 0);
		}
		$oReader->CompleteImpacts();
		$oReader->ThreatAssessments($aData);
		$oReader->Method($aData);
		$oReader->Context($aData);
		foreach (self::A($aData['gdprRecords'] ?? []) as $aRecord) {
			$oReader->Record(self::A($aRecord));
		}

		return [
			'analysis' => $aAnalysis, 'objects' => $oReader->aObjects, 'rows' => $oReader->aRows, 'links' => array_values($oReader->aLinks),
			'warnings' => $oReader->aWarnings,
		];
	}

	/** Full data of what the instances may only give by uuid. */
	private function Index(array $aData): void
	{
		$fCategory = function (array $aCategory, ?array $aParent, int $iDepth) use (&$fCategory): void {
			$aSelf = ['label' => $aCategory['label'] ?? '', 'position' => $aCategory['position'] ?? 0, 'parent' => $aParent];
			foreach (self::A($aCategory['objects'] ?? []) as $aObject) {
				$aObject = self::A($aObject);
				if (self::S($aObject['uuid'] ?? '') !== '') {
					$this->aLibrary[self::S($aObject['uuid'])] = $aObject + ['category' => $aSelf];
				}
			}
			if ($iDepth < self::MAX_DEPTH) {
				foreach (self::A($aCategory['children'] ?? []) as $aChild) {
					$fCategory(self::A($aChild), $aSelf, $iDepth + 1);
				}
			}
		};
		foreach (self::A(self::A($aData['library'] ?? [])['categories'] ?? []) as $aCategory) {
			$fCategory(self::A($aCategory), null, 0);
		}
		$aKnowledgeBase = self::A($aData['knowledgeBase'] ?? []);
		foreach (self::A($aKnowledgeBase['informationRisks'] ?? []) as $aAmv) {
			$this->aAmvs[self::S(self::A($aAmv)['uuid'] ?? '')] = self::A($aAmv);
		}
		foreach (self::A($aKnowledgeBase['referentials'] ?? []) as $aReferential) {
			$aReferential = self::A($aReferential);
			foreach (self::A($aReferential['measures'] ?? []) as $aMeasure) {
				$aMeasure = self::A($aMeasure);
				$this->aMeasures[self::S($aMeasure['uuid'] ?? '')] = $aMeasure + ['referential' => array_intersect_key($aReferential, ['uuid' => 1, 'label' => 1])];
			}
		}
		unset($this->aAmvs[''], $this->aMeasures['']);
	}

	/** Knowledge base and library of the file: what the analysis does not use is imported too, as MONARC does. */
	private function KnowledgeBase(array $aData): void
	{
		$aKnowledgeBase = self::A($aData['knowledgeBase'] ?? []);
		foreach (['assets' => 'Asset', 'threats' => 'Threat', 'vulnerabilities' => 'Vulnerability', 'riskSources' => 'RiskSource',
			'rolfTags' => 'RolfTag', 'operationalRisks' => 'RolfRisk'] as $sSection => $sMethod) {
			foreach (self::A($aKnowledgeBase[$sSection] ?? []) as $aItem) {
				$this->$sMethod(self::A($aItem));
			}
		}
		foreach ($this->aMeasures as $aMeasure) {
			$this->Measure($aMeasure);
		}
		foreach ($this->aAmvs as $aAmv) {
			$this->Amv($aAmv, 0, 0, 0);
		}
		foreach ($this->aLibrary as $aObject) {
			$this->LibraryObject($aObject, 0);
		}
	}

	private function Analysis(array $aData): array
	{
		$aMethod = self::A($aData['method'] ?? []);
		$aSteps = self::A($aMethod['steps'] ?? []);
		$aTexts = self::A($aMethod['data'] ?? []);
		$sExported = self::S($aData['exportDatetime'] ?? '');
		$aAnalysis = [
			'name' => trim('MONARC analysis '.substr($sExported, 0, 10)), 'analysis_type' => 'analysis',
			'description' => trim('Imported from MONARC '.self::S($aData['monarc_version'] ?? '').' (export of '.$sExported.')'),
			'context_analysis' => self::S($aTexts['contextAnaRisk'] ?? ''), 'context_management' => self::S($aTexts['contextGestRisk'] ?? ''),
			'threats_synthesis' => self::S($aTexts['synthThreat'] ?? ''), 'assets_synthesis' => self::S($aTexts['synthAct'] ?? ''),
		];
		foreach (['seuil1' => 'info_threshold_low', 'seuil2' => 'info_threshold_high', 'seuilRolf1' => 'op_threshold_low', 'seuilRolf2' => 'op_threshold_high']
			as $sFrom => $sTo) {
			$this->SetInt($aAnalysis, $sTo, self::A($aData['thresholds'] ?? [])[$sFrom] ?? null);
		}
		foreach (['initAnrContext' => 'init_anr_context', 'initEvalContext' => 'init_eval_context', 'initRiskContext' => 'init_risk_context',
			'initDefContext' => 'init_def_context', 'initReassessmentStrategy' => 'init_reassessment_strategy', 'modelSummary' => 'model_summary',
			'evalRisks' => 'eval_risks', 'evalPlanRisks' => 'eval_plan_risks', 'manageRisks' => 'manage_risks',
			'manageReassessmentTriggers' => 'manage_reassessment_triggers'] as $sFrom => $sTo) {
			if (array_key_exists($sFrom, $aSteps)) {
				$aAnalysis[$sTo] = !empty($aSteps[$sFrom]);
			}
		}
		$aReview = self::A($aData['reassessmentReview'] ?? []);
		$aAnalysis['reassessment_last_review_date'] = self::S($aReview['lastReviewDate'] ?? '') ?: null;
		$sFrequency = Monarc::REVIEW_FREQUENCY[self::S($aReview['reviewFrequency'] ?? '')] ?? null;
		if ($sFrequency !== null && $sFrequency !== 'on_trigger') {
			$aAnalysis['reassessment_review_frequency'] = $sFrequency;
		}

		return array_filter($aAnalysis, fn($value) => $value !== null);
	}

	/** Scales, their comments and impact types; MONARC defaults when the file was exported without evaluations. */
	private function Scales(array $aData, array &$aAnalysis): void
	{
		$aScales = self::A($aData['scales'] ?? []);
		foreach (Monarc::SCALE_TYPES as $iType => $sScale) {
			$aScale = self::A($aScales[$iType] ?? []);
			$this->SetInt($aAnalysis, $sScale.'_scale_min', $aScale['min'] ?? null);
			$this->SetInt($aAnalysis, $sScale.'_scale_max', $aScale['max'] ?? null);
			foreach (self::A($aScale['scaleImpactTypes'] ?? []) as $aImpactType) {
				$iImpactType = $this->ImpactType(self::A($aImpactType));
				foreach (self::A(self::A($aImpactType)['scaleComments'] ?? []) as $aComment) {
					$this->ScaleComment('impact', $iImpactType, self::A($aComment));
				}
			}
			foreach (self::A($aScale['scaleComments'] ?? []) as $aComment) {
				$this->ScaleComment($sScale, 0, self::A($aComment));
			}
		}

		$aOpScales = self::A($aData['operationalRiskScales'] ?? []);
		$aImpact = self::A($aOpScales[1] ?? []);
		$aLikelihood = self::A($aOpScales[2] ?? []);
		$this->SetInt($aAnalysis, 'op_impact_scale_min', $aImpact['min'] ?? null);
		$this->SetInt($aAnalysis, 'op_impact_scale_max', $aImpact['max'] ?? null);
		$this->SetInt($aAnalysis, 'op_likelihood_scale_min', $aLikelihood['min'] ?? null);
		$this->SetInt($aAnalysis, 'op_likelihood_scale_max', $aLikelihood['max'] ?? null);
		foreach (self::A($aImpact['operationalRiskScaleTypes'] ?? []) as $iPosition => $aType) {
			$aType = self::A($aType);
			$iRow = $this->Row('RiskOpImpactType', ['name' => self::S($aType['label'] ?? '') ?: 'Impact '.($iPosition + 1),
				'is_hidden' => !empty($aType['isHidden']), 'position' => $iPosition + 1]);
			$this->aOpImpactTypes[self::I($aType['id'] ?? 0, 0)] = $iRow;
			foreach (self::A($aType['operationalRiskScaleComments'] ?? []) as $aComment) {
				$this->OpScaleComment('impact', $iRow, self::A($aComment));
			}
		}
		foreach (self::A($aLikelihood['operationalRiskScaleComments'] ?? []) as $aComment) {
			$this->OpScaleComment('likelihood', 0, self::A($aComment));
		}
		if (!isset($this->aRows['RiskOpImpactType'])) {
			$iMin = $aAnalysis['op_impact_scale_min'] ?? 0;
			$iMax = $aAnalysis['op_impact_scale_max'] ?? 4;
			foreach (array_diff_key(Monarc::DEFAULT_IMPACT_TYPES, array_flip(Monarc::CID_CODES)) as $sName) {
				$iRow = $this->Row('RiskOpImpactType', ['name' => $sName, 'position' => count($this->aRows['RiskOpImpactType'] ?? []) + 1]);
				$this->aOpImpactTypes[-$iRow] = $iRow;
				for ($i = $iMin; $i <= $iMax; $i++) {
					$this->OpScaleComment('impact', $iRow, ['scaleIndex' => $i, 'scaleValue' => $i]);
				}
			}
		}
		if (!$this->bLikelihoodComments) {
			for ($i = $aAnalysis['op_likelihood_scale_min'] ?? 0; $i <= ($aAnalysis['op_likelihood_scale_max'] ?? 4); $i++) {
				$this->OpScaleComment('likelihood', 0, ['scaleIndex' => $i, 'scaleValue' => $i]);
			}
		}

		foreach (self::A($aData['soaScaleComments'] ?? []) as $aLevel) {
			$aLevel = self::A($aLevel);
			$iLevel = self::I($aLevel['scaleIndex'] ?? 0, 0);
			$this->aSoaLevels[$iLevel] = $this->Row('RiskSoaScaleComment', ['level' => $iLevel, 'name' => self::S($aLevel['comment'] ?? '') ?: (string)$iLevel,
				'colour' => self::S($aLevel['colour'] ?? '') ?: '#9e9e9e', 'is_hidden' => !empty($aLevel['isHidden'])]);
		}
		if ($this->aSoaLevels === []) {
			foreach (Monarc::SOA_SCALE as $iLevel => [$sName, $sColour]) {
				$this->aSoaLevels[$iLevel] = $this->Row('RiskSoaScaleComment', ['level' => $iLevel, 'name' => $sName, 'colour' => $sColour]);
			}
		}
		foreach (self::A($aData['anrInstanceMetadataFields'] ?? []) as $aField) {
			$this->MetadataField(self::S(self::A($aField)['label'] ?? ''));
		}
	}

	private function ImpactType(array $aType): int
	{
		$iType = self::I($aType['type'] ?? 0, 0);
		if (isset($this->aImpactTypes[$iType])) {
			return $this->aImpactTypes[$iType];
		}
		$sCode = Monarc::IMPACT_TYPE_CODES[$iType] ?? 'X'.$iType;

		return $this->aImpactTypes[$iType] = $this->Row('RiskImpactType', [
			'code' => $sCode, 'name' => self::S($aType['label'] ?? '') ?: (Monarc::DEFAULT_IMPACT_TYPES[$sCode] ?? $sCode),
			'is_sys' => isset(Monarc::IMPACT_TYPE_CODES[$iType]), 'is_hidden' => !empty($aType['isHidden']), 'position' => count($this->aImpactTypes) + 1,
		]);
	}

	private function ScaleComment(string $sScale, int $iImpactType, array $aComment): void
	{
		$this->Row('RiskScaleComment', ['scale' => $sScale, 'impact_type_id' => $iImpactType,
			'value' => self::I($aComment['scaleValue'] ?? ($aComment['scaleIndex'] ?? 0), 0), 'comment' => self::S($aComment['comment'] ?? '')]);
	}

	private function OpScaleComment(string $sScale, int $iImpactType, array $aComment): void
	{
		if ($sScale === 'likelihood') {
			$this->bLikelihoodComments = true;
		}
		$iIndex = self::I($aComment['scaleIndex'] ?? 0, 0);
		$this->Row('RiskOpScaleComment', ['scale' => $sScale, 'op_impact_type_id' => $iImpactType, 'scale_index' => $iIndex,
			'value' => self::I($aComment['scaleValue'] ?? $iIndex, $iIndex), 'comment' => self::S($aComment['comment'] ?? ''),
			'is_hidden' => !empty($aComment['isHidden'])]);
	}

	private function MetadataField(string $sName): int
	{
		if ($sName === '') {
			return 0;
		}

		return $this->aMetadataFields[$sName] ??= $this->Row('RiskInstanceMetadataField', ['name' => $sName]);
	}

	/** Risk team (MONARC supervisors): iTop persons with the same email. */
	private function Team(array $aData): void
	{
		foreach (self::A($aData['supervisors'] ?? []) as $aMember) {
			$aMember = self::A($aMember);
			$iPerson = $this->Person($aMember);
			if ($iPerson === 0) {
				$this->aWarnings[] = \Dict::Format('RiskMgmt:Import:NoEmail', self::S($aMember['name'] ?? ''));
				continue;
			}
			if (isset($this->aMembers[$iPerson])) {
				continue;
			}
			$aRoles = self::A($aMember['roles'] ?? []);
			$this->aMembers[$iPerson] = $this->Row('lnkRiskAnalysisToPerson', [
				'person_id' => $iPerson, 'role_position' => self::S($aMember['rolePosition'] ?? ''),
				'is_risk_owner' => in_array('risk_owner', $aRoles, true), 'is_residual_approver' => in_array('residual_risk_approver', $aRoles, true),
				'is_active' => !array_key_exists('isActive', $aMember) || !empty($aMember['isActive']),
			]);
		}
	}

	/** Referentials of the analysis and its statement of applicability. */
	private function Statement(array $aData): void
	{
		$aLinked = [];
		foreach (self::A(self::A($aData['knowledgeBase'] ?? [])['referentials'] ?? []) as $aReferential) {
			$iReferential = $this->Referential(self::A($aReferential));
			if ($iReferential > 0 && !isset($aLinked[$iReferential])) {
				$aLinked[$iReferential] = $this->Row('lnkRiskAnalysisToRiskReferential', ['referential_id' => $iReferential]);
			}
		}
		$aDone = [];
		foreach (self::A($aData['soas'] ?? []) as $aSoa) {
			$aSoa = self::A($aSoa);
			$iMeasure = $this->Measure(['uuid' => self::S($aSoa['measureUuid'] ?? '')]);
			if ($iMeasure === 0 || isset($aDone[$iMeasure])) {
				continue;
			}
			$aDone[$iMeasure] = true;
			$this->Row('RiskSoa', [
				'measure_id' => $iMeasure, 'ex' => !empty($aSoa['EX']), 'lr' => !empty($aSoa['LR']), 'co' => !empty($aSoa['CO']), 'br' => !empty($aSoa['BR']),
				'bp' => !empty($aSoa['BP']), 'rra' => !empty($aSoa['RRA']), 'remarks' => self::S($aSoa['remarks'] ?? ''),
				'evidences' => self::S($aSoa['evidences'] ?? ''), 'actions' => self::S($aSoa['actions'] ?? ''),
				'compliance_id' => isset($aSoa['soaScaleCommentIndex']) ? ($this->aSoaLevels[self::I($aSoa['soaScaleCommentIndex'], -1)] ?? 0) : 0,
			]);
		}
	}

	private function Instance(array $aInstance, int $iParent, int $iRoot, int $iDepth): void
	{
		if ($iDepth > self::MAX_DEPTH) {
			$this->aWarnings[] = \Dict::Format('RiskMgmt:Import:TooDeep', self::MAX_DEPTH);

			return;
		}
		$aObject = $this->ObjectData(self::A($aInstance['object'] ?? []));
		$iObject = $this->LibraryObject($aObject, 0);
		$iAsset = $this->Asset(self::A($aInstance['asset'] ?? []) ?: self::A($aObject['asset'] ?? []));
		$aRow = [
			'name' => self::S($aInstance['name'] ?? '') ?: (self::S($aInstance['label'] ?? '') ?: self::S($aObject['name'] ?? '')),
			'object_id' => $iObject, 'asset_id' => $iAsset, 'parent_id' => $iParent, 'root_id' => $iRoot,
			'level' => Monarc::INSTANCE_LEVEL[self::I($aInstance['level'] ?? 0, 0)] ?? ($iParent === 0 ? 'root' : 'leaf'),
			'position' => self::I($aInstance['position'] ?? 0, 0),
		];
		foreach (['confidentiality', 'integrity', 'availability'] as $sCriterion) {
			$aRow[$sCriterion] = self::I($aInstance[$sCriterion] ?? -1, -1);
			$aRow[$sCriterion.'_inherited'] = !array_key_exists('is'.ucfirst($sCriterion).'Inherited', $aInstance)
				|| !empty($aInstance['is'.ucfirst($sCriterion).'Inherited']);
		}
		$iRow = $this->Row('RiskInstance', $aRow);
		$this->aInstances[$iRow] = [];

		foreach (self::A($aInstance['instancesConsequences'] ?? []) as $aConsequence) {
			$aConsequence = self::A($aConsequence);
			$iType = $this->ImpactType(self::A($aConsequence['scaleImpactType'] ?? []));
			if (in_array($this->aRows['RiskImpactType'][$iType]['code'], Monarc::CID_CODES, true) || isset($this->aInstances[$iRow][$iType])) {
				continue;
			}
			$this->aInstances[$iRow][$iType] = true;
			$this->Row('RiskInstanceConsequence', ['instance_id' => $iRow, 'impact_type_id' => $iType, 'is_hidden' => !empty($aConsequence['isHidden']),
				'confidentiality' => self::I($aConsequence['confidentiality'] ?? -1, -1), 'integrity' => self::I($aConsequence['integrity'] ?? -1, -1),
				'availability' => self::I($aConsequence['availability'] ?? -1, -1)]);
		}
		foreach (self::A($aInstance['instanceMetadata'] ?? []) as $aMetadata) {
			$aMetadata = self::A($aMetadata);
			$iField = $this->MetadataField(self::S(self::A($aMetadata['anrInstanceMetadataField'] ?? [])['label'] ?? ''));
			if ($iField > 0) {
				$this->Row('RiskInstanceMetadata', ['instance_id' => $iRow, 'field_id' => $iField, 'value' => self::S($aMetadata['comment'] ?? '')]);
			}
		}
		foreach (self::A($aInstance['instanceRisks'] ?? []) as $aRisk) {
			$this->InformationRisk(self::A($aRisk), $iRow, $iAsset);
		}
		foreach (self::A($aInstance['operationalInstanceRisks'] ?? []) as $aRisk) {
			$this->OperationalRisk(self::A($aRisk), $iRow, $iObject);
		}
		foreach (self::A($aInstance['children'] ?? []) as $aChild) {
			$this->Instance(self::A($aChild), $iRow, $iRoot ?: $iRow, $iDepth + 1);
		}
	}

	private function InformationRisk(array $aRisk, int $iInstance, int $iAsset): void
	{
		$iThreat = $this->Threat(self::A($aRisk['threat'] ?? []));
		$iVulnerability = $this->Vulnerability(self::A($aRisk['vulnerability'] ?? []));
		$aAmv = self::A($aRisk['informationRisk'] ?? []);
		$iRow = $this->Row('RiskInformationRisk', [
			'instance_id' => $iInstance, 'amv_id' => $aAmv === [] ? 0 : $this->Amv($aAmv, $iAsset, $iThreat, $iVulnerability),
			'asset_id' => $iAsset, 'threat_id' => $iThreat, 'vulnerability_id' => $iVulnerability, 'is_specific' => !empty($aRisk['specific']),
			'threat_rate' => self::I($aRisk['threatRate'] ?? -1, -1), 'vulnerability_rate' => self::I($aRisk['vulnerabilityRate'] ?? -1, -1),
			'threat_rate_auto' => !array_key_exists('isThreatRateNotSetOrModifiedExternally', $aRisk) || !empty($aRisk['isThreatRateNotSetOrModifiedExternally']),
			'existing_controls' => self::S($aRisk['comment'] ?? ''),
			'kind_of_measure' => Monarc::KIND_OF_MEASURE[self::I($aRisk['kindOfMeasure'] ?? 5, 5)] ?? 'not_treated',
			'reduction_amount' => max(0, self::I($aRisk['reductionAmount'] ?? 0, 0)),
			'max_risk' => self::I($aRisk['cacheMaxRisk'] ?? -1, -1), 'targeted_risk' => self::I($aRisk['cacheTargetedRisk'] ?? -1, -1),
		] + $this->Review($aRisk));
		foreach (self::A($aRisk['recommendations'] ?? []) as $aRecommendation) {
			$this->RecommendationLink('lnkRiskRecommendationToInformationRisk', $iRow, self::A($aRecommendation));
		}
	}

	private function OperationalRisk(array $aRisk, int $iInstance, int $iObject): void
	{
		$aModel = self::A($aRisk['operationalRisk'] ?? []);
		$iRow = $this->Row('RiskOperationalRisk', [
			'instance_id' => $iInstance, 'object_id' => $iObject, 'rolfrisk_id' => $aModel === [] ? 0 : $this->RolfRisk($aModel),
			'code' => self::S($aRisk['riskCacheCode'] ?? '') ?: self::S($aModel['code'] ?? ''),
			'name' => self::S($aRisk['riskCacheLabel'] ?? '') ?: (self::S($aModel['label'] ?? '') ?: '-'),
			'description' => self::S($aRisk['riskCacheDescription'] ?? '') ?: self::S($aModel['description'] ?? ''),
			'is_specific' => !empty($aRisk['specific']),
			'brut_prob' => self::I($aRisk['brutProb'] ?? -1, -1), 'net_prob' => self::I($aRisk['netProb'] ?? -1, -1),
			'targeted_prob' => self::I($aRisk['targetedProb'] ?? -1, -1), 'brut_risk' => self::I($aRisk['cacheBrutRisk'] ?? -1, -1),
			'net_risk' => self::I($aRisk['cacheNetRisk'] ?? -1, -1), 'targeted_risk' => self::I($aRisk['cacheTargetedRisk'] ?? -1, -1),
			'existing_controls' => self::S($aRisk['comment'] ?? ''), 'mitigation' => self::S($aRisk['mitigation'] ?? ''),
			'kind_of_measure' => Monarc::KIND_OF_MEASURE[self::I($aRisk['kindOfMeasure'] ?? 5, 5)] ?? 'not_treated',
		] + $this->Review($aRisk));
		$this->aOpRisks[$iRow] = [];
		foreach (self::A($aRisk['operationalInstanceRiskScales'] ?? []) as $aValue) {
			$aValue = self::A($aValue);
			$iType = $this->aOpImpactTypes[self::I($aValue['operationalRiskScaleTypeId'] ?? 0, 0)] ?? 0;
			if ($iType === 0 || isset($this->aOpRisks[$iRow][$iType])) {
				continue;
			}
			$this->aOpRisks[$iRow][$iType] = true;
			$this->Row('RiskOperationalRiskImpact', ['oprisk_id' => $iRow, 'op_impact_type_id' => $iType, 'brut_value' => self::I($aValue['brutValue'] ?? -1, -1),
				'net_value' => self::I($aValue['netValue'] ?? -1, -1), 'targeted_value' => self::I($aValue['targetedValue'] ?? -1, -1)]);
		}
		foreach (self::A($aRisk['recommendations'] ?? []) as $aRecommendation) {
			$this->RecommendationLink('lnkRiskRecommendationToOperationalRisk', $iRow, self::A($aRecommendation));
		}
	}

	/** Owner, review and residual risk acceptance of a risk. */
	private function Review(array $aRisk): array
	{
		$sEmail = self::S($aRisk['residualAcceptancePerformedByEmail'] ?? '');

		return [
			'context' => self::S($aRisk['context'] ?? ''), 'risk_source_id' => $this->RiskSource(self::A($aRisk['riskSource'] ?? [])),
			'owner_id' => $this->Person(self::A($aRisk['riskOwnerSupervisor'] ?? [])),
			'last_review_date' => self::S($aRisk['lastReviewDate'] ?? '') ?: null,
			'review_frequency' => Monarc::REVIEW_FREQUENCY[self::S($aRisk['reviewFrequency'] ?? '')] ?? null,
			'residual_use_risk_owner' => !empty($aRisk['residualAcceptanceUseRiskOwner']),
			'residual_approver_id' => $this->Person(self::A($aRisk['residualAcceptanceApproverSupervisor'] ?? [])),
			'residual_decision' => self::S($aRisk['residualRiskDecision'] ?? '') ?: null,
			'residual_decided_at' => self::S($aRisk['residualRiskDecidedAt'] ?? '') ?: null,
			'residual_justification' => self::S($aRisk['residualRiskJustification'] ?? ''),
			'residual_performed_by' => trim(self::S($aRisk['residualAcceptancePerformedByName'] ?? '').($sEmail === '' ? '' : " <$sEmail>")),
			'residual_performed_on_behalf' => !empty($aRisk['residualAcceptancePerformedOnBehalf']),
		];
	}

	/** Every asset has a consequence per impact type, every operational risk a value per impact type. */
	private function CompleteImpacts(): void
	{
		if ($this->aImpactTypes === []) {
			foreach (Monarc::IMPACT_TYPE_CODES as $iType => $sCode) {
				$this->ImpactType(['type' => $iType]);
			}
		}
		foreach ($this->aInstances as $iInstance => $aDone) {
			foreach ($this->aImpactTypes as $iType) {
				if (!isset($aDone[$iType]) && !in_array($this->aRows['RiskImpactType'][$iType]['code'], Monarc::CID_CODES, true)) {
					$this->Row('RiskInstanceConsequence', ['instance_id' => $iInstance, 'impact_type_id' => $iType,
						'is_hidden' => $this->aRows['RiskImpactType'][$iType]['is_hidden']]);
				}
			}
		}
		foreach ($this->aOpRisks as $iRisk => $aDone) {
			foreach (array_unique($this->aOpImpactTypes) as $iType) {
				if (!isset($aDone[$iType])) {
					$this->Row('RiskOperationalRiskImpact', ['oprisk_id' => $iRisk, 'op_impact_type_id' => $iType]);
				}
			}
		}
	}

	/** Probability, trend and comment of the threats (threats assessment). */
	private function ThreatAssessments(array $aData): void
	{
		foreach (self::A(self::A($aData['method'] ?? [])['threats'] ?? []) as $aThreat) {
			$this->Threat(self::A($aThreat));
		}
		foreach ($this->aThreatEvaluations as $iThreat => $aThreat) {
			$iQualification = self::I($aThreat['qualification'] ?? -1, -1);
			$iTrend = self::I($aThreat['trend'] ?? 0, 0);
			$sComment = self::S($aThreat['comment'] ?? '');
			if ($iQualification >= 0 || $iTrend > 0 || $sComment !== '') {
				$this->Row('RiskThreatAssessment', ['threat_id' => $iThreat, 'qualification' => $iQualification,
					'trend' => Monarc::TREND[$iTrend] ?? 'none', 'comment' => $sComment]);
			}
		}
	}

	/** Trends questionnaire and the settings of the deliverables. */
	private function Method(array $aData): void
	{
		$aMethod = self::A($aData['method'] ?? []);
		foreach (self::A($aMethod['deliveries'] ?? []) as $aDelivery) {
			$aDelivery = self::A($aDelivery);
			$sType = Monarc::DELIVERABLE_TYPES[self::I($aDelivery['typedoc'] ?? 0, 0)] ?? null;
			if ($sType === null) {
				continue;
			}
			$this->Row('RiskDeliverable', [
				'doc_type' => $sType, 'name' => self::S($aDelivery['name'] ?? '') ?: 'MONARC '.$sType, 'version' => self::S($aDelivery['version'] ?? '') ?: '1.0',
				'status' => self::I($aDelivery['status'] ?? 0, 0) > 0 ? 'final' : 'draft', 'classification' => self::S($aDelivery['classification'] ?? ''),
				'customer_responsible' => self::S($aDelivery['respCustomer'] ?? ''), 'manager_responsible' => self::S($aDelivery['responsibleManager'] ?? ''),
				'summary' => self::S($aDelivery['summaryEvalRisk'] ?? ''),
			]);
		}
		// Kept as questions of the analysis only: their labels are in the language of the file, the default questions are not
		foreach (self::A($aMethod['questions'] ?? []) as $aQuestion) {
			$aQuestion = self::A($aQuestion);
			$sName = self::S($aQuestion['label'] ?? '');
			if ($sName === '') {
				continue;
			}
			$sResponse = self::S($aQuestion['response'] ?? '');
			$bChoice = self::I($aQuestion['type'] ?? 1, 1) === 2;
			if ($bChoice) {
				$aChoices = [];
				foreach (self::A($aQuestion['questionChoices'] ?? []) as $aChoice) {
					$aChoices[self::I(self::A($aChoice)['id'] ?? 0, 0)] = self::S(self::A($aChoice)['label'] ?? '');
				}
				// MONARC keeps the id of the choice, or a JSON list of ids for multiple choices
				$aIds = json_decode($sResponse, true);
				$aSelected = [];
				foreach (is_array($aIds) ? $aIds : [$aIds] as $id) {
					if (is_numeric($id) && ($aChoices[(int)$id] ?? '') !== '') {
						$aSelected[] = $aChoices[(int)$id];
					}
				}
				$sResponse = implode(', ', $aSelected);
			}
			$this->Row('RiskTrendQuestion', ['name' => $sName, 'type' => $bChoice ? 'choice' : 'text', 'multichoice' => !empty($aQuestion['isMultiChoice']),
				'position' => self::I($aQuestion['position'] ?? 0, 0), 'response' => $sResponse]);
		}
	}

	/** Interviews, interested parties and reassessment triggers. */
	private function Context(array $aData): void
	{
		foreach (self::A($aData['interviews'] ?? []) as $aInterview) {
			$aInterview = self::A($aInterview);
			$sDate = self::S($aInterview['date'] ?? '');
			$bDate = preg_match('/^\d{4}-\d{2}-\d{2}$/', $sDate) === 1;
			$this->Row('RiskInterview', ['date' => $bDate ? $sDate : null, 'service' => self::S($aInterview['service'] ?? ''),
				'content' => ($bDate || $sDate === '' ? '' : $sDate."\n").self::S($aInterview['content'] ?? '')]);
		}
		foreach (self::A($aData['interestedParties'] ?? []) as $aParty) {
			$aParty = self::A($aParty);
			$this->Row('RiskInterestedParty', ['stakeholder' => self::S($aParty['stakeholder'] ?? '') ?: '-',
				'requirement' => self::S($aParty['requirement'] ?? '') ?: '-', 'position' => self::I($aParty['position'] ?? 0, 0)]);
		}
		foreach (self::A($aData['reassessmentTriggers'] ?? []) as $aTrigger) {
			$aTrigger = self::A($aTrigger);
			$this->Row('RiskReassessmentTrigger', ['trigger_type' => self::S($aTrigger['triggerType'] ?? '') ?: '-',
				'description' => self::S($aTrigger['description'] ?? ''), 'monitoring_approach' => self::S($aTrigger['monitoringApproach'] ?? ''),
				'is_active' => !array_key_exists('isActive', $aTrigger) || !empty($aTrigger['isActive']), 'position' => self::I($aTrigger['position'] ?? 0, 0)]);
		}
	}

	/** Record of processing activities (GDPR). */
	private function Record(array $aRecord): void
	{
		$iRecord = $this->Row('RiskRecord', [
			'name' => self::S($aRecord['name'] ?? '') ?: '-', 'purposes' => self::S($aRecord['purposes'] ?? ''),
			'security_measures' => self::S($aRecord['security_measures'] ?? ''), 'controller_id' => $this->Actor(self::A($aRecord['controller'] ?? [])),
			'representative_id' => $this->Actor(self::A($aRecord['representative'] ?? [])),
			'dpo_id' => $this->Actor(self::A($aRecord['data_protection_officer'] ?? [])),
		]);
		foreach (self::A($aRecord['joint_controllers'] ?? []) as $aActor) {
			$iActor = $this->Actor(self::A($aActor));
			if ($iActor > 0) {
				$this->Row('lnkRiskRecordToJointController', ['record_id' => $iRecord, 'actor_id' => $iActor]);
			}
		}
		foreach (self::A($aRecord['personal_data'] ?? []) as $aData) {
			$aData = self::A($aData);
			$iData = $this->Row('RiskRecordPersonalData', [
				'record_id' => $iRecord, 'data_subject' => self::S($aData['data_subject'] ?? ''), 'description' => self::S($aData['description'] ?? ''),
				'retention_period' => self::I($aData['retention_period'] ?? 0, 0),
				'retention_period_mode' => Monarc::RETENTION_MODES[self::S($aData['retention_period_mode'] ?? '')] ?? 'days',
				'retention_period_description' => self::S($aData['retention_period_description'] ?? ''),
			]);
			foreach (self::A($aData['data_categories'] ?? []) as $aCategory) {
				$sName = self::S(self::A($aCategory)['name'] ?? '');
				if ($sName !== '') {
					$this->Row('lnkRiskRecordPersonalDataToCategory', ['personal_data_id' => $iData,
						'category_id' => $this->aDataCategories[$sName] ??= $this->Row('RiskRecordDataCategory', ['name' => $sName])]);
				}
			}
		}
		foreach (self::A($aRecord['recipients'] ?? []) as $aRecipient) {
			$aRecipient = self::A($aRecipient);
			$sName = self::S($aRecipient['name'] ?? '');
			if ($sName === '') {
				continue;
			}
			$sType = self::S($aRecipient['type'] ?? '') === 'external' ? 'external' : 'internal';
			$this->Row('lnkRiskRecordToRecipient', ['record_id' => $iRecord, 'recipient_id' => $this->aRecipients[$sName."\n".$sType] ??= $this->Row(
				'RiskRecordRecipient', ['name' => $sName, 'type' => $sType, 'description' => self::S($aRecipient['description'] ?? '')])]);
		}
		foreach (self::A($aRecord['processors'] ?? []) as $aProcessor) {
			$aProcessor = self::A($aProcessor);
			$sName = self::S($aProcessor['name'] ?? '');
			if ($sName === '') {
				continue;
			}
			$this->Row('lnkRiskRecordToProcessor', ['record_id' => $iRecord, 'processor_id' => $this->aProcessors[$sName] ??= $this->Row('RiskRecordProcessor', [
				'name' => $sName, 'contact' => self::S($aProcessor['contact'] ?? ''), 'activities' => self::S($aProcessor['activities'] ?? ''),
				'security_measures' => self::S($aProcessor['security_measures'] ?? ''),
				'representative_id' => $this->Actor(self::A($aProcessor['representative'] ?? [])),
				'dpo_id' => $this->Actor(self::A($aProcessor['data_protection_officer'] ?? [])),
			])]);
		}
		foreach (self::A($aRecord['international_transfers'] ?? []) as $aTransfer) {
			$aTransfer = self::A($aTransfer);
			$this->Row('RiskRecordInternationalTransfer', ['record_id' => $iRecord, 'organisation' => self::S($aTransfer['organisation'] ?? ''),
				'description' => self::S($aTransfer['description'] ?? ''), 'country' => self::S($aTransfer['country'] ?? ''),
				'documents' => self::S($aTransfer['documents'] ?? '')]);
		}
	}

	private function Actor(array $aActor): int
	{
		$sName = self::S($aActor['name'] ?? '');
		$sContact = self::S($aActor['contact'] ?? '');
		if ($sName === '') {
			return 0;
		}

		return $this->aActors[$sName."\n".$sContact] ??= $this->Row('RiskRecordActor', ['name' => $sName, 'contact' => $sContact]);
	}

	// ------------------------------------------------------------------ recommendations

	private function RecommendationLink(string $sLinkClass, int $iRisk, array $aRecommendation): void
	{
		$iRecommendation = $this->Recommendation($aRecommendation);
		if ($iRecommendation === 0 || isset($this->aRecommendationLinks[$sLinkClass][$iRecommendation][$iRisk])) {
			return;
		}
		$this->aRecommendationLinks[$sLinkClass][$iRecommendation][$iRisk] = true;
		$this->Row($sLinkClass, ['recommendation_id' => $iRecommendation, 'risk_id' => $iRisk, 'comment_after' => self::S($aRecommendation['commentAfter'] ?? '')]);
	}

	private function Recommendation(array $aRecommendation): int
	{
		$sUuid = self::S($aRecommendation['uuid'] ?? '');
		$sCode = self::S($aRecommendation['code'] ?? '');
		$sKey = $sUuid !== '' ? $sUuid : "code\n".$sCode;
		$iPosition = self::I($aRecommendation['position'] ?? 0, 0);
		if (isset($this->aRecommendations[$sKey])) {
			$aRow = &$this->aRows['RiskRecommendation'][$this->aRecommendations[$sKey]];
			$aRow['position'] = max($aRow['position'], $iPosition);

			return $this->aRecommendations[$sKey];
		}
		if ($sCode === '' && self::S($aRecommendation['description'] ?? '') === '') {
			return 0;
		}
		$aSet = self::A($aRecommendation['recommendationSet'] ?? []);
		$sSet = self::S($aSet['uuid'] ?? '') ?: self::S($aSet['label'] ?? '');
		$iSet = $sSet === '' ? 0 : ($this->aRecommendationSets[$sSet] ??= $this->Row('RiskRecommendationSet', [
			'name' => self::S($aSet['label'] ?? '') ?: 'Recommendations', 'uuid' => self::S($aSet['uuid'] ?? '')]));
		// MONARC keeps the responsible as a text: it is kept in the comment
		$sResponsible = self::S($aRecommendation['responsible'] ?? '');
		$sComment = trim(self::S($aRecommendation['comment'] ?? '').($sResponsible === '' ? '' : "\nResponsible: ".$sResponsible));

		return $this->aRecommendations[$sKey] = $this->Row('RiskRecommendation', [
			'code' => $sCode ?: 'REC-'.(count($this->aRecommendations) + 1), 'description' => self::S($aRecommendation['description'] ?? '') ?: $sCode,
			'set_id' => $iSet, 'importance' => Monarc::IMPORTANCE[self::I($aRecommendation['importance'] ?? 2, 2)] ?? 'medium',
			'position' => $iPosition, 'comment' => $sComment, 'due_date' => self::S($aRecommendation['duedate'] ?? '') ?: null,
			'status' => self::I($aRecommendation['status'] ?? 1, 1) === 0 ? 'implemented' : 'active',
			'counter_treated' => self::I($aRecommendation['counterTreated'] ?? 0, 0), 'uuid' => $sUuid,
		]);
	}

	// ------------------------------------------------------------------ knowledge base items

	private function ObjectData(array $aObject): array
	{
		$sUuid = self::S($aObject['uuid'] ?? '');

		return $aObject + ($this->aLibrary[$sUuid] ?? []);
	}

	private function LibraryObject(array $aObject, int $iDepth): int
	{
		$sUuid = self::S($aObject['uuid'] ?? '');
		if ($sUuid === '') {
			return 0;
		}
		$iObject = $this->Obj('RiskObject', $sUuid, self::Filled([
			'uuid' => $sUuid, 'name' => self::S($aObject['name'] ?? '') ?: self::S($aObject['label'] ?? ''), 'description' => self::S($aObject['label'] ?? ''),
			'scope' => isset($aObject['scope']) ? (self::I($aObject['scope'], 1) === 2 ? 'global' : 'local') : null,
			'mode' => isset($aObject['mode']) ? (self::I($aObject['mode'], 0) === 1 ? 'specific' : 'generic') : null,
			'asset_id' => $this->Asset(self::A($aObject['asset'] ?? [])) ?: null,
			'category_id' => $this->Category(self::A($aObject['category'] ?? []), 0) ?: null,
			'rolftag_id' => $this->RolfTag(self::A($aObject['rolfTag'] ?? [])) ?: null,
		]));
		if (isset($this->aVisited[$sUuid]) || $iDepth > self::MAX_DEPTH) {
			return $iObject;
		}
		$this->aVisited[$sUuid] = true;
		foreach (self::A($aObject['children'] ?? []) as $iPosition => $aChild) {
			$iChild = $this->LibraryObject($this->ObjectData(self::A($aChild)), $iDepth + 1);
			if ($iChild > 0) {
				$this->Link('lnkRiskObjectToRiskObject', ['parent_id' => ['RiskObject', $iObject], 'child_id' => ['RiskObject', $iChild],
					'position' => $iPosition + 1], 'parent_id');
			}
		}
		$iTag = (int)($this->aObjects['RiskObject'][$iObject]['rolftag_id'] ?? 0);
		foreach ($iTag > 0 ? self::A(self::A($aObject['rolfTag'] ?? [])['rolfRisks'] ?? []) : [] as $aRisk) {
			$iRisk = $this->RolfRisk(self::A($aRisk));
			if ($iRisk > 0) {
				$this->Link('lnkRiskRolfRiskToRiskRolfTag', ['rolfrisk_id' => ['RiskRolfRisk', $iRisk], 'rolftag_id' => ['RiskRolfTag', $iTag]]);
			}
		}

		return $iObject;
	}

	private function Category(array $aCategory, int $iDepth): int
	{
		$sName = self::S($aCategory['label'] ?? '');
		if ($sName === '' || $iDepth > self::MAX_DEPTH) {
			return 0;
		}
		$iParent = $this->Category(self::A($aCategory['parent'] ?? []), $iDepth + 1);

		return $this->Obj('RiskObjectCategory', $iParent."\n".$sName, self::Filled(['name' => $sName, 'parent_id' => $iParent ?: null,
			'position' => self::I($aCategory['position'] ?? 0, 0)]));
	}

	private function Asset(array $aAsset): int
	{
		$sUuid = self::S($aAsset['uuid'] ?? '');
		if ($sUuid === '') {
			return 0;
		}

		return $this->Obj('RiskAsset', $sUuid, self::Filled([
			'uuid' => $sUuid, 'code' => self::S($aAsset['code'] ?? ''), 'name' => self::S($aAsset['label'] ?? ''),
			'description' => self::S($aAsset['description'] ?? ''),
			'type' => isset($aAsset['type']) ? (self::I($aAsset['type'], 2) === 1 ? 'primary' : 'secondary') : null,
			'status' => isset($aAsset['status']) ? (self::I($aAsset['status'], 1) === 0 ? 'inactive' : 'active') : null,
		]));
	}

	private function Threat(array $aThreat): int
	{
		$sUuid = self::S($aThreat['uuid'] ?? '');
		if ($sUuid === '') {
			return 0;
		}
		$sTheme = self::S(self::A($aThreat['theme'] ?? [])['label'] ?? '');
		$iThreat = $this->Obj('RiskThreat', $sUuid, self::Filled([
			'uuid' => $sUuid, 'code' => self::S($aThreat['code'] ?? ''), 'name' => self::S($aThreat['label'] ?? ''),
			'description' => self::S($aThreat['description'] ?? ''),
			'theme_id' => $sTheme === '' ? null : $this->Obj('RiskTheme', $sTheme, ['name' => $sTheme]),
			'confidentiality' => isset($aThreat['confidentiality']) ? !empty($aThreat['confidentiality']) : null,
			'integrity' => isset($aThreat['integrity']) ? !empty($aThreat['integrity']) : null,
			'availability' => isset($aThreat['availability']) ? !empty($aThreat['availability']) : null,
			'mode' => isset($aThreat['mode']) ? (self::I($aThreat['mode'], 0) === 1 ? 'specific' : 'generic') : null,
			'status' => isset($aThreat['status']) ? (self::I($aThreat['status'], 1) === 0 ? 'inactive' : 'active') : null,
		]));
		if (isset($aThreat['qualification']) || isset($aThreat['trend']) || isset($aThreat['comment'])) {
			$this->aThreatEvaluations[$iThreat] = array_intersect_key($aThreat, ['qualification' => 1, 'trend' => 1, 'comment' => 1])
				+ ($this->aThreatEvaluations[$iThreat] ?? []);
		}

		return $iThreat;
	}

	private function Vulnerability(array $aVulnerability): int
	{
		$sUuid = self::S($aVulnerability['uuid'] ?? '');
		if ($sUuid === '') {
			return 0;
		}

		return $this->Obj('RiskVulnerability', $sUuid, self::Filled([
			'uuid' => $sUuid, 'code' => self::S($aVulnerability['code'] ?? ''), 'name' => self::S($aVulnerability['label'] ?? ''),
			'description' => self::S($aVulnerability['description'] ?? ''),
			'mode' => isset($aVulnerability['mode']) ? (self::I($aVulnerability['mode'], 0) === 1 ? 'specific' : 'generic') : null,
			'status' => isset($aVulnerability['status']) ? (self::I($aVulnerability['status'], 1) === 0 ? 'inactive' : 'active') : null,
		]));
	}

	private function Amv(array $aAmv, int $iAsset, int $iThreat, int $iVulnerability): int
	{
		$sUuid = self::S($aAmv['uuid'] ?? '');
		if ($sUuid === '') {
			return 0;
		}
		$aAmv += $this->aAmvs[$sUuid] ?? [];
		$iAmv = $this->Obj('RiskAMV', $sUuid, self::Filled([
			'uuid' => $sUuid, 'asset_id' => $this->Asset(self::A($aAmv['asset'] ?? [])) ?: $iAsset,
			'threat_id' => $this->Threat(self::A($aAmv['threat'] ?? [])) ?: $iThreat,
			'vulnerability_id' => $this->Vulnerability(self::A($aAmv['vulnerability'] ?? [])) ?: $iVulnerability,
			'status' => isset($aAmv['status']) ? (self::I($aAmv['status'], 1) === 0 ? 'inactive' : 'active') : null,
		]));
		foreach (self::A($aAmv['measures'] ?? []) as $aMeasure) {
			$iMeasure = $this->Measure(self::A($aMeasure));
			if ($iMeasure > 0) {
				$this->Link('lnkRiskMeasureToRiskAMV', ['amv_id' => ['RiskAMV', $iAmv], 'measure_id' => ['RiskMeasure', $iMeasure]]);
			}
		}

		return $iAmv;
	}

	private function RolfTag(array $aTag): int
	{
		$sCode = self::S($aTag['code'] ?? '');

		return $sCode === '' ? 0 : $this->Obj('RiskRolfTag', $sCode, ['code' => $sCode, 'name' => self::S($aTag['label'] ?? '') ?: $sCode]);
	}

	private function RolfRisk(array $aRisk): int
	{
		$sCode = self::S($aRisk['code'] ?? '');
		if ($sCode === '') {
			return 0;
		}
		$iRisk = $this->Obj('RiskRolfRisk', $sCode, self::Filled(['code' => $sCode, 'name' => self::S($aRisk['label'] ?? '') ?: $sCode,
			'description' => self::S($aRisk['description'] ?? '')]));
		foreach (self::A($aRisk['rolfTags'] ?? []) as $aTag) {
			$iTag = $this->RolfTag(self::A($aTag));
			if ($iTag > 0) {
				$this->Link('lnkRiskRolfRiskToRiskRolfTag', ['rolfrisk_id' => ['RiskRolfRisk', $iRisk], 'rolftag_id' => ['RiskRolfTag', $iTag]]);
			}
		}
		foreach (self::A($aRisk['measures'] ?? []) as $aMeasure) {
			$iMeasure = $this->Measure(self::A($aMeasure));
			if ($iMeasure > 0) {
				$this->Link('lnkRiskMeasureToRiskRolfRisk', ['rolfrisk_id' => ['RiskRolfRisk', $iRisk], 'measure_id' => ['RiskMeasure', $iMeasure]]);
			}
		}

		return $iRisk;
	}

	private function Referential(array $aReferential): int
	{
		$sUuid = self::S($aReferential['uuid'] ?? '');

		return $sUuid === '' ? 0 : $this->Obj('RiskReferential', $sUuid, self::Filled(['uuid' => $sUuid, 'name' => self::S($aReferential['label'] ?? '')]));
	}

	private function Measure(array $aMeasure): int
	{
		$sUuid = self::S($aMeasure['uuid'] ?? '');
		if ($sUuid === '') {
			return 0;
		}
		$aMeasure += $this->aMeasures[$sUuid] ?? [];
		$iReferential = $this->Referential(self::A($aMeasure['referential'] ?? []));
		$sCategory = self::S(self::A($aMeasure['category'] ?? [])['label'] ?? '');
		$iMeasure = $this->Obj('RiskMeasure', $sUuid, self::Filled([
			'uuid' => $sUuid, 'code' => self::S($aMeasure['code'] ?? ''), 'name' => self::S($aMeasure['label'] ?? ''), 'referential_id' => $iReferential ?: null,
			'category_id' => ($sCategory === '' || $iReferential === 0) ? null
				: $this->Obj('RiskMeasureCategory', $iReferential."\n".$sCategory, ['name' => $sCategory, 'referential_id' => $iReferential]),
		]));
		foreach (self::A($aMeasure['linkedMeasures'] ?? []) as $aLinked) {
			$sLinked = self::S(self::A($aLinked)['uuid'] ?? '');
			if ($sLinked !== '' && $sLinked !== $sUuid && isset($this->aMeasures[$sLinked])) {
				$this->Link('lnkRiskMeasureToRiskMeasure', ['measure_id' => ['RiskMeasure', $iMeasure],
					'linked_measure_id' => ['RiskMeasure', $this->Obj('RiskMeasure', $sLinked, ['uuid' => $sLinked])]]);
			}
		}

		return $iMeasure;
	}

	private function RiskSource(array $aSource): int
	{
		$sName = self::S($aSource['label'] ?? '');

		return $sName === '' ? 0 : $this->Obj('RiskSource', $sName, ['name' => $sName, 'is_active' => true]);
	}

	/** An iTop person, found by email (persons are never created by an import). */
	private function Person(array $aPerson): int
	{
		$sEmail = self::S($aPerson['email'] ?? '');

		return $sEmail === '' ? 0 : $this->Obj('Person', strtolower($sEmail), ['email' => $sEmail]);
	}

	// ------------------------------------------------------------------ helpers

	/** A knowledge base item, by its identity in the file; data seen later completes the data seen first. */
	private function Obj(string $sClass, string $sKey, array $aValues): int
	{
		if (!isset($this->aObjectKeys[$sClass][$sKey])) {
			$this->aObjectKeys[$sClass][$sKey] = count($this->aObjects[$sClass] ?? []) + 1;
			$this->aObjects[$sClass][$this->aObjectKeys[$sClass][$sKey]] = [];
		}
		$iId = $this->aObjectKeys[$sClass][$sKey];
		$this->aObjects[$sClass][$iId] += $aValues;

		return $iId;
	}

	private function Row(string $sClass, array $aColumns): int
	{
		$iId = ++$this->iNextRow;
		$this->aRows[$sClass][$iId] = $aColumns;

		return $iId;
	}

	/**
	 * Link between knowledge base items, made on import when an item it links was created by the import
	 * (or the owner item, when given: the composition of an existing object is not changed).
	 *
	 * @param array<string, array{0: string, 1: int}|int> $aValues external keys as [class, id in the file]
	 */
	private function Link(string $sClass, array $aValues, string $sOwner = ''): void
	{
		$this->aLinks[$sClass.json_encode($aValues)] = ['class' => $sClass, 'owner' => $sOwner, 'values' => $aValues];
	}

	private function SetInt(array &$aValues, string $sKey, $value): void
	{
		if (is_numeric($value)) {
			$aValues[$sKey] = (int)$value;
		}
	}

	private static function Filled(array $aValues): array
	{
		return array_filter($aValues, fn($value) => $value !== null && $value !== '');
	}

	private static function A($value): array
	{
		return is_array($value) ? $value : [];
	}

	private static function S($value): string
	{
		return is_scalar($value) ? trim((string)$value) : '';
	}

	private static function I($value, int $iDefault): int
	{
		return is_numeric($value) ? (int)$value : $iDefault;
	}
}
