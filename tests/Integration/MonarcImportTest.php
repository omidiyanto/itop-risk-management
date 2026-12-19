<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\AnalysisTransfer;
use ItopRiskManagement\Service\DeliverableBuilder;
use ItopRiskManagement\Service\Monarc;
use ItopRiskManagement\Service\MonarcAnalysisReader;
use ItopRiskManagement\Service\Repo;
use MetaModel;

/**
 * Import of an analysis exported by MONARC (format of zm-client AnrExportService): common knowledge base items are
 * found by their uuid, the custom ones are created with their links, and every part of the analysis is kept.
 */
class MonarcImportTest extends ItopTestCase
{
	private string $sTag;
	private array $aUuid = [];

	protected function setUp(): void
	{
		$this->sTag = uniqid();
		foreach (['threat', 'vulnerability', 'amv', 'referential', 'measure', 'object', 'component', 'set', 'r1', 'r2'] as $sName) {
			$this->aUuid[$sName] = Monarc::Uuid();
		}
	}

	/** Imported analyses, then the knowledge base items the imports created (their links go with them). */
	protected function tearDown(): void
	{
		foreach (Repo::Find('SELECT RiskAnalysis WHERE org_id = :o', ['o' => static::$iOrgId]) as $oAnalysis) {
			$oAnalysis->DBDelete();
		}
		$sTag = $this->sTag;
		foreach ([
			'RiskObject' => ['uuid', [$this->aUuid['object'], $this->aUuid['component']]], 'RiskAMV' => ['uuid', [$this->aUuid['amv']]],
			'RiskRolfRisk' => ['code', ["TST-OP-$sTag"]], 'RiskRolfTag' => ['code', ["TST-TAG-$sTag"]], 'RiskMeasure' => ['uuid', [$this->aUuid['measure']]],
			'RiskMeasureCategory' => ['name', ["TST physical $sTag"]], 'RiskReferential' => ['uuid', [$this->aUuid['referential']]],
			'RiskThreat' => ['uuid', [$this->aUuid['threat']]], 'RiskVulnerability' => ['uuid', [$this->aUuid['vulnerability']]],
			'RiskTheme' => ['name', ["TST theme $sTag"]], 'RiskObjectCategory' => ['name', ["TST category $sTag"]], 'RiskSource' => ['name', ["TST source $sTag"]],
		] as $sClass => [$sAttCode, $aValues]) {
			foreach ($aValues as $sValue) {
				foreach (Repo::Find("SELECT $sClass WHERE $sAttCode = :v", ['v' => $sValue]) as $oObject) {
					$oObject->DBDelete();
				}
			}
		}
	}

	/** A local information risk model whose threat affects confidentiality: the "common knowledge base" of the file. */
	private static function CommonAmv(): array
	{
		$oAmv = Repo::FindOne("SELECT RiskAMV AS a JOIN RiskThreat AS t ON a.threat_id = t.id WHERE t.confidentiality = 1 AND a.uuid != ''");
		$oAsset = Repo::Get('RiskAsset', $oAmv->Get('asset_id'));
		$oThreat = Repo::Get('RiskThreat', $oAmv->Get('threat_id'));
		$oVulnerability = Repo::Get('RiskVulnerability', $oAmv->Get('vulnerability_id'));
		$aAsset = ['uuid' => $oAsset->Get('uuid'), 'code' => $oAsset->Get('code'), 'label' => $oAsset->Get('name'), 'description' => '',
			'type' => $oAsset->Get('type') === 'primary' ? 1 : 2, 'status' => 1];
		$aThreat = ['uuid' => $oThreat->Get('uuid'), 'label' => $oThreat->Get('name'), 'description' => '', 'theme' => null, 'status' => 1, 'mode' => 0,
			'code' => $oThreat->Get('code'), 'confidentiality' => 1, 'integrity' => (int)$oThreat->Get('integrity'),
			'availability' => (int)$oThreat->Get('availability'), 'trend' => 2, 'comment' => 'Observed twice', 'qualification' => 3];
		$aVulnerability = ['uuid' => $oVulnerability->Get('uuid'), 'code' => $oVulnerability->Get('code'), 'label' => $oVulnerability->Get('name'),
			'description' => '', 'status' => 1, 'mode' => 0];

		return [$oAmv, $aAsset, $aThreat, $aVulnerability];
	}

	private function Export(string $sEmail): array
	{
		[$oAmv, $aAsset, $aThreat, $aVulnerability] = self::CommonAmv();
		$sTag = $this->sTag;
		$u = $this->aUuid;
		$aThreatNew = ['uuid' => $u['threat'], 'code' => "TST-T-$sTag", 'label' => "TST drone $sTag", 'description' => 'Camera drone',
			'theme' => ['id' => 99, 'label' => "TST theme $sTag"], 'status' => 1, 'mode' => 0, 'confidentiality' => 1, 'integrity' => 0, 'availability' => 0,
			'trend' => 0, 'comment' => '', 'qualification' => -1];
		$aVulnerabilityNew = ['uuid' => $u['vulnerability'], 'code' => "TST-V-$sTag", 'label' => "TST windows $sTag", 'description' => '', 'status' => 1, 'mode' => 0];
		$aReferential = ['uuid' => $u['referential'], 'label' => "TST referential $sTag"];
		$aMeasure = ['uuid' => $u['measure'], 'code' => 'TST.1', 'label' => 'Badge access', 'referential' => $aReferential,
			'category' => ['label' => "TST physical $sTag"], 'linkedMeasures' => []];
		$aTag = ['id' => 7, 'code' => "TST-TAG-$sTag", 'label' => 'Rooms'];
		$aOpRisk = ['id' => 8, 'code' => "TST-OP-$sTag", 'label' => 'Unauthorised entry', 'description' => 'Someone enters',
			'rolfTags' => [['code' => $aTag['code'], 'label' => $aTag['label']]], 'measures' => [['uuid' => $u['measure']]]];
		$aComponent = ['uuid' => $u['component'], 'name' => "TST rack $sTag", 'label' => '', 'mode' => 0, 'scope' => 1, 'asset' => $aAsset,
			'rolfTag' => null, 'children' => []];
		$aObject = ['uuid' => $u['object'], 'name' => "TST server room $sTag", 'label' => 'Room', 'mode' => 0, 'scope' => 1, 'asset' => $aAsset,
			'rolfTag' => $aTag + ['rolfRisks' => [$aOpRisk]], 'children' => [$aComponent]];
		$aSet = ['uuid' => $u['set'], 'label' => 'Imported set'];
		$aR1 = ['uuid' => $u['r1'], 'code' => 'R1', 'description' => 'Install badge readers', 'importance' => 3, 'comment' => 'Budget 2027',
			'status' => 1, 'responsible' => 'Facilities', 'duedate' => '2027-03-31', 'counterTreated' => 0, 'position' => 1];
		$aOwner = ['name' => 'Test Owner', 'email' => $sEmail];
		$aCid = fn(int $iType, string $sLabel) => ['id' => 10 + $iType, 'type' => $iType, 'label' => $sLabel, 'isSys' => $iType <= 8, 'isHidden' => $iType > 8,
			'scaleComments' => $iType === 4 ? [['scaleIndex' => 3, 'scaleValue' => 3, 'comment' => 'National press']] : []];

		return [
			'type' => 'anr', 'monarc_version' => '2.14.3', 'exportDatetime' => '2026-11-02 10:00:00', 'withEval' => true, 'withControls' => true,
			'withRecommendations' => true, 'withMethodSteps' => true, 'withInterviews' => true, 'withSoas' => true, 'withRecords' => true,
			'withLibrary' => true, 'withKnowledgeBase' => true, 'languageCode' => 'en', 'languageIndex' => 2,
			'knowledgeBase' => [
				'assets' => [$aAsset], 'threats' => [$aThreat, $aThreatNew], 'vulnerabilities' => [$aVulnerability, $aVulnerabilityNew],
				'riskSources' => [['id' => 1, 'label' => "TST source $sTag", 'isDefault' => false, 'isActive' => true]],
				'referentials' => [$aReferential + ['measures' => [$aMeasure]]],
				'informationRisks' => [
					['uuid' => $oAmv->Get('uuid'), 'asset' => $aAsset, 'threat' => $aThreat, 'vulnerability' => $aVulnerability, 'measures' => [], 'status' => 1],
					['uuid' => $u['amv'], 'asset' => $aAsset, 'threat' => $aThreatNew, 'vulnerability' => $aVulnerabilityNew,
						'measures' => [['uuid' => $u['measure']]], 'status' => 1],
				],
				'rolfTags' => [$aTag], 'operationalRisks' => [$aOpRisk],
				'recommendationSets' => [$aSet + ['recommendations' => [$aR1,
					['uuid' => $u['r2'], 'code' => 'R2', 'description' => 'Not used yet', 'importance' => 1, 'status' => 1, 'position' => 0]]]],
			],
			'library' => ['categories' => [['label' => "TST category $sTag", 'position' => 1, 'isRoot' => true, 'children' => [],
				'objects' => [$aObject, $aComponent]]]],
			'supervisors' => [
				$aOwner + ['roles' => ['risk_owner', 'residual_risk_approver'], 'rolePosition' => 'CISO', 'isActive' => true],
				['name' => 'No Email', 'email' => '', 'roles' => ['risk_owner'], 'rolePosition' => '', 'isActive' => true],
			],
			'instances' => [[
				'name' => 'TST server room', 'label' => '', 'level' => 1, 'position' => 1,
				'confidentiality' => 3, 'integrity' => 2, 'availability' => 1,
				'isConfidentialityInherited' => false, 'isIntegrityInherited' => false, 'isAvailabilityInherited' => false,
				'asset' => $aAsset, 'object' => ['uuid' => $u['object']],
				'instanceMetadata' => [['anrInstanceMetadataField' => ['label' => 'Location'], 'comment' => 'Building A']],
				'instancesConsequences' => [
					['id' => 1, 'confidentiality' => 3, 'integrity' => 2, 'availability' => 1, 'isHidden' => false, 'scaleImpactType' => $aCid(4, 'Reputation')],
					['id' => 2, 'confidentiality' => 4, 'integrity' => 4, 'availability' => 4, 'isHidden' => false, 'scaleImpactType' => $aCid(1, 'Confidentiality')],
				],
				'instanceRisks' => [
					[
						'id' => 1, 'informationRisk' => ['uuid' => $oAmv->Get('uuid')], 'riskSource' => ['id' => 1, 'label' => "TST source $sTag"],
						'threat' => $aThreat, 'vulnerability' => $aVulnerability, 'specific' => 0, 'isThreatRateNotSetOrModifiedExternally' => false,
						'threatRate' => 3, 'vulnerabilityRate' => 2, 'kindOfMeasure' => 1, 'reductionAmount' => 1, 'comment' => 'Badge reader',
						'commentAfter' => '', 'cacheMaxRisk' => 99, 'cacheTargetedRisk' => 99, 'context' => 'Night shift', 'riskOwner' => 'Test Owner',
						'riskOwnerSupervisor' => $aOwner, 'lastReviewDate' => '2026-10-01', 'reviewFrequency' => 'Quarterly',
						'residualRiskDecision' => 'accepted', 'residualRiskDecidedAt' => '2026-10-15', 'residualAcceptanceUseRiskOwner' => true,
						'residualAcceptanceApproverSupervisor' => null, 'residualAcceptancePerformedByName' => 'Test Owner',
						'residualAcceptancePerformedByEmail' => $sEmail, 'residualAcceptancePerformedOnBehalf' => false,
						'residualRiskJustification' => 'Within appetite',
						'recommendations' => [$aR1 + ['recommendationSet' => $aSet, 'commentAfter' => 'Badge and CCTV']],
					],
					[
						'id' => 2, 'informationRisk' => ['uuid' => $u['amv']], 'riskSource' => null, 'threat' => ['uuid' => $u['threat']],
						'vulnerability' => ['uuid' => $u['vulnerability']], 'specific' => 0, 'isThreatRateNotSetOrModifiedExternally' => true,
						'threatRate' => -1, 'vulnerabilityRate' => -1, 'kindOfMeasure' => 5, 'reductionAmount' => 0, 'comment' => '',
						'recommendations' => [],
					],
				],
				'operationalInstanceRisks' => [[
					'id' => 3, 'operationalRisk' => ['id' => 8, 'code' => $aOpRisk['code']], 'riskCacheCode' => $aOpRisk['code'],
					'riskCacheLabel' => 'Unauthorised entry', 'riskCacheDescription' => '', 'brutProb' => 2, 'netProb' => 1, 'targetedProb' => -1,
					'cacheBrutRisk' => 0, 'cacheNetRisk' => 0, 'cacheTargetedRisk' => -1, 'kindOfMeasure' => 1, 'comment' => 'Guards', 'mitigation' => '',
					'specific' => 0, 'context' => '', 'riskOwnerSupervisor' => null,
					'operationalInstanceRiskScales' => [
						101 => ['operationalRiskScaleTypeId' => 101, 'brutValue' => 3, 'netValue' => 2, 'targetedValue' => -1],
						102 => ['operationalRiskScaleTypeId' => 102, 'brutValue' => -1, 'netValue' => -1, 'targetedValue' => -1],
					],
					'recommendations' => [$aR1 + ['recommendationSet' => $aSet, 'commentAfter' => '']],
				]],
				'children' => [[
					'name' => 'TST rack', 'level' => 2, 'position' => 1, 'confidentiality' => 3, 'integrity' => 2, 'availability' => 1,
					'isConfidentialityInherited' => true, 'isIntegrityInherited' => true, 'isAvailabilityInherited' => true,
					'asset' => $aAsset, 'object' => ['uuid' => $u['component']], 'instanceMetadata' => [], 'instancesConsequences' => [],
					'instanceRisks' => [], 'operationalInstanceRisks' => [], 'children' => [],
				]],
			]],
			'anrInstanceMetadataFields' => [['label' => 'Location', 'isDeletable' => true]],
			'scales' => [
				1 => ['min' => 0, 'max' => 4, 'type' => 1, 'scaleComments' => [], 'scaleImpactTypes' => [
					$aCid(1, 'Confidentiality'), $aCid(2, 'Integrity'), $aCid(3, 'Availability'), $aCid(4, 'Reputation'), $aCid(9, 'Environment'),
				]],
				2 => ['min' => 0, 'max' => 4, 'type' => 2, 'scaleImpactTypes' => [], 'scaleComments' => [['scaleIndex' => 4, 'scaleValue' => 4, 'comment' => 'Daily']]],
				3 => ['min' => 0, 'max' => 3, 'type' => 3, 'scaleImpactTypes' => [], 'scaleComments' => []],
			],
			'operationalRiskScales' => [
				1 => ['min' => 0, 'max' => 4, 'type' => 1, 'operationalRiskScaleComments' => [], 'operationalRiskScaleTypes' => [
					['id' => 101, 'label' => 'Reputation', 'isHidden' => false,
						'operationalRiskScaleComments' => [['id' => 1, 'scaleIndex' => 3, 'scaleValue' => 3, 'isHidden' => false, 'comment' => 'Press']]],
					['id' => 102, 'label' => 'Financial', 'isHidden' => false, 'operationalRiskScaleComments' => []],
				]],
				2 => ['min' => 0, 'max' => 4, 'type' => 2, 'operationalRiskScaleTypes' => [],
					'operationalRiskScaleComments' => [['id' => 9, 'scaleIndex' => 2, 'scaleValue' => 2, 'isHidden' => false, 'comment' => 'Yearly']]],
			],
			'soaScaleComments' => [
				['scaleIndex' => 0, 'isHidden' => false, 'colour' => '#FFFFFF', 'comment' => 'None'],
				['scaleIndex' => 1, 'isHidden' => false, 'colour' => '#FD661F', 'comment' => 'Started'],
				['scaleIndex' => 2, 'isHidden' => false, 'colour' => '#D6F107', 'comment' => 'Done'],
			],
			'soas' => [['remarks' => 'Badges everywhere', 'evidences' => 'Audit 2026', 'actions' => '', 'EX' => 0, 'LR' => 1, 'CO' => 0, 'BR' => 1,
				'BP' => 0, 'RRA' => 1, 'soaScaleCommentIndex' => 2, 'measureUuid' => $u['measure']]],
			'method' => [
				'steps' => ['initAnrContext' => 1, 'initEvalContext' => 1, 'initRiskContext' => 0, 'initDefContext' => 1, 'modelImpacts' => 1,
					'modelSummary' => 1, 'evalRisks' => 1, 'evalPlanRisks' => 0, 'manageRisks' => 0],
				'data' => ['contextAnaRisk' => 'Context A', 'contextGestRisk' => 'Context B', 'synthThreat' => 'Threat synthesis', 'synthAct' => 'Asset synthesis'],
				'deliveries' => [1 => ['id' => 1, 'typedoc' => 1, 'name' => 'Context validation', 'status' => 1, 'version' => '1.1',
					'classification' => 'Internal', 'respCustomer' => 'CEO', 'responsibleManager' => 'CISO', 'summaryEvalRisk' => 'Summary']],
				'questions' => [
					1 => ['id' => 1, 'mode' => 0, 'isMultiChoice' => false, 'label' => 'Is the organisation exposed?', 'response' => 'Yes, a lot',
						'type' => 1, 'position' => 1, 'questionChoices' => []],
					2 => ['id' => 2, 'mode' => 0, 'isMultiChoice' => true, 'label' => 'Which sectors?', 'response' => '[5,7]', 'type' => 2, 'position' => 2,
						'questionChoices' => [['id' => 5, 'label' => 'Health', 'position' => 1], ['id' => 6, 'label' => 'Finance', 'position' => 2],
							['id' => 7, 'label' => 'Energy', 'position' => 3]]],
				],
				'threats' => [],
			],
			'thresholds' => ['seuil1' => 20, 'seuil2' => 40, 'seuilRolf1' => 5, 'seuilRolf2' => 10],
			'interviews' => [['id' => 1, 'date' => '2026-09-01', 'service' => 'IT', 'content' => 'Backups'],
				['id' => 2, 'date' => 'Early September', 'service' => 'HR', 'content' => 'Joiners']],
			'interestedParties' => [['stakeholder' => 'Regulator', 'requirement' => 'GDPR', 'position' => 1]],
			'reassessmentTriggers' => [['triggerType' => 'Incident', 'description' => 'Major incident', 'monitoringApproach' => 'Incident review',
				'isActive' => true, 'position' => 1]],
			'reassessmentReview' => ['lastReviewDate' => '2026-11-01', 'reviewFrequency' => 'Annually'],
			'gdprRecords' => [[
				'name' => 'Payroll', 'purposes' => 'Pay employees', 'security_measures' => 'Encryption',
				'controller' => ['name' => 'ACME', 'contact' => 'dpo@acme.test'], 'representative' => null,
				'data_protection_officer' => ['name' => 'Jane DPO', 'contact' => 'jane@acme.test'],
				'joint_controllers' => [['name' => 'Parent Co', 'contact' => 'legal@parent.test']],
				'personal_data' => [['data_subject' => 'Employees', 'data_categories' => [['name' => 'Bank details'], ['name' => 'Salary']],
					'description' => 'Payslips', 'retention_period' => 10, 'retention_period_mode' => 'year(s)', 'retention_period_description' => 'Legal']],
				'recipients' => [['name' => 'Bank', 'type' => 'external', 'description' => 'Transfers']],
				'processors' => [['name' => 'PayCo', 'contact' => 'support@payco.test', 'activities' => 'Payroll', 'security_measures' => 'ISO 27001',
					'representative' => null, 'data_protection_officer' => null]],
				'international_transfers' => [['organisation' => 'PayCo US', 'description' => 'Support', 'country' => 'US', 'documents' => 'SCC']],
			]],
		];
	}

	private function Person(): string
	{
		$sEmail = 'owner-'.$this->sTag.'@example.org';
		self::Create('Person', ['name' => 'Owner', 'first_name' => 'Test', 'org_id' => static::$iOrgId, 'email' => $sEmail]);

		return $sEmail;
	}

	public function testEveryColumnTheReaderWritesExists(): void
	{
		$aRead = MonarcAnalysisReader::Read($this->Export('x@example.org'));
		foreach (array_keys($aRead['analysis']) as $sAttCode) {
			$this->assertTrue(MetaModel::IsValidAttCode('RiskAnalysis', $sAttCode), "RiskAnalysis.$sAttCode");
		}
		foreach (['rows', 'objects'] as $sPart) {
			foreach ($aRead[$sPart] as $sClass => $aItems) {
				foreach ($aItems as $aValues) {
					foreach (array_keys($aValues) as $sAttCode) {
						$this->assertTrue(MetaModel::IsValidAttCode($sClass, $sAttCode), "$sPart: $sClass.$sAttCode");
					}
				}
			}
		}
		foreach ($aRead['links'] as $aLink) {
			foreach (array_keys($aLink['values']) as $sAttCode) {
				$this->assertTrue(MetaModel::IsValidAttCode($aLink['class'], $sAttCode), "{$aLink['class']}.$sAttCode");
			}
		}
	}

	public function testImportKeepsTheWholeAnalysis(): void
	{
		$sEmail = $this->Person();
		[$oAmv] = self::CommonAmv();
		$iAmvLinks = $oAmv->Get('measures_list')->Count();
		[$oAnalysis, $aWarnings] = AnalysisTransfer::Import(json_encode($this->Export($sEmail)), '', static::$iOrgId, 'From MONARC');
		$aParams = ['a' => $oAnalysis->GetKey()];
		$fOne = fn(string $sOql, array $aMore = []) => Repo::FindOne($sOql, $aParams + $aMore);
		$fCount = fn(string $sClass) => Repo::Count("SELECT $sClass WHERE analysis_id = :a", $aParams);

		$sWarnings = implode("\n", $aWarnings);
		$this->assertStringContainsString('No Email', $sWarnings);
		$this->assertStringNotContainsString('skipped', $sWarnings);
		$this->assertStringNotContainsString('Could not', $sWarnings);
		$this->assertStringNotContainsString('Not found', $sWarnings);

		// Settings of the analysis
		$this->assertSame('From MONARC', $oAnalysis->Get('name'));
		foreach (['info_threshold_low' => 20, 'info_threshold_high' => 40, 'op_threshold_low' => 5, 'op_threshold_high' => 10, 'impact_scale_max' => 4,
			'threat_scale_max' => 4, 'vulnerability_scale_max' => 3] as $sAttCode => $iValue) {
			$this->assertSame($iValue, (int)$oAnalysis->Get($sAttCode), $sAttCode);
		}
		$this->assertSame('Context A', $oAnalysis->Get('context_analysis'));
		$this->assertSame('Asset synthesis', $oAnalysis->Get('assets_synthesis'));
		$this->assertSame('annually', $oAnalysis->Get('reassessment_review_frequency'));
		$this->assertSame('yes', $oAnalysis->Get('init_anr_context') ? 'yes' : 'no');
		$this->assertSame('no', $oAnalysis->Get('init_risk_context') ? 'yes' : 'no');
		$this->assertSame(5, $fCount('RiskImpactType'), 'C, I, A, R and the custom type');
		$this->assertNotNull($fOne("SELECT RiskImpactType WHERE analysis_id = :a AND code = 'X9' AND is_hidden = 1"));
		$this->assertNotNull($fOne("SELECT RiskScaleComment AS c JOIN RiskImpactType AS t ON c.impact_type_id = t.id WHERE c.analysis_id = :a AND t.code = 'R' AND c.value = 3 AND c.comment = 'National press'"));
		$this->assertNotNull($fOne("SELECT RiskScaleComment WHERE analysis_id = :a AND scale = 'threat' AND value = 4 AND comment = 'Daily'"));
		$this->assertSame(2, $fCount('RiskOpImpactType'));
		$this->assertNotNull($fOne("SELECT RiskOpScaleComment WHERE analysis_id = :a AND scale = 'likelihood' AND scale_index = 2 AND comment = 'Yearly'"));

		// Assets: impacts come from the consequences (not from the C/I/A ones, as in MONARC), the component inherits them
		$oRoot = $fOne("SELECT RiskInstance WHERE analysis_id = :a AND parent_id = 0");
		$this->assertSame([3, 2, 1], [(int)$oRoot->Get('confidentiality'), (int)$oRoot->Get('integrity'), (int)$oRoot->Get('availability')]);
		$oChild = $fOne('SELECT RiskInstance WHERE analysis_id = :a AND parent_id = :p', ['p' => $oRoot->GetKey()]);
		$this->assertSame(3, (int)$oChild->Get('confidentiality'));
		$this->assertTrue((bool)$oChild->Get('confidentiality_inherited'));
		$this->assertSame('TST rack', $oChild->Get('name'));
		$this->assertSame(4, $fCount('RiskInstanceConsequence'), 'R and the custom type on both assets');
		$this->assertNotNull($fOne("SELECT RiskInstanceMetadata AS m JOIN RiskInstanceMetadataField AS f ON m.field_id = f.id WHERE m.analysis_id = :a AND f.name = 'Location' AND m.value = 'Building A'"));

		// Information risks, recomputed with the scales of the file
		$this->assertSame(2, $fCount('RiskInformationRisk'));
		$oRisk = $fOne('SELECT RiskInformationRisk WHERE analysis_id = :a AND amv_id = :amv', ['amv' => $oAmv->GetKey()]);
		$this->assertSame(18, (int)$oRisk->Get('max_risk'), '3 × 3 × 2');
		$this->assertSame(9, (int)$oRisk->Get('targeted_risk'), '3 × 3 × (2 - 1)');
		$this->assertSame('low', $oRisk->Get('current_level'), 'thresholds of the file');
		$this->assertSame('reduction', $oRisk->Get('kind_of_measure'));
		$this->assertSame('Badge reader', $oRisk->Get('existing_controls'));
		$this->assertSame('Night shift', $oRisk->Get('context'));
		$this->assertSame("TST source $this->sTag", $oRisk->Get('risk_source_id_friendlyname'));
		$this->assertSame($sEmail, Repo::Get('Person', $oRisk->Get('owner_id'))->Get('email'));
		$this->assertSame('quarterly', $oRisk->Get('review_frequency'));
		$this->assertSame('accepted', $oRisk->Get('residual_decision'));
		$this->assertSame("Test Owner <$sEmail>", $oRisk->Get('residual_performed_by'));
		$oCustom = $fOne('SELECT RiskInformationRisk WHERE analysis_id = :a AND amv_id != :amv', ['amv' => $oAmv->GetKey()]);
		$oNewAmv = Repo::Get('RiskAMV', $oCustom->Get('amv_id'));
		$this->assertSame($this->aUuid['amv'], $oNewAmv->Get('uuid'), 'custom risk model created');
		$this->assertSame('TST.1', $oNewAmv->Get('measures_list')->Fetch()->Get('measure_code'), 'with its controls');
		$this->assertSame("TST theme $this->sTag", Repo::Get('RiskThreat', $oCustom->Get('threat_id'))->Get('theme_name'));
		$this->assertSame($iAmvLinks, self::Reload($oAmv)->Get('measures_list')->Count(), 'common items are not changed');

		// Library: custom objects with their composition and operational risk tag
		$oObject = Repo::FindOne('SELECT RiskObject WHERE uuid = :u', ['u' => $this->aUuid['object']]);
		$this->assertSame("TST category $this->sTag", $oObject->Get('category_name'));
		$this->assertSame(1, $oObject->Get('children_list')->Count());
		$oRolfRisk = Repo::FindOne('SELECT RiskRolfRisk WHERE code = :c', ['c' => "TST-OP-$this->sTag"]);
		$this->assertSame(1, $oRolfRisk->Get('rolftags_list')->Count());
		$this->assertSame(1, $oRolfRisk->Get('measures_list')->Count());

		// Operational risk
		$oOpRisk = $fOne('SELECT RiskOperationalRisk WHERE analysis_id = :a');
		$this->assertSame([6, 2], [(int)$oOpRisk->Get('brut_risk'), (int)$oOpRisk->Get('net_risk')]);
		$this->assertSame(2, $oOpRisk->Get('impacts_list')->Count());
		$this->assertSame((int)$oRolfRisk->GetKey(), (int)$oOpRisk->Get('rolfrisk_id'));

		// Treatment plan
		$this->assertSame(2, $fCount('RiskRecommendation'), 'recommendations of the sets come too');
		$oReco = $fOne("SELECT RiskRecommendation WHERE analysis_id = :a AND code = 'R1'");
		$this->assertSame('high', $oReco->Get('importance'));
		$this->assertSame('2027-03-31', $oReco->Get('due_date'));
		$this->assertStringContainsString('Responsible: Facilities', $oReco->Get('comment'));
		$this->assertSame('Imported set', $oReco->Get('set_id_friendlyname'));
		$this->assertSame(1, $oReco->Get('information_risks_list')->Count());
		$this->assertSame('Badge and CCTV', $oReco->Get('information_risks_list')->Fetch()->Get('comment_after'));
		$this->assertSame(1, $oReco->Get('operational_risks_list')->Count());

		// Context, method and statement of applicability
		$oMember = $fOne('SELECT lnkRiskAnalysisToPerson WHERE analysis_id = :a');
		$this->assertSame([true, true, 'CISO'], [(bool)$oMember->Get('is_risk_owner'), (bool)$oMember->Get('is_residual_approver'), $oMember->Get('role_position')]);
		$this->assertSame(1, $fCount('lnkRiskAnalysisToPerson'));
		$oAssessment = $fOne('SELECT RiskThreatAssessment WHERE analysis_id = :a');
		$this->assertSame([3, 'increasing', 'Observed twice'], [(int)$oAssessment->Get('qualification'), $oAssessment->Get('trend'), $oAssessment->Get('comment')]);
		$this->assertSame(1, $fCount('RiskThreatAssessment'));
		$this->assertSame('Health, Energy', $fOne("SELECT RiskTrendQuestion WHERE analysis_id = :a AND type = 'choice'")->Get('response'));
		$this->assertSame(2, $fCount('RiskTrendQuestion'), 'the default questions are not added');
		$this->assertStringStartsWith('Early September', $fOne("SELECT RiskInterview WHERE analysis_id = :a AND service = 'HR'")->Get('content'));
		$this->assertSame(1, $fCount('RiskInterestedParty'));
		$this->assertSame(1, $fCount('RiskReassessmentTrigger'));
		$oDeliverable = $fOne('SELECT RiskDeliverable WHERE analysis_id = :a');
		$this->assertSame(['context_validation', 'final', '1.1'], [$oDeliverable->Get('doc_type'), $oDeliverable->Get('status'), $oDeliverable->Get('version')]);
		$this->assertSame(1, $fCount('lnkRiskAnalysisToRiskReferential'), 'the referential of the file, not ISO 27001');
		$oSoa = $fOne('SELECT RiskSoa WHERE analysis_id = :a');
		$this->assertSame([0, 1, 1, 1], [(int)$oSoa->Get('ex'), (int)$oSoa->Get('lr'), (int)$oSoa->Get('br'), (int)$oSoa->Get('rra')]);
		$this->assertSame('2 Done', $oSoa->Get('compliance_id_friendlyname'));
		$this->assertSame(3, $fCount('RiskSoaScaleComment'));

		// Record of processing activities
		$oRecord = $fOne('SELECT RiskRecord WHERE analysis_id = :a');
		$this->assertSame(['ACME', 'Jane DPO'], [$oRecord->Get('controller_id_friendlyname'), $oRecord->Get('dpo_id_friendlyname')]);
		$this->assertSame([1, 1, 1, 1], [$oRecord->Get('joint_controllers_list')->Count(), $oRecord->Get('recipients_list')->Count(),
			$oRecord->Get('processors_list')->Count(), $oRecord->Get('transfers_list')->Count()]);
		$oData = $oRecord->Get('personal_data_list')->Fetch();
		$this->assertSame([10, 'years', 2], [(int)$oData->Get('retention_period'), $oData->Get('retention_period_mode'), $oData->Get('data_categories_list')->Count()]);

		// The imported analysis is complete enough for the deliverables
		$oReport = DeliverableBuilder::Generate($oAnalysis, ['doc_type' => 'final_report']);
		$this->assertGreaterThan(1000, strlen($oReport->Get('document')->GetData()));
	}

	public function testEncryptedMonarcFile(): void
	{
		$sFile = Monarc::Encrypt(json_encode($this->Export('nobody@example.org')), 'Monarc-pw');
		// '@' is not a base64 character: the address cannot appear in the ciphertext by chance, as a short code could
		$this->assertStringNotContainsString('nobody@example.org', $sFile);
		[$oAnalysis] = AnalysisTransfer::Import($sFile, 'Monarc-pw', static::$iOrgId);
		$this->assertSame(2, Repo::Count('SELECT RiskInstance WHERE analysis_id = :a', ['a' => $oAnalysis->GetKey()]));

		$this->expectException(\InvalidArgumentException::class);
		AnalysisTransfer::Import($sFile, 'wrong', static::$iOrgId);
	}

	public function testAnalysisWithoutReferentialGetsTheDefaults(): void
	{
		$aExport = $this->Export('nobody@example.org');
		unset($aExport['knowledgeBase']['referentials'], $aExport['soas'], $aExport['method']['questions'], $aExport['soaScaleComments']);
		[$oAnalysis] = AnalysisTransfer::Import(json_encode($aExport), '', static::$iOrgId);
		$aParams = ['a' => $oAnalysis->GetKey()];
		$aIso = require dirname(__DIR__, 2).'/itop-risk-management/data/iso27001-2022.php';
		$oLink = Repo::FindOne('SELECT lnkRiskAnalysisToRiskReferential WHERE analysis_id = :a', $aParams);
		$this->assertSame($aIso['uuid'], Repo::Get('RiskReferential', $oLink->Get('referential_id'))->Get('uuid'));
		$this->assertSame(93, Repo::Count('SELECT RiskSoa WHERE analysis_id = :a', $aParams), 'ISO 27001:2022 Annex A');
		$this->assertSame(Repo::Count('SELECT RiskQuestion'), Repo::Count('SELECT RiskTrendQuestion WHERE analysis_id = :a', $aParams));
		$this->assertSame(count(Monarc::SOA_SCALE), Repo::Count('SELECT RiskSoaScaleComment WHERE analysis_id = :a', $aParams));
	}
}
