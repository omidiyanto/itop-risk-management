<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\CartographyService;
use ItopRiskManagement\Service\DeliverableBuilder;
use ItopRiskManagement\Service\Repo;
use ItopRiskManagement\Tests\Unit\DocxWriterTest;

class ReportingTest extends ItopTestCase
{
	private static function EvaluatedAnalysis(): array
	{
		$oAnalysis = self::NewAnalysis();
		$oRoot = self::Instantiate($oAnalysis, 'Back Office');
		Repo::Update(self::Consequence($oRoot, 'R'), ['confidentiality' => 2]);
		$oRisk = self::RiskOn(self::Child($oRoot, 'IT room'));
		Repo::Update($oRisk, ['threat_rate' => 3, 'vulnerability_rate' => 2, 'kind_of_measure' => 'reduction', 'reduction_amount' => 1,
			'existing_controls' => 'Badge <reader> & CCTV']);

		return [self::Reload($oAnalysis), self::Reload($oRisk)];
	}

	public function testRiskMapsPlaceEachRiskInItsCell(): void
	{
		[$oAnalysis, $oRisk] = self::EvaluatedAnalysis();
		$this->assertSame(12, (int)$oRisk->Get('max_risk'));
		$this->assertSame(6, (int)$oRisk->Get('targeted_risk'));

		$aMaps = CartographyService::Build($oAnalysis);
		$this->assertSame(['info_current', 'info_residual', 'op_current', 'op_residual'], array_keys($aMaps));
		$this->assertSame(1, $aMaps['info_current']['cells'][2][6]['count'], 'impact 2, likelihood 3 × 2');
		$this->assertSame(1, $aMaps['info_residual']['cells'][2][3]['count'], 'impact 2, likelihood 3 × (2 − 1)');
		$this->assertSame(1, array_sum($aMaps['info_current']['totals']), 'risks not evaluated are not on the map');
		$this->assertSame(0, array_sum($aMaps['op_current']['totals']));
	}

	public function testEveryDeliverableIsAWordDocument(): void
	{
		[$oAnalysis, $oRisk] = self::EvaluatedAnalysis();
		$iAnalysis = (int)$oAnalysis->GetKey();
		$oReco = self::Create('RiskRecommendation', ['analysis_id' => $iAnalysis, 'code' => 'R-DOC', 'description' => 'Lock the IT room', 'importance' => 'high']);
		self::Create('lnkRiskRecommendationToInformationRisk', ['recommendation_id' => $oReco->GetKey(), 'risk_id' => $oRisk->GetKey()]);
		$oActor = self::Create('RiskRecordActor', ['analysis_id' => $iAnalysis, 'name' => 'ACME controller', 'contact' => 'dpo@example.org']);
		$oRecord = self::Create('RiskRecord', ['analysis_id' => $iAnalysis, 'name' => 'Payroll', 'purposes' => 'Pay the staff', 'controller_id' => $oActor->GetKey()]);
		$oCategory = self::Create('RiskRecordDataCategory', ['analysis_id' => $iAnalysis, 'name' => 'Bank details']);
		$oData = self::Create('RiskRecordPersonalData', ['analysis_id' => $iAnalysis, 'record_id' => $oRecord->GetKey(), 'data_subject' => 'Employees',
			'retention_period' => 5]);
		self::Create('lnkRiskRecordPersonalDataToCategory', ['personal_data_id' => $oData->GetKey(), 'category_id' => $oCategory->GetKey()]);

		$aExpected = [
			'context_validation' => 'Threats assessment',
			'context_modelling' => 'IT room',
			'final_report' => 'Badge &lt;reader&gt; &amp; CCTV',
			'implementation_plan' => 'Lock the IT room',
			'soa' => 'A.5.1',
			'record' => 'Bank details',
			'all_records' => 'ACME controller',
		];
		foreach ($aExpected as $sType => $sText) {
			$oDeliverable = DeliverableBuilder::Generate($oAnalysis, ['doc_type' => $sType, 'record_id' => $oRecord->GetKey(), 'name' => '', 'status' => 'final']);
			$oDocument = $oDeliverable->Get('document');
			$this->assertStringEndsWith('.docx', $oDocument->GetFileName());
			$aParts = DocxWriterTest::Parts($oDocument->GetData());
			$this->assertStringContainsString($oAnalysis->Get('name'), $aParts['word/document.xml'], $sType);
			$this->assertStringContainsString($sText, $aParts['word/document.xml'], $sType);
			$this->assertSame('final', $oDeliverable->Get('status'));
			$this->assertSame($iAnalysis, (int)$oDeliverable->Get('analysis_id'));
		}
		$aFinal = DocxWriterTest::Parts(Repo::FindOne("SELECT RiskDeliverable WHERE analysis_id = :a AND doc_type = 'final_report'", ['a' => $iAnalysis])
			->Get('document')->GetData());
		$this->assertStringContainsString('w:fill="FFBC1C"', $aFinal['word/document.xml'], 'risk 12 is medium (thresholds 8 and 27)');
	}

	public function testRecordMustBelongToTheAnalysis(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oOther = self::NewAnalysis();
		$oRecord = self::Create('RiskRecord', ['analysis_id' => $oOther->GetKey(), 'name' => 'Other record']);
		$this->expectException(\InvalidArgumentException::class);
		DeliverableBuilder::Generate($oAnalysis, ['doc_type' => 'record', 'record_id' => $oRecord->GetKey()]);
	}
}
