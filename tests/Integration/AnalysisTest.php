<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\Repo;

class AnalysisTest extends ItopTestCase
{
	public function testNewAnalysisIsInitializedFromTheModel(): void
	{
		$oAnalysis = self::NewAnalysis();
		$aId = ['a' => $oAnalysis->GetKey()];
		$this->assertSame(8, (int)$oAnalysis->Get('info_threshold_low'));
		$this->assertSame(27, (int)$oAnalysis->Get('info_threshold_high'));
		$this->assertSame(['C', 'I', 'A', 'R', 'O', 'L', 'F', 'P'],
			array_map(fn($o) => $o->Get('code'), Repo::Find('SELECT RiskImpactType WHERE analysis_id = :a', $aId, ['position' => true])));
		$this->assertGreaterThan(0, Repo::Count('SELECT RiskScaleComment WHERE analysis_id = :a', $aId));
		$this->assertSame(5, Repo::Count('SELECT RiskOpImpactType WHERE analysis_id = :a', $aId));
		$this->assertSame(6, Repo::Count('SELECT RiskSoaScaleComment WHERE analysis_id = :a', $aId));
		$this->assertSame(13, Repo::Count('SELECT RiskTrendQuestion WHERE analysis_id = :a', $aId));
		$oLink = Repo::FindOne('SELECT lnkRiskAnalysisToRiskReferential WHERE analysis_id = :a', $aId);
		$this->assertSame('ISO/IEC 27001:2022 Annex A', $oLink->Get('referential_name'));
		$this->assertSame(93, Repo::Count('SELECT RiskSoa WHERE analysis_id = :a', $aId), 'one SoA row per Annex A control');
	}

	public function testOrganizationIsMandatory(): void
	{
		$this->assertRefused('RiskMgmt:Error:OrgRequired', fn() => self::Create('RiskAnalysis', ['name' => 'No org']));
	}

	public function testScaleBoundsAndThresholdsAreValidated(): void
	{
		$oAnalysis = self::NewAnalysis();
		$this->assertRefused('RiskMgmt:Error:Thresholds', fn() => Repo::Update($oAnalysis, ['info_threshold_low' => 30]));
		$oAnalysis = self::Reload($oAnalysis);
		$this->assertRefused('RiskMgmt:Error:ScaleBounds', fn() => Repo::Update($oAnalysis, ['impact_scale_max' => 0]));
	}

	public function testScalesAreLockedOnceSomethingIsEvaluated(): void
	{
		$oAnalysis = self::NewAnalysis();
		Repo::Update($oAnalysis, ['threat_scale_max' => 5]);
		$this->assertSame(5, (int)self::Reload($oAnalysis)->Get('threat_scale_max'));
		self::Create('RiskThreatAssessment', ['analysis_id' => $oAnalysis->GetKey(), 'threat_id' => Repo::FindOne('SELECT RiskThreat')->GetKey(), 'qualification' => 2]);
		$oAnalysis = self::Reload($oAnalysis);
		$this->assertRefused('RiskMgmt:Error:ScalesLocked', fn() => Repo::Update($oAnalysis, ['threat_scale_max' => 4]));
	}

	public function testTypeCannotChange(): void
	{
		$oAnalysis = self::NewAnalysis();
		$this->assertRefused('RiskMgmt:Error:TypeReadOnly', fn() => Repo::Update($oAnalysis, ['analysis_type' => 'model']));
	}

	public function testAddingAReferentialFillsTheSoa(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oIso2013 = Repo::FindOne("SELECT RiskReferential WHERE name LIKE 'ISO 27002%'");
		$oLink = self::Create('lnkRiskAnalysisToRiskReferential', ['analysis_id' => $oAnalysis->GetKey(), 'referential_id' => $oIso2013->GetKey()]);
		$iControls = Repo::Count('SELECT RiskMeasure WHERE referential_id = :r', ['r' => $oIso2013->GetKey()]);
		$this->assertSame(93 + $iControls, Repo::Count('SELECT RiskSoa WHERE analysis_id = :a', ['a' => $oAnalysis->GetKey()]));
		$oLink->DBDelete();
		$this->assertSame(93, Repo::Count('SELECT RiskSoa WHERE analysis_id = :a', ['a' => $oAnalysis->GetKey()]));
	}
}
