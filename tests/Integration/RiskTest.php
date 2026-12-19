<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\Repo;
use ItopRiskManagement\Service\RiskService;

class RiskTest extends ItopTestCase
{
	public function testThreatAssessmentPropagatesExceptToManualValues(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oRoot = self::Instantiate($oAnalysis, 'Back Office');
		$oRisk = self::RiskOn(self::Child($oRoot, 'IT room'));
		$aSameThreat = ['a' => $oAnalysis->GetKey(), 't' => $oRisk->Get('threat_id')];
		$oAssessment = self::Create('RiskThreatAssessment', ['analysis_id' => $oAnalysis->GetKey(), 'threat_id' => $oRisk->Get('threat_id'), 'qualification' => 3]);
		$this->assertSame(0, Repo::Count('SELECT RiskInformationRisk WHERE analysis_id = :a AND threat_id = :t AND threat_rate != 3', $aSameThreat));

		Repo::Update(self::Reload($oRisk), ['threat_rate' => 1]);
		Repo::Update($oAssessment, ['qualification' => 2]);
		$this->assertSame(1, (int)self::Reload($oRisk)->Get('threat_rate'), 'a manual value is kept');
		$this->assertSame(1, Repo::Count('SELECT RiskInformationRisk WHERE analysis_id = :a AND threat_id = :t AND threat_rate != 2', $aSameThreat));

		Repo::Update(self::Reload($oAssessment), ['force_qualification' => true]);
		$this->assertSame(2, (int)self::Reload($oRisk)->Get('threat_rate'), 'forced on every risk');
		$this->assertTrue((bool)self::Reload($oRisk)->Get('threat_rate_auto'));
		$this->assertFalse((bool)self::Reload($oAssessment)->Get('force_qualification'), 'the force flag is a one-shot action');
	}

	public function testNewRiskTakesTheAssessedProbability(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oInstance = self::Instantiate($oAnalysis, 'IT room');
		$oThreat = Repo::FindOne("SELECT RiskThreat WHERE code = 'ME16'");
		self::Create('RiskThreatAssessment', ['analysis_id' => $oAnalysis->GetKey(), 'threat_id' => $oThreat->GetKey(), 'qualification' => 4]);
		$aUsed = array_map(fn($o) => (int)$o->Get('vulnerability_id'),
			Repo::Find('SELECT RiskAMV WHERE asset_id = :as AND threat_id = :t', ['as' => $oInstance->Get('asset_id'), 't' => $oThreat->GetKey()]));
		$oVulnerability = Repo::FindOne('SELECT RiskVulnerability WHERE id NOT IN (:used)', ['used' => $aUsed ?: [0]]);
		$oSpecific = self::Create('RiskInformationRisk', [
			'analysis_id' => $oAnalysis->GetKey(), 'instance_id' => $oInstance->GetKey(), 'threat_id' => $oThreat->GetKey(),
			'vulnerability_id' => $oVulnerability->GetKey(),
		]);
		$oSpecific = self::Reload($oSpecific);
		$this->assertTrue((bool)$oSpecific->Get('is_specific'), 'not in the knowledge base');
		$this->assertSame(4, (int)$oSpecific->Get('threat_rate'));
		$oSpecific->DBDelete();
		$this->assertNull(Repo::Get('RiskInformationRisk', $oSpecific->GetKey()), 'specific risks can be deleted');
	}

	public function testEvaluationsMustBeInTheScales(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oRisk = self::RiskOn(self::Instantiate($oAnalysis, 'IT room'));
		$this->assertRefused('RiskMgmt:Error:OutOfScale', fn() => Repo::Update($oRisk, ['threat_rate' => 7]));
		$oRisk = self::Reload($oRisk);
		$this->assertRefused('RiskMgmt:Error:Reduction', fn() => Repo::Update($oRisk, ['vulnerability_rate' => 2, 'reduction_amount' => 3]));
	}

	public function testTargetedRiskAndTreatment(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oInstance = self::Instantiate($oAnalysis, 'IT room');
		Repo::Update(self::Consequence($oInstance, 'F'), ['confidentiality' => 4, 'integrity' => 4, 'availability' => 4]);
		$oRisk = self::RiskOn($oInstance);
		Repo::Update($oRisk, ['threat_rate' => 3, 'vulnerability_rate' => 4, 'kind_of_measure' => 'reduction', 'reduction_amount' => 3]);
		$oRisk = self::Reload($oRisk);
		$this->assertSame(48, (int)$oRisk->Get('max_risk'));
		$this->assertSame('high', $oRisk->Get('current_level'));
		$this->assertSame(12, (int)$oRisk->Get('targeted_risk'), '4 × 3 × (4 − 3)');
		$this->assertSame('medium', $oRisk->Get('residual_level'));
	}

	public function testGlobalObjectsShareTheirEvaluation(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oItRoom1 = self::Child(self::Instantiate($oAnalysis, 'Back Office'), 'IT room');
		Repo::Update(self::Consequence($oItRoom1, 'O'), ['availability' => 3]);
		$oRisk1 = self::RiskOn($oItRoom1, 'availability');
		Repo::Update($oRisk1, ['threat_rate' => 2, 'vulnerability_rate' => 2, 'existing_controls' => 'UPS']);

		// A second "IT room" (global object) takes the evaluation of the first one
		$oItRoom2 = self::Child(self::Instantiate($oAnalysis, 'Back Office'), 'IT room');
		$this->assertNotSame($oItRoom1->GetKey(), $oItRoom2->GetKey());
		$this->assertSame(3, (int)self::Reload($oItRoom2)->Get('availability'));
		$oTwin = RiskService::FindInformationTwin($oRisk1, (int)$oItRoom2->GetKey());
		$this->assertSame('UPS', $oTwin->Get('existing_controls'));
		$this->assertSame(12, (int)$oTwin->Get('max_risk'));

		// and both stay in sync
		Repo::Update(self::Reload($oRisk1), ['vulnerability_rate' => 3]);
		$this->assertSame(3, (int)self::Reload($oTwin)->Get('vulnerability_rate'));
		Repo::Update(self::Consequence($oItRoom2, 'O'), ['availability' => 1]);
		$this->assertSame(1, (int)self::Reload($oItRoom1)->Get('availability'));
		$this->assertSame(6, (int)self::Reload($oRisk1)->Get('max_risk'));
	}

	public function testSpecificOperationalRiskAndItsComputation(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oInstance = self::Instantiate($oAnalysis, 'IT room');
		$oRisk = self::Create('RiskOperationalRisk', ['analysis_id' => $oAnalysis->GetKey(), 'instance_id' => $oInstance->GetKey(), 'name' => 'Supplier failure']);
		$oRisk = self::Reload($oRisk);
		$this->assertTrue((bool)$oRisk->Get('is_specific'));
		$aImpacts = Repo::Find('SELECT RiskOperationalRiskImpact WHERE oprisk_id = :r', ['r' => $oRisk->GetKey()]);
		$this->assertCount(5, $aImpacts);
		Repo::Update($aImpacts[0], ['net_value' => 3]);
		Repo::Update($aImpacts[1], ['net_value' => 2]);
		Repo::Update(self::Reload($oRisk), ['net_prob' => 4]);
		$oRisk = self::Reload($oRisk);
		$this->assertSame(12, (int)$oRisk->Get('net_risk'), 'highest likelihood × impact');
		$this->assertSame('high', $oRisk->Get('net_level'), 'operational thresholds 2/6');
		$this->assertRefused('RiskMgmt:Error:NotAllowedValue', fn() => Repo::Update(self::Reload($aImpacts[2]), ['net_value' => 9]));
	}
}
